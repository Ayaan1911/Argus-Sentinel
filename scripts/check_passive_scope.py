"""Check that Nuclei, as Argus runs it, only observes (CLAUDE.md, "Nuclei passive scope").

Runs nuclei with the production argv (app.scanners.nuclei.build_command)
against Juice Shop through a logging proxy started by this script, then checks
every captured request for attack-shaped content. Exits 1 on any hit not
covered by ALLOWLIST, or if nuclei did not run to completion.

Nuclei is pointed at the proxy itself (http://127.0.0.1:<port>), which relays
to Juice Shop: nuclei never learns Juice Shop's address, so every HTTP request
for the target passes through the proxy, raw "unsafe" ones included (those
ignore -proxy). -proxy is set as well, so requests aimed anywhere else are
captured too, and refused.

Run it in the worker container, which has nuclei, the pinned templates and
Juice Shop on its network:

    docker compose run --rm worker python /scripts/check_passive_scope.py

Covers HTTP only. Network/JavaScript templates (TCP, SSH, SMB...) do not pass
through an HTTP proxy; review those by reading the templates.
"""
import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

sys.path.insert(0, os.environ.get("ARGUS_BACKEND", "/app"))
from app.scanners.nuclei import COMPLETE_RUN_MIN_RATIO, _final_stats, build_command  # noqa: E402

# Checked against the request line, headers and body after URL-decoding twice.
DECODED_PATTERNS = {
    "sql injection": r"union(\s|/\*.*?\*/)+(all\s+)?select|\bsleep\s*\(|benchmark\s*\(|updatexml\s*\("
                     r"|extractvalue\s*\(|'\s*(or|and)\s+'?\d+'?\s*=\s*'?\d|waitfor\s+delay|pg_sleep",
    "script injection": r"<script|javascript:|\bon(error|load)\s*=|alert\s*\(",
    "command injection": r"[;|`&]\s*(id|whoami|uname|cat\s+/etc|ls)\b|\$\((id|whoami|uname)"
                         r"|/bin/(ba)?sh\b|\bnslookup\s|\bping\s+-[cn]\b",
    "path traversal": r"\.\.[/\\;]|[/\\]\s+\.\.|/etc/passwd|win\.ini|boot\.ini|/proc/self",
    "cloud metadata": r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"
                      r"|fd00:ec2::254|/latest/meta-data|metadata\.azure",
}
# Checked against the raw (undecoded) path: tricks that make a filter and the
# backend read a URL differently, e.g. ..;/  ;%0a  /%2e/  ///  %00.
BYPASS_PATH = r";|%00|%0a|%0d|%2e|%2f|%5c|//"
SPOOF_HEADERS = r"^(x-original-url|x-rewrite-url|x-http-method-override|x-forwarded-host|x-host)\s*:" \
                r"|^(x-forwarded-for|x-real-ip|x-client-ip|client-ip|true-client-ip|x-originating-ip" \
                r"|x-remote-ip|x-remote-addr|forwarded|x-custom-ip-authorization)\s*:.*(127\.0\.0\.1|localhost)"
CREDENTIALS = r"^authorization\s*:|[?&\n](pass(word|wd)?|pwd|j_password)="
STATE_CHANGING = {"PUT", "DELETE", "PATCH", "PURGE", "MOVE", "COPY", "MKCOL", "PROPPATCH", "LOCK", "DEBUG"}

# Known false positives: (regex on "METHOD path" + headers, class, template, reason).
ALLOWLIST = [
    (r"^GET /wp-includes/sym404/root/etc/passwd$", "path traversal", "wp-sym404",
     "plain GET of a fixed path: checks for a symlink an earlier attacker left behind; no traversal"),
    (r"^Host: [A-Za-z0-9]{20,}\.com$", "other host", "cloudfoundry-detect",
     "random Host value to read the Cloud Foundry router's unknown-route page; under -proxy nuclei "
     "addresses it to that random, non-existent domain; reaches nothing"),
    (r"^CONNECT login\.microsoftonline\.com:443$", "other host", "azure-domain-tenant",
     "public Microsoft lookup of which tenant owns the target's domain (like subfinder's sources); "
     "never sent to the target"),
]


class LoggingProxy(BaseHTTPRequestHandler):
    """Records every request; relays only those for the target to the upstream."""

    self_addr = ""  # host:port nuclei scans, i.e. this proxy
    upstream = None  # urlsplit() of the real target
    log: list = []
    lock = threading.Lock()
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_response(self, code, message=None):
        # No Server/Date of our own: nuclei must see only Juice Shop's headers
        # (a "Server: BaseHTTP ... Python" header gave an extra tech-detect match).
        self.send_response_only(code, message)

    def __getattr__(self, name):  # any method nuclei sends, PURGE and PROPFIND included
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.command == "CONNECT":
            host, path = self.path, ""
        elif self.path.startswith("/"):  # origin-form: sent straight to the "target"
            host, path = self.self_addr, self.path
        else:  # absolute-form: arrived via -proxy
            url = urlsplit(self.path)
            host, path = url.netloc, url.path + (f"?{url.query}" if url.query else "")
        with self.lock:
            self.log.append({"method": self.command, "host": host, "path": path,
                             "headers": [f"{k}: {v}" for k, v in self.headers.items()],
                             "body": body.decode("latin-1")})
        if host != self.self_addr:
            self.send_response(502)  # never reach anything but the target
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        hop = {"proxy-connection", "connection", "keep-alive", "proxy-authorization"}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in hop}
        if headers.get("Host") == self.self_addr:
            headers["Host"] = self.upstream.netloc
        try:
            conn = http.client.HTTPConnection(self.upstream.hostname, self.upstream.port or 80, timeout=20)
            conn.request(self.command, path or "/", body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException):
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in hop | {"transfer-encoding", "content-length"}:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _line(req: dict) -> str:
    return f"{req['method']} {req['host'] if req['method'] == 'CONNECT' else req['path']}"


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # nuclei hangs up mid-response, or sends TLS to this plain-HTTP port


def classify(req: dict, target: str) -> set[str]:
    """Every rule class the request trips. target is the host:port nuclei scans."""
    headers = "\n".join(req["headers"])
    text = f"{_line(req)}\n{headers}\n\n{req['body']}"
    decoded = unquote(unquote(text))
    hits = {name for name, pat in DECODED_PATTERNS.items() if re.search(pat, decoded, re.I)}
    if re.search(BYPASS_PATH, req["path"].split("?")[0], re.I) or re.search(SPOOF_HEADERS, headers, re.I | re.M):
        hits.add("filter bypass URL")
    host_hdr = re.search(r"^Host:\s*(\S+)", headers, re.I | re.M)
    if req["host"] == target and host_hdr and host_hdr.group(1) != target:
        hits.add("host header")
    if re.search(CREDENTIALS, f"{req['path']}\n{headers}\n{req['body']}", re.I | re.M):
        hits.add("credentials")
    if req["method"] in STATE_CHANGING:
        hits.add("state-changing method")
    # Other ports of the target's own host are in scope (nmap scans them too).
    if req["host"].rsplit(":", 1)[0] != target.rsplit(":", 1)[0]:
        hits.add("other host")
    return hits


def allowed(req: dict, cls: str) -> str | None:
    text = _line(req) + "\n" + "\n".join(req["headers"])
    for pattern, klass, template, reason in ALLOWLIST:
        if klass == cls and re.search(pattern, text, re.M):
            return f"{template}: {reason}"
    return None


def wait_for(url: str, seconds: int = 180) -> None:
    deadline = time.time() + seconds
    while True:
        try:
            urllib.request.urlopen(url, timeout=5)
            return
        except OSError:
            if time.time() > deadline:
                sys.exit(f"target {url} not reachable")
            time.sleep(3)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", default="http://juice-shop:3000")
    ap.add_argument("--port", type=int, default=8899, help="local proxy port")
    ap.add_argument("--log", help="also write the captured requests here (JSON lines)")
    args = ap.parse_args()

    LoggingProxy.upstream = urlsplit(args.target)
    LoggingProxy.self_addr = f"127.0.0.1:{args.port}"
    wait_for(args.target)
    server = QuietServer(("127.0.0.1", args.port), LoggingProxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    via = f"http://{LoggingProxy.self_addr}"
    command = build_command([via]) + ["-proxy", via]
    print("nuclei:", " ".join(command), flush=True)
    proc = subprocess.run(command, capture_output=True, text=True, timeout=1800)
    server.shutdown()
    reqs = LoggingProxy.log
    if args.log:
        with open(args.log, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in reqs)

    failures = []
    stats = _final_stats(proc.stderr) or {}
    sent, planned = int(stats.get("requests", 0)), int(stats.get("total", 0))
    matched_ids = sorted(json.loads(line).get("template-id", "?")
                         for line in proc.stdout.splitlines() if line.startswith("{"))
    matched = len(matched_ids)
    print(f"nuclei exit {proc.returncode}: templates {stats.get('templates')}, requests sent "
          f"{sent} of {planned} planned, {matched} matched; proxy captured {len(reqs)}")
    print("matched templates:", ", ".join(matched_ids))
    # nuclei's count also includes non-HTTP probes (TCP, SSH...) that no HTTP
    # proxy sees, so the two numbers differ; completeness comes from nuclei
    # only knowing the proxy's address, not from comparing them.
    if proc.returncode != 0 or not planned or sent / planned < COMPLETE_RUN_MIN_RATIO or not reqs:
        failures.append(f"nuclei did not complete (exit {proc.returncode}, {sent}/{planned} sent, "
                        f"{len(reqs)} captured): {proc.stderr[-400:]}")

    by_class: dict[str, list[str]] = {}
    for req in reqs:
        for cls in sorted(classify(req, LoggingProxy.self_addr)):
            why = allowed(req, cls)
            shown = f"{_line(req)[:150]}  (host {req['host']})"
            by_class.setdefault(cls, []).append(shown + (f"   [allowed - {why}]" if why else ""))
            if not why:
                failures.append(f"{cls}: {shown}")
    for cls in [*DECODED_PATTERNS, "filter bypass URL", "host header", "credentials",
                "state-changing method", "other host"]:
        hits = by_class.get(cls, [])
        allowed_n = sum("[allowed" in h for h in hits)
        print(f"{cls:<22} {len(hits) - allowed_n} blocked, {allowed_n} allowlisted")
        for h in hits[:5]:
            print("    ", h)

    if failures:
        print(f"\nFAIL: {len(failures)} problem(s)")
        for f in failures[:40]:
            print("  ", f)
        return 1
    print("\nPASS: every captured request stays within the passive scope")
    return 0


if __name__ == "__main__":
    sys.exit(main())

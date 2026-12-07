"""Check that Nuclei, as Argus runs it, stays within the passive-scope rule (CLAUDE.md, "Nuclei passive scope").

Two modes, both required after any Nuclei, flag or templates change
(CONTRIBUTING.md):

  --static   reads the YAML of every template the production argv selects and
             flags red-flag features (methods other than GET/HEAD/OPTIONS,
             credentials, login or registration flows, payloads/fuzzing/attack
             blocks, spoofed headers, cache PURGE, requests to other hosts,
             intrusive-like tags, misspellings included). Every flagged
             template must be excluded in nuclei.py or reviewed into
             passive_scope_reviewed.json with a reason. Covers every protocol.

  (default)  request dump: runs nuclei with the production argv (app.scanners.nuclei.build_command)
against Juice Shop through a logging proxy started by this script, then checks
every captured request for attack-shaped content. Exits 1 on any hit not
covered by ALLOWLIST, or if nuclei did not run to completion.

Nuclei is pointed at the proxy itself (http://127.0.0.1:<port>), which relays
to Juice Shop: nuclei never learns Juice Shop's address, so every HTTP request
for the target passes through the proxy, raw "unsafe" ones included (those
ignore -proxy). -proxy is set as well, so requests aimed anywhere else are
captured too, and refused.

The static mode runs in the worker image (it has nuclei and the pinned templates); the
request dump runs in its own Compose project with Nuclei and Juice Shop only, no guard:

    docker compose run --rm worker python /scripts/check_passive_scope.py --static
    docker compose -f docker-compose.passive-scope.yml run --rm nuclei

The request dump covers HTTP only: network and JavaScript templates (TCP, SSH,
SMB...) do not pass through an HTTP proxy. The static mode covers them.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from difflib import SequenceMatcher
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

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
# Tightened after N-9: any percent-encoded character (the earlier list missed %20, %72, %3f, %c0)
# and dot segments such as /. and /./.
BYPASS_PATH = r";|%[0-9a-f]{2}|//|/\.{1,2}(/|$)"
SPOOF_HEADERS = r"^(x-original-url|x-rewrite-url|x-http-method-override|x-forwarded-host|x-host)\s*:" \
                r"|^(x-forwarded-for|x-real-ip|x-client-ip|client-ip|true-client-ip|x-originating-ip" \
                r"|x-remote-ip|x-remote-addr|forwarded|x-custom-ip-authorization)\s*:.*(127\.0\.0\.1|localhost)"
CREDENTIALS = r"^authorization\s*:|[?&\n](pass(word|wd)?|pwd|j_password)="
DUMP_OWN_HEADERS = {"content-length", "transfer-encoding", "proxy-connection", "keep-alive", "accept-charset"}
STATE_CHANGING = {"PUT", "DELETE", "PATCH", "PURGE", "MOVE", "COPY", "MKCOL", "PROPPATCH", "LOCK", "DEBUG"}

# Known false positives: (regex on "METHOD path" + headers, class, template, reason).
ALLOWLIST = [
    (r"^GET /wp-includes/sym404/root/etc/passwd$", "path traversal", "wp-sym404",
     "plain GET of a fixed path: checks for a symlink an earlier attacker left behind; no traversal"),
    (r"^Host: [A-Za-z0-9]{20,}\.com$", "other host", "cloudfoundry-detect",
     "random Host value to read the Cloud Foundry router's unknown-route page; under -proxy nuclei "
     "addresses it to that random, non-existent domain; reaches nothing"),
    # Reviewed in scripts/passive_scope_reviewed.json (N-9); the header or body is what the reason there says.
    (r"^SOAPAction: ", "unusual header", "sap-getversion-info",
     "SAPControl's required SOAPAction header on a GetVersionInfo call (version only)"),
    (r"^X-Aggregate-Auth: 1$", "unusual header", "cisco-asa-detect",
     "marker header the ASA answers with its login page type; no credentials"),
    (r"^X-Aggregate-Auth: 1$", "body on a read", "cisco-asa-detect", "the TESTME marker body of the same request"),
    (r"^PROPFIND /$", "unusual header", "radicale-detect", "WebDAV PROPFIND with Depth: 0, properties of the root only"),
    (r"^Fastly-Debug: 1$", "unusual header", "fastly-debug-headers",
     "asks the CDN for its debug response headers; the origin does nothing different"),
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
    # Any header beyond the ordinary ones (N-9: a CLI command, a flush handle and a routing rule
    # all travelled in custom headers). Nuclei's own and the proxy's are listed here.
    for line in req["headers"]:
        name = line.split(":", 1)[0].strip().lower()
        if name not in BENIGN_HEADERS | DUMP_OWN_HEADERS and not name.startswith("sec-"):
            hits.add("unusual header")
            break
    if req["body"].strip() and req["method"] in ("GET", "HEAD", "OPTIONS"):
        hits.add("body on a read")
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


# --- Static mode: read every template's YAML for red-flag features ---------
# A flagged template must be excluded in nuclei.py or reviewed into
# REVIEWED_FILE (template ID -> the flags it was reviewed for, and why it
# passes); anything else fails, including a reviewed template that gains a
# flag after a templates update.
REVIEWED_FILE = Path(__file__).with_name("passive_scope_reviewed.json")
# Every template the production argv selects, with the hash of its content and how it was
# classified: "auto" (no red flag: a plain read), "reviewed" (flagged, passed with a written
# reason in REVIEWED_FILE) or "excluded" (not loaded; the reason from nuclei.py). The static
# check fails if the loaded set, any loaded template's content or any classification differs,
# so a templates update or a new template cannot be scanned until it has been looked at and the
# manifest regenerated with --write-manifest (CONTRIBUTING.md, "Reviewing templates").
MANIFEST_FILE = Path(__file__).with_name("passive_scope_manifest.json")
TEMPLATES_DIR = Path("/opt/nuclei-templates")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
TARGET_VAR = re.compile(r"\{\{\s*(BaseURL|RootURL|Hostname|Host|FQDN|Scheme)\s*\}\}", re.I)
STATIC_SPOOF = re.compile(
    r"^(x-original-url|x-rewrite-url|x-http-method-override|x-http-method|x-method-override|x-forwarded-host"
    r"|x-host)\s*:|^(x-forwarded-for|x-real-ip|x-client-ip|client-ip|true-client-ip|x-originating-ip|x-remote-ip"
    r"|x-remote-addr|forwarded|x-forwarded|x-custom-ip-authorization|x-cluster-client-ip)\s*:"
    r".*(127\.0\.0\.1|localhost|::1|0\.0\.0\.0)|^host[ \t]*:[ \t]*(localhost|127\.)", re.I | re.M)
STATIC_CREDS = re.compile(r"^authorization\s*:|[?&\s\"'{,](pass(word|wd)?|pwd|j_password|j_username|user_?name"
                          r"|login_?name)[\"']?\s*[=:]", re.I | re.M)
LOGIN_PATH = re.compile(r"log-?in|sign-?in|logon|register|sign-?up|/auth\b|authenticate", re.I)
JS_LOGIN = re.compile(r"\.(Connect|Login|Auth\w*|Bind|Register)\w*\s*\(", re.I)
JS_INFO_ONLY = re.compile(r"\.Connect\w*InfoMode\s*\(", re.I)  # SSH handshake only, no login
TCP_LOGIN = re.compile(r"^\s*(USER|PASS|AUTH|LOGIN)\b", re.I | re.M)
ABS_URL = re.compile(r"https?://([^/\s\"'{}]+)", re.I)
ATTACK_TAGS = {"dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "exploit", "attack", "destructive"}

# Tightened after the independent verification (N-9), using five loaded templates that
# broke the rule and passed both modes: aem-cached-pages (a GET that flushes a cache),
# bitbucket-auth-bypass (/admin%20/db), ruijie-excu-shell (a CLI command in a header),
# linkerd-service-detect and linkerd-badrule-detect (a header that points the server at
# another host). The rule is a definition of a plain read, not a list of bad things:
# a template is "auto" (no review needed) only if every request is GET/HEAD/OPTIONS,
# has no body, a fixed path of ordinary characters, no header beyond the usual browser
# ones, and nothing attack-shaped anywhere, and its name says nothing intrusive.
# Everything else is flagged and needs a reviewed reason or an exclusion.
NAME_WORDS = {"bypass", "shell", "exec", "excu", "execution", "rce", "ssrf", "injection", "traversal",
              "backdoor", "deserialization", "overflow", "intrusive", "flush", "invalidate", "purge"}
BENIGN_HEADERS = {"user-agent", "accept", "accept-language", "accept-encoding", "content-type", "referer",
                  "origin", "cookie", "host", "range", "connection", "cache-control", "pragma", "dnt",
                  "upgrade-insecure-requests", "x-requested-with", "if-modified-since", "if-none-match"}
DOT_SEGMENT = re.compile(r"(^|/)\.{1,2}(/|$)")
OOB = re.compile(r"interactsh|\{\{\s*oob", re.I)


def _raw_request(raw: str) -> tuple[str, str, str, str, str]:
    """(method, request target, headers, body, @-directives) of a raw request."""
    lines = raw.replace("\r", "").split("\n")
    directives = "\n".join(line for line in lines if line.lstrip().startswith("@"))
    while lines and (not lines[0].strip() or lines[0].lstrip().startswith("@")):
        lines.pop(0)
    head, _, body = "\n".join(lines).partition("\n\n")
    first, _, headers = head.partition("\n")
    parts = first.split(" ")
    return parts[0].upper() or "GET", parts[1] if len(parts) > 1 else "", headers, body, directives


def _payload_values(block: dict) -> list[str]:
    values = []
    for value in (block.get("payloads") or {}).values():
        if isinstance(value, list):
            values += [str(v) for v in value]
        elif (TEMPLATES_DIR / str(value)).is_file():  # a wordlist file shipped with the templates
            values += (TEMPLATES_DIR / str(value)).read_text(encoding="utf-8", errors="replace").splitlines()
        else:
            values.append(str(value))
    return values


def _tag_flags(info: dict) -> set[str]:
    tags = info.get("tags") or []
    tags = [t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags)]
    # SequenceMatcher catches misspellings such as nacos-create-user's "instrusive"
    return {f"tag {t}" for t in tags
            if t in ATTACK_TAGS or SequenceMatcher(None, t, "intrusive").ratio() >= 0.75}


def _name_flags(template: dict, path: str = "") -> set[str]:
    info = template.get("info") or {}
    tags = info.get("tags") or []
    tags = tags.split(",") if isinstance(tags, str) else tags
    named = f"{template.get('id', '')} {info.get('name', '')} {path} {' '.join(map(str, tags))}".lower()
    return {f"name says {w}" for w in sorted(set(re.split(r"[^a-z0-9]+", named)) & NAME_WORDS)}


def _shape_flags(method: str, target: str, hdrs: str, body: str) -> set[str]:
    """What makes a request something other than a plain read of a fixed address."""
    flags = set()
    if body.strip():
        flags.add("request body")
    path = TARGET_VAR.sub("", target, count=1).split("?")[0]
    if "%" in path:
        flags.add("encoded characters in the path")
    if ";" in path or "\\" in path or " " in path.strip():
        flags.add("special characters in the path")
    if "//" in path.replace("://", ""):
        flags.add("double slash in the path")
    if DOT_SEGMENT.search(path) or path.endswith("/."):
        flags.add("dot segment in the path")
    for line in hdrs.split("\n"):
        name, sep, _value = line.partition(":")
        name = name.strip()
        if sep and name.lower() not in BENIGN_HEADERS and not name.lower().startswith("sec-"):
            flags.add(f"header {name}")
    text = unquote(unquote(f"{target}\n{hdrs}\n{body}"))
    flags |= {f"attack-shaped request: {n}" for n, pat in DECODED_PATTERNS.items() if re.search(pat, text, re.I)}
    if OOB.search(text):
        flags.add("out-of-band interaction")
    return flags


def _http_flags(block: dict) -> set[str]:
    flags = set()
    if block.get("unsafe") or block.get("race") or block.get("pipeline"):
        flags.add("unsafe, race or pipelined requests")
    headers = "\n".join(f"{k}: {v}" for k, v in (block.get("headers") or {}).items())
    reqs = [(str(block.get("method", "GET")).upper(), str(p), headers, str(block.get("body") or ""), "")
            for p in block.get("path") or []]
    reqs += [_raw_request(str(raw)) for raw in block.get("raw") or []]
    for method, target, hdrs, body, directives in reqs:
        if method in ("PURGE", "BAN"):
            flags.add("cache PURGE")
        elif method not in SAFE_METHODS:
            flags.add(f"method {method}")
        if STATIC_CREDS.search(f"{target}\n{hdrs}\n{body}"):
            flags.add("credentials")
        if LOGIN_PATH.search(target) and (method not in SAFE_METHODS or body.strip()):
            flags.add("login/registration flow")
        if STATIC_SPOOF.search(hdrs):
            flags.add("header spoofing")
        flags |= _shape_flags(method, target, hdrs, body)
        hosts = ABS_URL.findall(f"{target}\n{directives}")
        hosts += re.findall(r"^host[ \t]*:[ \t]*(\S+)", hdrs, re.I | re.M)
        flags |= {f"third-party host {h}" for h in hosts if not TARGET_VAR.search(h) and not h.startswith("{{")}
    return flags


def _payload_flags(block: dict) -> set[str]:
    flags = {"payloads/fuzzing/attack"} if any(k in block for k in ("payloads", "fuzzing", "attack")) else set()
    if any(re.search(r"user|pass|pwd|login|cred", str(k), re.I) for k in block.get("payloads") or {}):
        flags.add("credentials")
    for value in _payload_values(block):
        decoded = unquote(unquote(value))
        flags |= {f"attack-shaped payload: {name}" for name, pat in DECODED_PATTERNS.items()
                  if re.search(pat, decoded, re.I)}
        if re.search(BYPASS_PATH, value.split("?")[0], re.I):
            flags.add("attack-shaped payload: filter bypass")
    return flags


def red_flags(template: dict, path: str = "") -> list[str]:
    flags = _tag_flags(template.get("info") or {}) | _name_flags(template, Path(path).name)
    flags |= {f"protocol {p} (not covered by the request dump)" for p in ("tcp", "network", "javascript", "headless", "code", "file")
              if template.get(p)}
    for block in (template.get("http") or []) + (template.get("requests") or []):
        flags |= _http_flags(block) | _payload_flags(block)
    for block in (template.get("tcp") or []) + (template.get("network") or []):
        for item in block.get("inputs") or []:
            data = str(item.get("data", ""))
            if item.get("type") == "hex":
                try:
                    data = bytes.fromhex(data).decode("latin-1")
                except ValueError:
                    pass
            if TCP_LOGIN.search(data):
                flags.add("login/registration flow")
        flags |= _payload_flags(block)
    for block in template.get("javascript") or []:
        if JS_LOGIN.search(JS_INFO_ONLY.sub("", str(block.get("code", "")))):
            flags.add("login/registration flow")
        if re.search(r"pass(word)?|user(name)?", json.dumps(block.get("args") or {}), re.I):
            flags.add("credentials")
        flags |= {f"third-party host {v}" for v in (block.get("args") or {}).values()
                  if isinstance(v, str) and ABS_URL.search(v) and not TARGET_VAR.search(v)}
        flags |= _payload_flags(block)
    return sorted(flags)


def _list_templates(command: list[str]) -> set[str]:
    proc = subprocess.run(command + ["-tl"], capture_output=True, text=True, timeout=600)
    found = {line.strip() for line in proc.stdout.splitlines() if line.strip().endswith((".yaml", ".yml"))}
    if not found:
        sys.exit(f"nuclei -tl listed no templates (exit {proc.returncode}): {proc.stderr[-400:]}")
    return found


def _without_exclusions(command: list[str]) -> list[str]:
    out, skip = [], False
    for arg in command:
        if skip or arg in ("-etags", "-eid"):
            skip = not skip
            continue
        out.append(arg)
    return out


def _exclusion_reason(template: dict) -> str:
    from app.scanners.nuclei import EXCLUDE_IDS, EXCLUDE_TAGS
    if template["id"] in EXCLUDE_IDS:
        return f"id: {EXCLUDE_IDS[template['id']]}"
    tags = (template.get("info") or {}).get("tags") or []
    tags = [t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags)]
    hit = [t for t in tags if t in EXCLUDE_TAGS]
    return f"tag {hit[0]}: {EXCLUDE_TAGS[hit[0]]}" if hit else "excluded by the production argv"


def _manifest_entry(path: str, template: dict, flags: list[str], loaded: bool, reviewed: dict, raw: bytes) -> dict:
    if not loaded:
        return {"id": template["id"], "status": "excluded", "reason": _exclusion_reason(template)}
    entry = {"id": template["id"], "sha256": hashlib.sha256(raw).hexdigest()}
    if not flags:
        return {**entry, "status": "auto"}
    return {**entry, "status": "reviewed", "reason": (reviewed.get(template["id"]) or {}).get("reason", "")}


def _compare_manifest(current: dict, write: bool) -> list[str]:
    if write:
        MANIFEST_FILE.write_text(json.dumps(current, sort_keys=True, separators=(",", ":")).replace("},", "},\n") + "\n",
                                 encoding="utf-8")
        print(f"manifest written: {len(current)} templates ({MANIFEST_FILE.name})")
        return []
    recorded = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    problems = []
    for path in sorted(set(recorded) - set(current)):
        problems.append(f"{path}: in the manifest but no longer selected (removed or renamed)")
    for path in sorted(set(current) - set(recorded)):
        problems.append(f"{path}: new template, not in the manifest ({current[path]['id']}: {current[path]['status']})")
    for path in sorted(set(current) & set(recorded)):
        a, b = recorded[path], current[path]
        if a.get("sha256") != b.get("sha256"):
            problems.append(f"{path}: content changed since it was reviewed ({b['id']})")
        elif a["status"] != b["status"]:
            problems.append(f"{path}: was {a['status']}, is now {b['status']} ({b['id']})")
    if problems:
        problems.append(f"review the changes, then regenerate with: python /scripts/check_passive_scope.py --static --write-manifest")
    return problems


def static_check(target: str, write_manifest: bool = False) -> int:
    loaded = _list_templates(build_command([target]))
    candidates = _list_templates(_without_exclusions(build_command([target])))
    reviewed = json.loads(REVIEWED_FILE.read_text(encoding="utf-8"))
    failures, flagged_loaded, excluded, ok = [], set(), 0, 0
    manifest = {}
    for path in sorted(candidates):
        raw = Path(path).read_bytes()
        template = yaml.safe_load(raw)
        flags = red_flags(template, path)
        manifest[path.replace(str(TEMPLATES_DIR) + "/", "")] = _manifest_entry(path, template, flags, path in loaded, reviewed, raw)
        if not flags:
            continue
        if path not in loaded:
            excluded += 1
            continue
        tid = template["id"]
        flagged_loaded.add(tid)
        entry = reviewed.get(tid)
        if entry is None:
            failures.append(f"{tid}: {', '.join(flags)} (not reviewed: exclude it in nuclei.py, "
                            f"or review it into {REVIEWED_FILE.name})")
        elif not set(flags) <= set(entry["flags"]):
            failures.append(f"{tid}: new since review: {', '.join(sorted(set(flags) - set(entry['flags'])))}")
        else:
            ok += 1
    failures += [f"{tid}: reviewed entry no longer matches a flagged, loaded template; remove it"
                 for tid in sorted(set(reviewed) - flagged_loaded)]
    drift = _compare_manifest(manifest, write_manifest) if not failures else []
    failures += drift
    kinds = {k: sum(e["status"] == k for e in manifest.values()) for k in ("auto", "reviewed", "excluded")}
    print(f"static: {len(candidates)} templates selected, {len(loaded)} loaded; flagged: {excluded} excluded, "
          f"{ok} reviewed, {len(failures)} problem(s); manifest: {kinds}")
    if failures:
        print("\nFAIL:")
        for line in failures:
            print("  ", line)
        return 1
    print("PASS: every flagged template is excluded or reviewed")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", default="http://juice-shop:3000")
    ap.add_argument("--port", type=int, default=8899, help="local proxy port")
    ap.add_argument("--log", help="also write the captured requests here (JSON lines)")
    ap.add_argument("--static", action="store_true", help="read template YAML instead of dumping requests")
    ap.add_argument("--write-manifest", action="store_true",
                    help="with --static: rewrite passive_scope_manifest.json from the current templates (after reviewing the changes)")
    args = ap.parse_args()
    if args.static:
        return static_check(args.target, args.write_manifest)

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
            if cls in ("unusual header", "body on a read"):
                shown += "  headers: " + ", ".join(h.split(":", 1)[0] for h in req["headers"]) + f"; body {req['body'][:40]!r}"
            by_class.setdefault(cls, []).append(shown + (f"   [allowed - {why}]" if why else ""))
            if not why:
                failures.append(f"{cls}: {shown}")
    for cls in [*DECODED_PATTERNS, "filter bypass URL", "host header", "credentials",
                "state-changing method", "other host", "unusual header", "body on a read"]:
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

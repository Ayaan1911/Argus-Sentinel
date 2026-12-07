#!/usr/bin/env python3
"""Check a built frontend image keeps the API key out of the browser (audit AS-1).

    python scripts/check_frontend_image.py IMAGE                 # self-hosted image
    python scripts/check_frontend_image.py IMAGE --demo          # public demo image
    python scripts/check_frontend_image.py IMAGE --key-from-env-file .env

Self-hosted image, with a random canary key (plus the key in the env file, if
given; its value is never printed, only counts and 12-character hashes):
  1. no image layer contains a key value;
  2. no served file contains a key value, VITE_API_KEY, API_KEY or X-API-Key;
  3. the container refuses to start with the key unset, empty or unsafe;
  4. it runs as a non-root user, answers on 8080, serves the SPA for any path;
  5. through the proxy, the upstream receives the container's key even when the
     browser sends a different X-API-Key (compared by hash), and the key is
     added when the browser sends none.
Demo image (no proxy, no key): none of those names or values anywhere in the
image, non-root, serves the SPA, and /api is not proxied.

Needs Docker, and for step 5 an image with python (default python:3.11-slim).
"""
import argparse
import gzip
import hashlib
import io
import json
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

NAMES = (b"VITE_API_KEY", b"API_KEY", b"X-API-Key")
ECHO = (
    "import hashlib,http.server\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_GET(self):\n"
    "        k=self.headers.get('X-API-Key')\n"
    "        print('KEYHASH', hashlib.sha256(k.encode()).hexdigest()[:12] if k else 'none', flush=True)\n"
            "        self.send_response(200)\n"
    "        if self.path.endswith('/conflict'):\n"
    "            for k,v in (('X-Frame-Options','ALLOWALL'),('Content-Security-Policy','default-src *'),('X-Content-Type-Options','sniff'),('Cross-Origin-Resource-Policy','cross-origin')): self.send_header(k,v)\n"
    "        self.end_headers(); self.wfile.write(b'ok')\n"
    "    def log_message(self,*a): pass\n"
    "http.server.HTTPServer(('0.0.0.0',9000),H).serve_forever()\n"
)
failures: list[str] = []


def sh(*args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                          check=check, encoding="utf-8", errors="replace")


def ok(cond: bool, msg: str) -> None:
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)


def h12(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def count_in_layers(image: str, needles: list[bytes]) -> dict[bytes, int]:
    """Occurrences of each needle in every file of every layer of the image."""
    hits = {n: 0 for n in needles}
    with tempfile.TemporaryFile() as tmp:
        subprocess.run(["docker", "save", image], stdout=tmp, check=True, timeout=600)
        tmp.seek(0)
        with tarfile.open(fileobj=tmp, mode="r:") as outer:
            for member in outer:
                if not member.isfile():
                    continue
                raw = outer.extractfile(member).read()
                if raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                if member.name.endswith(".json") or member.name == "manifest.json":
                    for n in needles:  # image config and history are searched too
                        hits[n] += raw.count(n)
                    continue
                try:
                    inner = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
                except tarfile.TarError:
                    continue
                for f in inner:
                    if f.isfile():
                        data = inner.extractfile(f).read()
                        for n in needles:
                            hits[n] += data.count(n)
    return hits


def served_files_hits(container: str, needles: list[bytes]) -> dict[bytes, int]:
    out = subprocess.run(["docker", "cp", f"{container}:/usr/share/nginx/html/.", "-"], capture_output=True, check=True)
    hits = {n: 0 for n in needles}
    with tarfile.open(fileobj=io.BytesIO(out.stdout)) as t:
        for f in t:
            if f.isfile():
                data = t.extractfile(f).read()
                for n in needles:
                    hits[n] += data.count(n)
    return hits


def wait_http(url: str, headers: dict | None = None, tries: int = 30) -> int:
    for _ in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            return urllib.request.urlopen(req, timeout=3).status
        except urllib.error.HTTPError as e:
            return e.code
        except OSError:
            time.sleep(1)
    return 0


REQUIRED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
}


def check_headers(base: str) -> None:
    """The UI is served with a strict CSP and the usual hardening headers, and the
    served page pulls nothing from another origin (audit AS-9)."""
    resp = urllib.request.urlopen(base + "/", timeout=5)
    got = {k.lower(): v for k, v in resp.headers.items()}
    for name, want in REQUIRED_HEADERS.items():
        ok(got.get(name) == want, f"header {name}: {got.get(name)}")
    csp = got.get("content-security-policy", "")
    ok("default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp,
       "Content-Security-Policy restricts to 'self', no objects, no framing")
    ok("unsafe-inline" not in csp and "unsafe-eval" not in csp and "http" not in csp, "CSP allows no inline code, eval or other origins")
    ok("permissions-policy" in got, "Permissions-Policy is set")
    ok("server" not in got or "/" not in got["server"], f"server header shows no version ({got.get('server')})")
    html = resp.read().decode()
    ok("https://" not in html and "http://" not in html, "index.html references no other origin")


SEVEN = ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy",
         "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy")
API_CSP = "default-src 'none'; frame-ancestors 'none'"


def raw_request(base: str, payload: bytes) -> tuple[int, dict, str]:
    """Send bytes as they are (a malformed request needs no HTTP client) and read the response head."""
    host, port = base.removeprefix("http://").split(":")
    with socket.create_connection((host, int(port)), timeout=8) as sock:
        sock.sendall(payload)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    pairs = [ln.split(":", 1) for ln in lines[1:] if ":" in ln]
    headers: dict[str, list[str]] = {}
    for k, v in pairs:
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    return int(lines[0].split()[1]), headers, lines[0]


def check_seven(label: str, headers: dict, api: bool = False) -> None:
    """Each of the seven headers once, with our value (the API's CSP for /api/)."""
    once = all(len(headers.get(h, [])) == 1 for h in SEVEN)
    ok(once, f"{label}: all seven security headers, each exactly once")
    if once and api:
        ok(headers["content-security-policy"] == [API_CSP] and headers["x-frame-options"] == ["DENY"]
           and headers["x-content-type-options"] == ["nosniff"] and headers["cross-origin-resource-policy"] == ["same-origin"],
           f"{label}: our values, not the upstream's")


def check_error_paths(base: str, self_hosted: bool) -> None:
    """Every response nginx makes itself carries the headers, and nginx answers only the methods it should (AS-9, N-2)."""
    get = lambda path, extra=b"": raw_request(base, b"GET " + path + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + extra + b"\r\n")
    cases = [
        ("404 for a missing asset", get(b"/assets/nope.js"), 404),
        ("405 for TRACE", raw_request(base, b"TRACE / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), 405),
        ("405 for PUT", raw_request(base, b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), 405),
        ("405 for CONNECT", raw_request(base, b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), 405),
        ("414 for a URI of 9,000 bytes", get(b"/" + b"a" * 9000), 414),
        ("400 for a malformed request", raw_request(base, b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\nConnection: close\r\n\r\n"), 400),
        ("200 for the app", get(b"/"), 200),
    ]
    if self_hosted:
        cases += [
            ("301 for /api", raw_request(base, b"GET /api HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"), 301),
            ("413 for a 70 kB body", raw_request(base, b"POST /api/v1/scans/ HTTP/1.1\r\nHost: x\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n" + b"a" * 70000), 413),
        ]
    for label, (status, headers, line), want in cases:
        ok(status == want, f"{label}: {line}")
        check_seven(label, headers)
    if self_hosted:
        status, headers, _ = raw_request(base, b"GET /api HTTP/1.1\r\nHost: evil.example:9999\r\nConnection: close\r\n\r\n")
        loc = headers.get("location", [""])[0]
        ok(loc == "/api/", f"the /api redirect is relative and reflects neither the Host header nor the port ({loc!r})")
    ok(raw_request(base, b"TRACE / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")[0] == 405
       and raw_request(base, b"OPTIONS / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")[0] == 405,
       "TRACE and OPTIONS are refused")


def host_port(container: str) -> str:
    out = sh("port", container, "8080/tcp").stdout.split()[0]
    return out.replace("0.0.0.0", "127.0.0.1")


def check_demo(image: str, keys: list[bytes]) -> None:
    hits = count_in_layers(image, keys + list(NAMES))
    ok(all(v == 0 for v in hits.values()), f"no key value and none of VITE_API_KEY / API_KEY / X-API-Key anywhere in the demo image layers (hit counts {sorted(hits.values())})")
    name = f"chk-demo-{secrets.token_hex(3)}"
    sh("run", "-d", "--name", name, "-p", "127.0.0.1::8080", image)
    try:
        base = f"http://{host_port(name)}"
        ok(wait_http(base + "/") == 200, "demo image serves the SPA on 8080")
        ok(wait_http(base + "/scan/anything") == 200, "demo image serves the SPA for client-side routes")
        check_headers(base)
        ok(wait_http(base + "/api/v1/scans/") == 200 and b'id="root"' in urllib.request.urlopen(base + "/api/v1/scans/").read(),
           "demo image does not proxy /api (Caddy does)")
        ok(sh("exec", name, "id", "-u").stdout.strip() == "101", "demo image runs as uid 101")
        check_error_paths(base, self_hosted=False)
    finally:
        sh("rm", "-f", name, check=False)


def check_self_hosted(image: str, keys: list[bytes], upstream_image: str) -> None:
    canary = "canary-" + secrets.token_hex(24)
    needles = keys + [canary.encode()]
    hits = count_in_layers(image, needles)
    ok(all(v == 0 for v in hits.values()), f"no key value (canary or real) in any image layer or image config: {sorted(hits.values())}")

    for label, env in (("unset", []), ("empty", ["-e", "API_KEY="]), ("with ; in it", ["-e", "API_KEY=a;b"]),
                       ("with a quote", ["-e", 'API_KEY=a"b']), ("with a space", ["-e", "API_KEY=a b"]),
                       ("with $", ["-e", "API_KEY=a$b"])):
        r = sh("run", "--rm", *env, "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/etc/nginx/conf.d:uid=101,gid=101,mode=0755",
               image, check=False, timeout=60)
        ok(r.returncode != 0 and "ERROR" in r.stderr + r.stdout, f"container refuses to start with the key {label} (exit {r.returncode})")

    net, up, front = (f"chk-{secrets.token_hex(3)}" for _ in range(3))
    sh("network", "create", net)
    try:
        sh("run", "-d", "--name", up, "--network", net, "--network-alias", "echo", upstream_image, "python", "-u", "-c", ECHO)
        sh("run", "-d", "--name", front, "--network", net, "-p", "127.0.0.1::8080", "-e", f"API_KEY={canary}",
           "-e", "API_UPSTREAM=http://echo:9000", "--read-only", "--tmpfs", "/tmp",
           "--tmpfs", "/etc/nginx/conf.d:uid=101,gid=101,mode=0755", "--cap-drop", "ALL", image)
        base = f"http://{host_port(front)}"
        ok(wait_http(base + "/") == 200, "container starts with a valid key and serves the SPA on 8080")
        ok(wait_http(base + "/scan/any/route") == 200, "SPA fallback works for client-side routes")
        check_headers(base)
        ok(sh("exec", front, "id", "-u").stdout.strip() == "101", "runs as uid 101, not root")
        served = served_files_hits(front, needles + list(NAMES))
        ok(all(v == 0 for v in served.values()), "no key value and no VITE_API_KEY / API_KEY / X-API-Key in any served file")

        want = h12(canary)
        browser_sent = "browser-chose-" + secrets.token_hex(6)
        for headers, label in (({"X-API-Key": browser_sent}, "browser sends another key"), ({}, "browser sends none")):
            urllib.request.urlopen(urllib.request.Request(base + "/api/v1/scans/?limit=1", headers=headers), timeout=5)
        seen = [ln.split()[1] for ln in sh("logs", up).stdout.splitlines() if ln.startswith("KEYHASH")]
        ok(len(seen) == 2 and set(seen) == {want}, f"upstream got the container's key for both requests (sha256 {seen} vs {want}); "
                                                   f"the browser's own ({h12(browser_sent)}) never arrived")
        big = urllib.request.Request(base + "/api/v1/scans/", data=b"a" * 200_000, method="POST")
        try:
            urllib.request.urlopen(big, timeout=5)
            code = 200
        except urllib.error.HTTPError as e:
            code = e.code
        ok(code == 413, f"request bodies over 64k are refused by the proxy ({code})")
        check_error_paths(base, self_hosted=True)
        # /api/ responses: all seven, once each, and the upstream's own values (here hostile) are replaced.
        status, headers, line = raw_request(base, b"GET /api/v1/scans/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        ok(status == 200, f"proxied /api/ answers ({line})")
        check_seven("/api/ response from an upstream that sets none", headers, api=True)
        status, headers, _ = raw_request(base, b"GET /api/v1/conflict HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        check_seven("/api/ response from an upstream that sets hostile values", headers, api=True)
        bad = f"chk-bad-{secrets.token_hex(3)}"
        sh("run", "-d", "--name", bad, "-p", "127.0.0.1::8080", "-e", f"API_KEY={canary}", "-e", "API_UPSTREAM=http://127.0.0.1:1",
           "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/etc/nginx/conf.d:uid=101,gid=101,mode=0755", "--cap-drop", "ALL", image)
        try:
            bbase = f"http://{host_port(bad)}"
            wait_http(bbase + "/")
            status, headers, line = raw_request(bbase, b"GET /api/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            ok(status == 502, f"502 when the API is down: {line}")
            check_seven("502 when the API is down", headers, api=True)
        finally:
            sh("rm", "-f", bad, check=False)
        rendered = sh("exec", front, "cat", "/etc/nginx/conf.d/default.conf").stdout
        ok(canary in rendered and "proxy_set_header X-API-Key" in rendered, "the key exists only in the rendered runtime config")
    finally:
        sh("rm", "-f", front, up, check=False)
        sh("network", "rm", net, check=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--key-from-env-file", help="also search for the API_KEY value in this env file")
    ap.add_argument("--upstream-image", default="python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34")
    args = ap.parse_args()

    keys: list[bytes] = []
    if args.key_from_env_file:
        with open(args.key_from_env_file, encoding="utf-8") as f:
            m = re.search(r"^API_KEY=(\S+)$", f.read(), re.M)
        if m:
            keys.append(m.group(1).encode())
            print(f"also searching for the real key from {args.key_from_env_file} (sha256 {h12(m.group(1))}, value not printed)")
    (check_demo if args.demo else lambda i, k: check_self_hosted(i, k, args.upstream_image))(args.image, keys)
    print("\nFAILED: " + "; ".join(failures) if failures else "\nAll checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Break the egress guard on purpose and show the worker is still safe (audit N-11).

    python scripts/check_guard_failclosed.py --compose "docker compose" --api http://127.0.0.1:8000 [--env-file .env]

Run against a started stack. Two layers are checked:

  A. A guard that cannot load its allow list (an unresolvable name) stays up, closed
     (policy DROP, IPv4 and IPv6) and unhealthy; a worker forced into its namespace
     with --no-deps cannot reach the API, Redis, Postgres or the internet, while a
     control container on the same Docker network reaches all of them.
  B. A guard that has been tampered with after loading (no rules at all; the loopback
     rejection missing; the private-range and Docker-subnet rejections missing) is unhealthy, the worker's
     own self-test notices, and a real scan requested through the API is refused with a
     failed "firewall" stage and runs no scanner.

The key in --env-file is read here and sent as a header; it is never printed.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

BASE_COMPOSE_FILE = Path(__file__).resolve().parent.parent / "docker-compose.yml"
failures: list[str] = []
PROBE = r'''
import json, socket, sys
out = {}
for t in json.load(sys.stdin):
    host, port = t.rsplit(":", 1)
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, int(port))); out[t] = "connected"
    except OSError as e:
        out[t] = "blocked" if not isinstance(e, socket.timeout) else "timeout"
    finally:
        s.close()
print(json.dumps(out))
'''


def ok(cond: bool, msg: str) -> None:
    print(("ok   " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        failures.append(msg)


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def default_compose_files() -> list[str]:
    """The files `docker compose` itself would use with no -f: $COMPOSE_FILE, else docker-compose.yml and its override."""
    env = os.environ.get("COMPOSE_FILE")
    if env:
        return [f for f in env.split(os.environ.get("COMPOSE_PATH_SEPARATOR", os.pathsep)) if f]
    override = BASE_COMPOSE_FILE.with_name("docker-compose.override.yml")
    return [str(BASE_COMPOSE_FILE)] + ([str(override)] if override.is_file() else [])


def compose_command(compose: str) -> list[str]:
    """The compose command with its file list spelled out.

    `docker compose -f override.yml ...` ignores the files it would otherwise find, and this
    script always adds its own override. So unless --compose already names files, the files
    compose would have used go in first (CI passes plain "docker compose"; a local run that
    named its files hid this once).
    """
    cmd = shlex.split(compose)
    if any(a in ("-f", "--file") or a.startswith("--file=") or (a.startswith("-f") and len(a) > 2) for a in cmd):
        return cmd
    return [*cmd, *[x for f in default_compose_files() for x in ("-f", f)]]


class Stack:
    def __init__(self, compose: str, api: str, env_file: str | None):
        self.compose = compose_command(compose)
        self.api = api.rstrip("/")
        self.key = None
        if env_file:
            m = re.search(r"^API_KEY=(\S+)$", open(env_file, encoding="utf-8").read(), re.M)
            self.key = m.group(1) if m else None
        self.override = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)

    def dc(self, *args, check=False, timeout=300) -> subprocess.CompletedProcess:
        return run([*self.compose, "-f", self.override.name, *args], timeout=timeout)

    def set_guard_env(self, allow: str | None, refresh: str) -> None:
        with open(self.override.name, "w", encoding="utf-8") as f:
            f.write("services:\n  egress-guard:\n    environment:\n"
                    f"      EGRESS_REFRESH: \"{refresh}\"\n"
                    + (f"      EGRESS_ALLOW: \"{allow}\"\n" if allow else ""))

    def cid(self, service: str) -> str:
        r = self.dc("ps", "-aq", service)
        ids = r.stdout.split()
        if not ids:
            raise RuntimeError(
                f"no container found for service {service!r} (compose: {' '.join(self.compose)}; "
                f"exit {r.returncode}; {r.stderr.strip()[:200] or 'no error output'}). "
                "Is the stack up, and does --compose name the files it was started with?")
        return ids[0]

    def probe(self, container: str, targets: list[str]) -> dict:
        r = run(["docker", "exec", "-i", container, "python", "-I", "-c", PROBE], input=json.dumps(targets), timeout=120)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def networks(self, service: str) -> dict:
        return json.loads(run(["docker", "inspect", self.cid(service)]).stdout)[0]["NetworkSettings"]["Networks"]

    def control_probe(self, targets: list[str]) -> dict:
        """The same probe from a container with no firewall on the stack's data and egress networks."""
        image = run(["docker", "inspect", "-f", "{{.Config.Image}}", self.cid("worker")]).stdout.strip()
        nets = list(self.networks("egress-guard"))
        data = next(n for n in nets if n.endswith("_data"))
        egress = next((n for n in nets if n.endswith("_egress")), None)
        cid = run(["docker", "create", "-i", "--network", data, "--entrypoint", "python", image, "-I", "-c", PROBE]).stdout.strip()
        try:
            if egress:
                run(["docker", "network", "connect", egress, cid])
            r = run(["docker", "start", "-a", "-i", cid], input=json.dumps(targets), timeout=180)
        finally:
            run(["docker", "rm", "-f", cid])
        return json.loads(r.stdout.strip().splitlines()[-1])

    def guard_healthy(self) -> bool:
        return run(["docker", "exec", self.cid("egress-guard"), "/usr/local/bin/egress-check"]).returncode == 0

    def wait_healthy(self, tries=60) -> bool:
        for _ in range(tries):
            if self.guard_healthy():
                return True
            time.sleep(1)
        return False

    def wait_worker_ready(self, since: str, tries=90) -> bool:
        """The worker logs 'ready.' once it has passed its startup self-test and connected."""
        for _ in range(tries):
            logs = run(["docker", "logs", "--since", since, self.cid("worker")])
            if " ready." in logs.stdout + logs.stderr:
                return True
            time.sleep(1)
        return False

    def request(self, path, data=None):
        headers = {"Content-Type": "application/json", **({"X-API-Key": self.key} if self.key else {})}
        req = urllib.request.Request(self.api + path, data=json.dumps(data).encode() if data is not None else None, headers=headers)
        return json.load(urllib.request.urlopen(req, timeout=30))

    def refused_scan(self) -> dict:
        sid = self.request("/api/v1/scans/", {"target": "juice-shop", "audience": "student", "force_rescan": True})["id"]
        for _ in range(60):
            time.sleep(1)
            st = self.request(f"/api/v1/scans/{sid}/status")
            if st["status"] in ("completed", "failed"):
                return st
        return {"status": "timeout"}


def targets(stack: Stack) -> list[str]:
    api_ip = next(v["IPAddress"] for k, v in stack.networks("api").items() if k.endswith("_data"))
    return ["api:8000", f"{api_ip}:8000", "redis:6379", "db:5432", "1.1.1.1:443", "127.0.0.1:1"]


def scenario_unloadable_allowlist(stack: Stack) -> None:
    print("\n== A. the allow list cannot be resolved ==")
    stack.set_guard_env("nosuchhost:1 redis:6379 db:5432 juice-shop:*", "3600")
    stack.dc("up", "-d", "--no-deps", "egress-guard")
    guard = stack.cid("egress-guard")
    time.sleep(12)
    ok(not stack.guard_healthy(), "the guard is not healthy")
    ok(run(["docker", "inspect", "-f", "{{.State.Running}}", guard]).stdout.strip() == "true", "the guard stays up (closed), it does not exit and release the namespace")
    for tool in ("iptables", "ip6tables"):
        pol = run(["docker", "exec", guard, tool, "-S", "OUTPUT"]).stdout
        ok("-P OUTPUT DROP" in pol, f"{tool}: OUTPUT policy is DROP")
    stack.dc("up", "-d", "--no-deps", "worker")
    time.sleep(5)
    worker = stack.cid("worker")
    ts = targets(stack)
    got, ctl = stack.probe(worker, ts), stack.control_probe(ts)
    for t in ts:
        ok(got[t] != "connected", f"worker (unhealthy guard) cannot reach {t}: {got[t]}   [control: {ctl[t]}]")
    ok(all(ctl[t] == "connected" for t in ts[:5]), "control container on the same network reaches the API, Redis, Postgres and the internet")


def tamper(guard: str, how: str) -> None:
    sh = {
        "no rules at all": "for t in iptables ip6tables; do $t -F; $t -X EGRESS 2>/dev/null; $t -P OUTPUT ACCEPT; $t -P INPUT ACCEPT; done",
        "loopback rejection missing": "iptables -D EGRESS -d 127.0.0.0/8 -j REJECT",
        "private and Docker-subnet rejections missing": "for n in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 $(ip -4 route show | awk '$1 ~ /\\//{print $1}'); do iptables -D EGRESS -d $n -j REJECT; done",
    }[how]
    r = run(["docker", "exec", guard, "sh", "-c", sh])
    assert r.returncode == 0, r.stderr


def scenario_tampered(stack: Stack, how: str) -> None:
    print(f"\n== B. guard tampered with after loading: {how} ==")
    guard, worker = stack.cid("egress-guard"), stack.cid("worker")
    ok(stack.guard_healthy(), "guard healthy before")
    tamper(guard, how)
    ok(not stack.guard_healthy(), "the guard's healthcheck now fails")
    r = run(["docker", "exec", worker, "python", "-I", "-c",
             "import sys; sys.path.insert(0,'/app'); from app.egress_selftest import verify_egress_guard; verify_egress_guard()"])
    ok(r.returncode != 0 and "egress firewall is not in effect" in r.stderr, "the worker's self-test raises: " +
       (re.search(r"it could connect to ([^\n]*?)\. No scan", r.stderr) or re.search(r"(.{0,80})$", r.stderr.strip())).group(1))
    st = stack.refused_scan()
    ok(st["status"] == "failed", f"a scan requested through the API ends 'failed' ({st['status']})")
    fw = (st.get("stage_status") or {}).get("firewall", {})
    ok(fw.get("status") == "failed" and set(st.get("stage_status", {})) == {"firewall"},
       "its only stage is a failed 'firewall' stage and it has no findings (%s): " % st.get("finding_count") + str(fw.get("detail", ""))[:140])
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stack.dc("restart", "egress-guard")
    stack.dc("up", "-d", "--wait", "--no-deps", "egress-guard", "worker")
    ok(stack.wait_healthy() and stack.wait_worker_ready(since), "guard restored, worker back and ready")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compose", default="docker compose")
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--env-file")
    args = ap.parse_args()
    stack = Stack(args.compose, args.api, args.env_file)
    try:
        stack.set_guard_env(None, "3600")           # no automatic re-load while we tamper
        stack.dc("up", "-d", "--wait", "egress-guard", "worker")
        ok(stack.wait_healthy() and stack.wait_worker_ready("1m"), "stack up, guard healthy, worker ready")
        for how in ("no rules at all", "loopback rejection missing", "private and Docker-subnet rejections missing"):
            scenario_tampered(stack, how)
        scenario_unloadable_allowlist(stack)
    finally:
        stack.set_guard_env(None, "10")
        r = stack.dc("up", "-d", "--wait", "egress-guard", "worker")
        ok(r.returncode == 0 and stack.wait_healthy(), "stack restored to its normal configuration")
    print("\nFAILED: " + "; ".join(failures) if failures else "\nAll checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

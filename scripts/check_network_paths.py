#!/usr/bin/env python3
"""Try every network path between the stack's containers, from inside each one (audit N-4).

    python scripts/check_network_paths.py --project argus-sentinel          # self-hosted
    python scripts/check_network_paths.py --project argus-demo --demo       # public demo overlay

Run against a started stack. For each container it opens real TCP connections to the others
and to the internet and compares the result with what the design allows:

  frontend  -> api only; not Postgres, Redis, Juice Shop or the worker's guard
  api       -> Postgres and Redis; not Juice Shop
  db, redis -> nothing outside their internal network (no internet, no frontend, no Juice Shop)
  juice-shop-> nothing at all (internal network, only the guard shares it)
  worker    -> Redis, Postgres, Juice Shop and the internet (not the demo's), and refused the
               API, loopback and the rest (the egress guard; see check_egress_guard.py)

A path that is open only because two containers share a network (api <-> frontend, db <-> redis)
is printed but not judged. Nothing here sends a password or reads data: it only connects.
"""
import argparse
import subprocess
import sys

failures: list[str] = []
PY = ("import socket,sys\n"
      "s=socket.socket(); s.settimeout(3)\n"
      "try:\n s.connect((sys.argv[1], int(sys.argv[2]))); print('open')\n"
      "except OSError as e:\n print('closed')\n")
NODE = ("const s=require('net').connect({host:process.argv[1],port:+process.argv[2],timeout:3000});"
        "s.on('connect',()=>{console.log('open');process.exit()});"
        "s.on('error',()=>{console.log('closed');process.exit()});s.on('timeout',()=>{console.log('closed');process.exit()})")


def docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")


def container(project: str, service: str) -> str:
    out = docker("ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
                 "--filter", f"label=com.docker.compose.service={service}").stdout.split()
    if not out:
        sys.exit(f"no running container for service {service} in project {project}")
    return out[0]


def can_connect(cid: str, kind: str, host: str, port: int) -> bool:
    if kind == "python":
        r = docker("exec", cid, "python", "-I", "-c", PY, host, str(port))
    elif kind == "node":
        r = docker("exec", cid, "/nodejs/bin/node", "-e", NODE, host, str(port))   # distroless: not on PATH
        if r.returncode != 0 and not r.stdout.strip():
            sys.exit(f"cannot run the probe in {cid}: {r.stderr.strip()[:120]}")
    else:  # busybox nc
        return docker("exec", cid, "nc", "-z", "-w", "3", host, str(port)).returncode == 0
    return r.stdout.strip() == "open"


def check(label: str, got: bool, want: bool | None) -> None:
    mark = "open  " if got else "closed"
    if want is None:
        print(f"info {mark} {label}")
        return
    good = got == want
    print(("ok   " if good else "FAIL ") + f"{mark} {label} (expected {'open' if want else 'closed'})")
    if not good:
        failures.append(label)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True, help="the Compose project name")
    ap.add_argument("--demo", action="store_true", help="the public demo: the worker has no route to the internet")
    args = ap.parse_args()
    ids = {s: container(args.project, s) for s in ("frontend", "api", "db", "redis", "juice-shop", "worker")}
    kinds = {"frontend": "nc", "api": "python", "db": "nc", "redis": "nc", "juice-shop": "node", "worker": "python"}
    targets = {"api": ("api", 8000), "db": ("db", 5432), "redis": ("redis", 6379), "juice-shop": ("juice-shop", 3000),
               "frontend": ("frontend", 8080), "internet": ("1.1.1.1", 443)}
    # who -> {target: expected open?}; None = open only because they share a network, not judged
    expect = {
        "frontend": {"api": True, "db": False, "redis": False, "juice-shop": False, "internet": None},
        "api": {"db": True, "redis": True, "juice-shop": False, "frontend": None, "internet": None},
        "db": {"api": None, "redis": None, "juice-shop": False, "frontend": False, "internet": False},
        "redis": {"api": None, "db": None, "juice-shop": False, "frontend": False, "internet": False},
        "juice-shop": {"api": False, "db": False, "redis": False, "frontend": False, "internet": False},
        "worker": {"db": True, "redis": True, "juice-shop": True, "api": False, "frontend": False,
                   "internet": not args.demo},
    }
    for who, paths in expect.items():
        print(f"== from {who}")
        for target, want in paths.items():
            host, port = targets[target]
            check(f"{who} -> {target} ({host}:{port})", can_connect(ids[who], kinds[who], host, port), want)
    print("\nFAILED: " + "; ".join(failures) if failures else "\nAll checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

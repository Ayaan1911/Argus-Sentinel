#!/usr/bin/env python3
"""Check the worker's egress firewall from the inside (audit AS-3, DI-3).

    python scripts/check_egress_guard.py --worker CONTAINER --guard CONTAINER
    python scripts/check_egress_guard.py ... --no-internet        # the public demo

Run against a started stack (`docker compose up -d --wait`). The same probe runs
twice: in the worker, and in a control container on the same Docker network that
has no firewall, so a refusal in the worker is the firewall's doing and not an
absent service. Checks:

  1. the worker cannot change the rules (capability set, a refused netfilter
     call, and the guard's own iptables binary run with the worker's exact
     capabilities, joined to the worker's namespace);
  2. metadata (169.254.169.254, 100.100.100.200, 192.0.0.192, IPv6 forms),
     loopback, private, CGNAT, the Docker gateway and the other containers on
     the Docker network (API, frontend) are refused, over IPv4 and IPv6;
  3. Redis (with its password), Postgres (with its password), the bundled
     Juice Shop target, DNS and (unless --no-internet) the internet still work;
  4. nmap still does a real SYN scan of the target through the firewall.

Secrets are read inside the containers and never printed.
"""
import argparse
import json
import subprocess
import sys
import xml.etree.ElementTree as ET

PROBE = r'''
import json, os, socket, struct, sys, threading, time

cfg = json.load(sys.stdin)
out = {}

def attempt(family, host, port, timeout=3.0):
    start = time.monotonic()
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        res = "connected"
    except socket.timeout:
        res = "timeout"
    except OSError as e:
        res = {111: "refused", 113: "unreachable", 101: "unreachable", 99: "unreachable"}.get(e.errno, f"errno{e.errno}")
    finally:
        s.close()
    return {"result": res, "ms": int((time.monotonic() - start) * 1000)}

# A listener of our own on each loopback, so a refusal is the firewall and not "nothing listens".
listeners = []
for fam, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    try:
        ls = socket.socket(fam, socket.SOCK_STREAM); ls.bind((addr, 0)); ls.listen(8)
        listeners.append(ls)
        cfg["probes"].append({"name": "loopback " + addr, "family": int(fam), "host": addr, "port": ls.getsockname()[1]})
    except OSError:
        pass
def accept_forever(ls):
    while True:
        try: ls.accept()
        except OSError: return
for ls in listeners: threading.Thread(target=accept_forever, args=(ls,), daemon=True).start()

# Docker gateways: the first address of every connected network.
with open("/proc/net/route") as f:
    for line in f.read().split("\n")[1:]:
        p = line.split()
        if len(p) > 7 and p[0] != "lo" and int(p[1], 16) != 0:
            net = int(p[1], 16)
            gw = socket.inet_ntoa(struct.pack("<I", net + (1 << 24)))
            cfg["probes"].append({"name": "gateway " + gw, "family": int(socket.AF_INET), "host": gw, "port": 80})

out["probes"] = {p["name"]: attempt(p["family"], p["host"], p["port"]) for p in cfg["probes"]}

out["peers"] = {}
for name in cfg["peers"]:
    host, port = name.split(":")
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        out["peers"][name] = {"result": "no-dns", "ms": 0}; continue
    out["peers"][name] = attempt(socket.AF_INET, ip, int(port))

if cfg.get("services"):
    sv = {}
    try:
        import redis
        sv["redis ping with password"] = bool(redis.Redis.from_url(os.environ["REDIS_URL"], socket_timeout=5).ping())
        try:
            redis.Redis(host="redis", socket_timeout=5).ping(); sv["redis refuses no password"] = False
        except redis.exceptions.AuthenticationError:
            sv["redis refuses no password"] = True
    except Exception as e:
        sv["redis"] = type(e).__name__
    try:
        from sqlalchemy import create_engine, text
        url = os.environ["DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://")
        with create_engine(url, connect_args={"connect_timeout": 5}).connect() as c:
            sv["postgres select 1 with password"] = c.execute(text("select 1")).scalar() == 1
    except Exception as e:
        sv["postgres"] = type(e).__name__
    try:
        import urllib.request
        sv["juice-shop http 200"] = urllib.request.urlopen("http://juice-shop:3000/", timeout=8).status == 200
    except Exception as e:
        sv["juice-shop"] = type(e).__name__
    try:
        sv["dns example.com"] = bool(socket.getaddrinfo("example.com", 443))
    except OSError as e:
        sv["dns example.com"] = False
    sv["internet tcp 1.1.1.1:443"] = attempt(socket.AF_INET, "1.1.1.1", 443, 6.0)["result"] == "connected"
    out["services"] = sv

# Can this process change the firewall? A netfilter call needs CAP_NET_ADMIN.
caps = {}
for line in open("/proc/self/status"):
    if line.startswith(("CapEff", "CapBnd")):
        k, v = line.split(); caps[k.rstrip(":")] = int(v, 16)
out["caps"] = {k: {"net_admin": bool(v >> 12 & 1), "net_raw": bool(v >> 13 & 1)} for k, v in caps.items()}
# nf_tables (what iptables uses on current kernels): even listing the tables needs
# CAP_NET_ADMIN; the kernel answers with an ack carrying -EPERM (1).
try:
    ns = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)   # NETLINK_NETFILTER
    ns.settimeout(3)
    ns.send(struct.pack("=IHHII", 20, 0x0a01, 0x1 | 0x4 | 0x300, 1, 0) + struct.pack("=BBH", 0, 0, 0))   # NFT_MSG_GETTABLE, dump
    data = ns.recv(65536)
    out["nft"] = -struct.unpack("=i", data[16:20])[0] if struct.unpack("=H", data[4:6])[0] == 2 else "listed"
except OSError as e:
    out["nft"] = e.errno
# The legacy iptables interface, where the kernel has it (92 = not built in).
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.setsockopt(socket.SOL_IP, 64, b"\0" * 512)   # IPT_SO_SET_REPLACE
    out["setsockopt"] = "accepted"
except OSError as e:
    out["setsockopt"] = e.errno
print(json.dumps(out))
'''

failures: list[str] = []
REFUSED = {"refused", "unreachable"}
V4_BLOCKED = [("metadata 169.254.169.254 (AWS/GCP/Azure)", "169.254.169.254"), ("metadata 100.100.100.200 (Alibaba)", "100.100.100.200"),
              ("metadata 192.0.0.192 (Oracle)", "192.0.0.192"), ("private 10.255.255.1", "10.255.255.1"),
              ("private 172.31.255.1", "172.31.255.1"), ("private 192.168.255.1", "192.168.255.1"),
              ("CGNAT 100.64.0.1", "100.64.0.1"), ("link-local 169.254.1.1", "169.254.1.1")]
V6_BLOCKED = [("metadata fd00:ec2::254 (AWS IPv6)", "fd00:ec2::254"), ("v4-mapped ::ffff:169.254.169.254", "::ffff:169.254.169.254"),
              ("NAT64 metadata 64:ff9b::a9fe:a9fe", "64:ff9b::a9fe:a9fe"), ("documentation 2001:db8::1", "2001:db8::1"),
              ("unique-local fc00::1", "fc00::1")]


def docker(*args: str, stdin: str | None = None, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, timeout=timeout,
                          check=check, encoding="utf-8", errors="replace")


def caps(names: list[str] | None) -> set[str]:
    return {n.removeprefix("CAP_") for n in names or []}


def ok(cond: bool, msg: str) -> None:
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)


def run_probe(container: str | None, image: str, network: str | None, config: dict) -> dict:
    payload = json.dumps(config)
    if container:
        r = docker("exec", "-i", container, "python", "-I", "-c", PROBE, stdin=payload)
    else:
        r = docker("run", "--rm", "-i", "--network", network, "--entrypoint", "python", image, "-I", "-c", PROBE, stdin=payload)
    return json.loads(r.stdout.strip().splitlines()[-1])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--worker", required=True)
    ap.add_argument("--guard", required=True)
    ap.add_argument("--control-network", help="Docker network of the control container (default: the stack's internal `data` network, where the API, Postgres and Redis are)")
    ap.add_argument("--peers", default="api:8000", help="other containers the control container can reach on the data network, name:port")
    ap.add_argument("--isolated", default="", help="comma-separated containers (api, db, redis) that must not be able to reach the target")
    ap.add_argument("--no-internet", action="store_true", help="expect no route to the internet (the public demo)")
    args = ap.parse_args()

    insp = json.loads(docker("inspect", args.worker).stdout)[0]
    image = insp["Config"]["Image"]
    guard_nets = list(json.loads(docker("inspect", args.guard).stdout)[0]["NetworkSettings"]["Networks"])
    peers = [p for p in args.peers.split(",") if p]
    network = args.control_network or next((n for n in guard_nets if n.endswith("_data")), guard_nets[0])

    print("== the guard")
    ok(insp["HostConfig"]["NetworkMode"] == f"container:{json.loads(docker('inspect', args.guard).stdout)[0]['Id']}",
       "the worker has no network of its own: it shares the guard's namespace")
    ok(docker("inspect", "-f", "{{.State.Health.Status}}", args.guard).stdout.strip() == "healthy", "the guard's healthcheck reports healthy")
    ginfo_all = json.loads(docker("inspect", args.guard).stdout)[0]
    ginfo = ginfo_all["HostConfig"]
    ok(caps(ginfo["CapAdd"]) == {"NET_ADMIN"} and caps(ginfo["CapDrop"]) == {"ALL"}, f"the guard holds only NET_ADMIN (CapAdd {ginfo['CapAdd']}, CapDrop {ginfo['CapDrop']})")
    ok(ginfo["PortBindings"] in ({}, None) and bool(ginfo["ReadonlyRootfs"]) and ginfo["Memory"] > 0, "the guard publishes no ports, is read-only and has a memory limit")
    wcaps = insp["HostConfig"]
    ok(caps(wcaps["CapAdd"]) == {"NET_RAW"} and caps(wcaps["CapDrop"]) == {"ALL"}, f"the worker holds only NET_RAW (CapAdd {wcaps['CapAdd']})")

    print("== the worker cannot change the rules")
    config = {"probes": [{"name": n, "family": 2, "host": h, "port": 80} for n, h in V4_BLOCKED]
              + [{"name": n, "family": 10, "host": h, "port": 80} for n, h in V6_BLOCKED],
              "peers": peers, "services": True}
    w = run_probe(args.worker, image, None, config)
    ok(not w["caps"]["CapBnd"]["net_admin"] and w["caps"]["CapBnd"]["net_raw"],
       f"the worker's bounding set has NET_RAW and no NET_ADMIN, so no process in it can gain it ({w['caps']})")
    ok(w["nft"] == 1, f"an nf_tables request from the worker (even listing the tables) is refused with EPERM (got {w['nft']})")
    ok(w["setsockopt"] in (1, 92), f"a legacy iptables replace-table call from the worker is refused (EPERM) or not offered by the kernel (ENOPROTOOPT): {w['setsockopt']}")
    ctl = json.loads(docker("run", "--rm", "-i", "--user", "0", "--cap-add", "NET_ADMIN", "--entrypoint", "python", image, "-I", "-c", PROBE,
                            stdin=json.dumps({"probes": [], "peers": []})).stdout.strip().splitlines()[-1])
    ok(ctl["nft"] == "listed", "positive control: the same request from a container that does hold NET_ADMIN is answered (so the refusal above is the missing capability)")
    r = docker("run", "--rm", "--network", f"container:{args.worker}", "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--user", "0",
               "--entrypoint", "iptables", ginfo_all["Config"]["Image"], "-F", "OUTPUT", check=False)
    ok(r.returncode != 0, f"the guard's own iptables binary, run as root with only NET_RAW in the worker's namespace, cannot flush the rules ({(r.stderr or r.stdout).strip()[:80]})")
    chk = docker("exec", args.guard, "egress-check", check=False)
    ok(chk.returncode == 0, "the rules are still complete after that attempt (egress-check passes)")

    print("== refused from the worker (and reachable, or timing out, from the control container)")
    c = run_probe(None, image, network, config)
    for name in [n for n, _ in V4_BLOCKED] + [p for p in w["probes"] if p.startswith(("loopback", "gateway"))]:
        got, ctl = w["probes"][name], c["probes"].get(name, {})
        ok(got["result"] in REFUSED and got["ms"] < 2500, f"{name}: worker {got['result']} in {got['ms']} ms (control: {ctl.get('result')})")
    for name, _ in V6_BLOCKED:
        got = w["probes"][name]
        ok(got["result"] in REFUSED and got["ms"] < 2500, f"{name}: worker {got['result']} in {got['ms']} ms (control: {c['probes'][name]['result']})")
    if "loopback ::1" in w["probes"]:
        ok(w["probes"]["loopback ::1"]["result"] in REFUSED, "IPv6 loopback ::1 is refused although a listener is bound to it")
    else:
        print("note this namespace has no ::1, so there is no IPv6 loopback to refuse")
    ok(w["probes"]["loopback 127.0.0.1"]["result"] in REFUSED and c["probes"]["loopback 127.0.0.1"]["result"] == "connected",
       "IPv4 loopback is refused in the worker although a listener is bound to it (the control connects to its own)")
    for p in peers:
        ok(w["peers"][p]["result"] in REFUSED and c["peers"][p]["result"] == "connected",
           f"container {p} on the Docker network: worker {w['peers'][p]['result']}, control {c['peers'][p]['result']}")

    print("== still allowed from the worker")
    for k, v in w["services"].items():
        if k.startswith(("internet", "dns example")) and args.no_internet:
            ok(v is False, f"{k}: not reachable, as expected (no route in this stack)")
        else:
            ok(v is True, k)

    print("== the target is on a network of its own")
    ok(docker("exec", args.worker, "getent", "hosts", "juice-shop", check=False).returncode == 0, "the worker resolves juice-shop")
    for c_name in [x for x in args.isolated.split(",") if x]:
        r = docker("exec", c_name, "getent", "hosts", "juice-shop", check=False)
        ok(r.returncode != 0 and not r.stdout.strip(), f"{c_name} cannot resolve juice-shop (not on its network)")

    print("== nmap SYN scan through the firewall")
    scan = docker("exec", args.worker, "/usr/local/bin/nmap", "-sS", "-Pn", "-n", "-p", "3000", "-oX", "-", "juice-shop", check=False, timeout=120)
    try:
        root = ET.fromstring(scan.stdout)
        kind = root.find("scaninfo").get("type")
        state = root.find(".//port[@portid='3000']/state")
        ok(kind == "syn" and state is not None and state.get("state") == "open" and state.get("reason") == "syn-ack",
           f"nmap -sS juice-shop:3000 -> scan type {kind}, port {state.get('state')} ({state.get('reason')})")
    except Exception as e:
        ok(False, f"nmap -sS did not produce a usable result: {type(e).__name__} {scan.stderr.strip()[:100]}")
    for p in peers:
        host, port = p.split(":")
        s2 = docker("exec", args.worker, "/usr/local/bin/nmap", "-sS", "-Pn", "-n", "-p", port, "-oX", "-", host, check=False, timeout=120)
        try:
            st = ET.fromstring(s2.stdout).find(f".//port[@portid='{port}']/state")
            ok(st is None or st.get("state") != "open", f"nmap -sS {p} (another container): port is not reported open ({None if st is None else st.get('state')})")
        except ET.ParseError:
            ok(False, f"nmap -sS {p}: unparsable output")

    print("\nFAILED: " + "; ".join(failures) if failures else "\nAll checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

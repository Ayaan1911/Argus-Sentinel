"""Fail CI if the public demo loses its network isolation or private ports."""
import json
import os
import sys


compose = json.load(sys.stdin)
services = compose["services"]
assert "private" not in compose["networks"]
# The worker has no network of its own: it shares the egress guard's (AS-3), which
# sits on the two internal networks and holds the only NET_ADMIN.
assert services["worker"]["network_mode"] == "service:egress-guard"
assert not services["worker"].get("networks")
# Without an `egress` network the worker has no route to the internet at all in the demo.
assert set(services["egress-guard"]["networks"]) == {"data", "target"}
assert compose["networks"]["data"]["internal"] is True
assert services["egress-guard"]["cap_add"] == ["NET_ADMIN"] and services["egress-guard"]["cap_drop"] == ["ALL"]
assert services["worker"]["cap_add"] == ["NET_RAW"]
assert not services["egress-guard"].get("ports")
# DI-3: Juice Shop alone on its own internal network; nothing else but the guard joins it.
assert compose["networks"]["target"]["internal"] is True
assert set(services["juice-shop"]["networks"]) == {"target"}
assert [n for n, s in services.items() if "target" in (s.get("networks") or {})] == ["egress-guard", "juice-shop"]
# N-4: who shares a network with whom. The frontend (and Caddy) reach only the API; Postgres and
# Redis are on an internal network the frontend is not on.
members = {n: sorted(name for name, sv in services.items() if n in (sv.get("networks") or {})) for n in compose["networks"]}
assert members == {"web": ["api", "caddy", "frontend"], "data": ["api", "db", "egress-guard", "redis"],
                   "target": ["egress-guard", "juice-shop"]}, members
prefix = os.environ.get("DEMO_SUBNET_PREFIX", "172.31.245")
assert services["caddy"]["networks"]["web"]["ipv4_address"] == f"{prefix}.254"
assert f"--forwarded-allow-ips {prefix}.254" in " ".join(services["api"]["command"])
assert all(not services[name].get("ports") for name in (
    "api", "worker", "frontend", "db", "redis", "juice-shop"
))
assert services["api"]["environment"]["DEMO_MODE"] == "true"
assert services["worker"]["environment"]["DEMO_MODE"] == "true"
assert {p["published"] for p in services["caddy"]["ports"]} == {"80", "443"}
# AS-1: no API key may be baked into the static demo build or sit in its container.
assert not any("KEY" in k for k in services["frontend"]["build"].get("args", {}))
assert "API_KEY" not in (services["frontend"].get("environment") or {})
print("Demo Compose isolation verified")

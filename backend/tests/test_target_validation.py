"""SSRF target validation (audit AS-2/AS-3): every blocked range and numeric
spelling, hostnames that resolve to blocked addresses, and discovered
subdomains re-screened at each scanner handoff. No Docker or network needed:
the resolver is replaced, and for IP literals it must never be called."""
import asyncio
import ipaddress
import socket
from unittest.mock import AsyncMock, patch

import pytest

from app.config import settings
from app.scanners.utils import TargetRejected, is_internal_ip, normalize_target
from app.schemas.scan import validate_scan_target

PUBLIC_V4, PUBLIC_V6 = "93.184.216.34", "2606:4700:4700::1111"


def _records(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 0))
            for ip in ips]


@pytest.fixture()
def dns(monkeypatch):
    """host -> list of IPs; an unknown host fails like NXDOMAIN. Mutate the
    returned dict to change DNS mid-test."""
    answers: dict[str, list[str]] = {}

    def resolve(host, *_args, **_kwargs):
        if host not in answers:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return _records(*answers[host])

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    return answers


@pytest.fixture()
def no_dns(monkeypatch):
    def forbidden(*_a, **_k):
        raise AssertionError("an IP literal must be judged without any DNS lookup")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def _dec(ip):
    return str(int(ipaddress.IPv4Address(ip)))


BLOCKED_IPV4 = [
    "0.0.0.0", "0.1.2.3", "0.255.255.255",                      # 0.0.0.0/8
    "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",  # RFC 1918
    "100.64.0.0", "100.64.0.1", "100.100.100.200", "100.127.255.255",  # CGNAT, Alibaba metadata
    "127.0.0.1", "127.255.255.254",
    "169.254.0.1", "169.254.169.254",                           # link-local, AWS/GCP/Azure metadata
    "192.0.0.0", "192.0.0.192", "192.0.0.255",                  # 192.0.0.0/24, Oracle metadata
    "192.0.2.1", "198.51.100.1", "203.0.113.1",                 # documentation
    "198.18.0.1", "198.19.255.255",                             # benchmarking
    "192.88.99.1",
    "224.0.0.1", "239.255.255.255",                             # multicast
    "240.0.0.1", "255.255.255.255",                             # reserved, broadcast
]
BLOCKED_IPV6 = [
    "::1", "::",
    "fc00::1", "fd00:ec2::254", "fdff:ffff::1",                 # fc00::/7, AWS IPv6 metadata
    "fe80::1", "fe80::1%eth0", "febf::1",                       # fe80::/10
    "fec0::1",
    "ff02::1", "ff00::",                                        # multicast
    "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
    "::ffff:7f00:1", "::ffff:8.8.8.8",                          # IPv4-mapped, refused wholesale
    "::127.0.0.1",                                              # IPv4-compatible
    "64:ff9b::7f00:1", "2002:7f00:1::", "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # NAT64, 6to4, Teredo
    "2001:db8::1", "100::1",
]


@pytest.mark.parametrize("ip", BLOCKED_IPV4)
def test_blocked_ipv4_literal_is_rejected(ip, no_dns):
    with pytest.raises(TargetRejected) as e:
        validate_scan_target(ip)
    assert e.value.reason == "blocked_address"
    assert is_internal_ip(ip)


@pytest.mark.parametrize("ip", BLOCKED_IPV6)
def test_blocked_ipv6_literal_is_rejected_bare_and_bracketed(ip, no_dns):
    for form in (ip, f"[{ip}]"):
        with pytest.raises(TargetRejected) as e:
            validate_scan_target(form)
        assert e.value.reason == "blocked_address"
    assert is_internal_ip(ip)


@pytest.mark.parametrize("spelling", [
    _dec("127.0.0.1"), _dec("169.254.169.254"), _dec("100.100.100.200"), _dec("192.0.0.192"),
    "0x7f000001", "0x7f.0.0.1", "0x7F.0X0.0.1", "0xa9fea9fe",
    "0177.0.0.1", "017700000001", "0251.0376.0251.0376",
    "127.1", "127.0.1", "10.1", "0", "0.0",
    "1.2.3.4.5", "010.0.0.1", "127.0.0.01", "http://2130706433/", "2130706433:8080",
])
def test_ambiguous_ipv4_spellings_are_rejected_without_resolving(spelling, no_dns):
    with pytest.raises(TargetRejected) as e:
        validate_scan_target(spelling)
    assert e.value.reason == "invalid"


def test_non_ascii_hostname_is_rejected_without_resolving(no_dns):
    # NFKC folding in the idna codec would turn these into 127.0.0.1
    for host in ("１２７.0.0.1", "127。0。0。1", "exаmple.com"):
        with pytest.raises(TargetRejected) as e:
            validate_scan_target(host)
        assert e.value.reason == "invalid"


@pytest.mark.parametrize("target", [PUBLIC_V4, "8.8.8.8", "100.63.255.255", "100.128.0.0",
                                    "169.253.255.255", "192.0.1.1", "[" + PUBLIC_V6 + "]", PUBLIC_V6])
def test_public_literals_are_accepted(target, no_dns):
    assert validate_scan_target(target) == normalize_target(target)
    assert not is_internal_ip(normalize_target(target))


def test_normalize_target_keeps_the_ipv6_literal(no_dns):
    assert normalize_target("[FD00:EC2::254]:8080/x") == "fd00:ec2::254"
    assert normalize_target("FD00:EC2::254") == "fd00:ec2::254"
    assert normalize_target("EXAMPLE.com:8080/path") == "example.com"


# --- hostnames: every A and AAAA record must be public ---

@pytest.mark.parametrize("blocked", ["127.0.0.1", "169.254.169.254", "100.100.100.200", "192.0.0.192",
                                     "10.1.2.3", "0.0.0.0", "::1", "fd00:ec2::254", "fe80::1",
                                     "::ffff:10.0.0.1"])
def test_hostname_resolving_to_a_blocked_address_is_rejected(dns, blocked):
    dns["evil.example.com"] = [blocked]
    with pytest.raises(TargetRejected) as e:
        validate_scan_target("evil.example.com")
    assert e.value.reason == "blocked_address"
    assert blocked in str(e.value)


@pytest.mark.parametrize("records", [
    [PUBLIC_V4, "169.254.169.254"],            # good A, bad A
    ["169.254.169.254", PUBLIC_V4],            # order must not matter
    [PUBLIC_V4, "fd00:ec2::254"],              # good A, bad AAAA
    [PUBLIC_V6, "100.100.100.200"],            # good AAAA, bad A
    [PUBLIC_V4, PUBLIC_V6, "::ffff:127.0.0.1"],
])
def test_hostname_with_one_blocked_record_is_rejected(dns, records):
    dns["mixed.example.com"] = records
    with pytest.raises(TargetRejected) as e:
        validate_scan_target("mixed.example.com")
    assert e.value.reason == "blocked_address"


def test_hostname_with_only_public_records_is_accepted(dns):
    dns["good.example.com"] = [PUBLIC_V4, PUBLIC_V6]
    assert validate_scan_target("Good.Example.com.") == "good.example.com"


def test_unresolvable_hostname_is_rejected_with_its_own_reason(dns):
    with pytest.raises(TargetRejected) as e:
        validate_scan_target("nxdomain.example.com")
    assert e.value.reason == "unresolvable"


def test_localhost_and_the_bundled_target(dns):
    dns["localhost"] = ["127.0.0.1", "::1"]
    with pytest.raises(TargetRejected):
        validate_scan_target("localhost")
    assert validate_scan_target("juice-shop") == "juice-shop"  # deliberate exception, never resolved


def test_demo_mode_still_allows_only_the_bundled_target(dns, monkeypatch):
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    dns["good.example.com"] = [PUBLIC_V4]
    assert validate_scan_target("juice-shop") == "juice-shop"
    with pytest.raises(ValueError):
        validate_scan_target("good.example.com")


# --- the API accepts the same rules ---

@pytest.mark.parametrize("target", ["100.100.100.200", "192.0.0.192", "[fd00:ec2::254]",
                                    "[::ffff:127.0.0.1]", "2130706433", "0x7f.1", "bad..name"])
def test_scan_create_schema_rejects_what_needs_no_dns(target, no_dns):
    from pydantic import ValidationError

    from app.schemas.scan import ScanCreate

    with pytest.raises(ValidationError):
        ScanCreate(target=target)


def test_scan_create_schema_does_not_resolve_names(no_dns):
    from app.schemas.scan import ScanCreate

    assert ScanCreate(target="Example.COM").target == "example.com"  # the route resolves, in a thread


def test_the_route_resolves_off_the_event_loop_and_refuses_with_a_422(dns, monkeypatch):
    import asyncio
    import threading

    from fastapi.exceptions import RequestValidationError

    from app.routers.scans import resolve_target

    dns["metadata.example.com"] = ["169.254.169.254"]
    dns["good.example.com"] = [PUBLIC_V4]
    seen = []
    real = socket.getaddrinfo

    def spy(*a, **k):
        seen.append(threading.current_thread() is threading.main_thread())
        return real(*a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", spy)

    async def go():
        await resolve_target("good.example.com")
        with pytest.raises(RequestValidationError) as e:
            await resolve_target("metadata.example.com")
        return e.value.errors()[0]

    err = asyncio.run(go())
    assert seen == [False, False], "getaddrinfo ran on the event loop's own thread"
    assert err["loc"] == ("body", "target") and "169.254.169.254" in err["msg"]


def test_a_resolver_that_never_answers_is_a_422_after_the_deadline_and_the_loop_stays_free(dns, monkeypatch):
    import asyncio
    import threading
    import time

    from fastapi.exceptions import RequestValidationError

    import app.routers.scans as scans

    release = threading.Event()
    monkeypatch.setattr(scans, "DNS_TIMEOUT_SECONDS", 0.3)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: release.wait(5) or [])

    async def go():
        ticks = 0

        async def heartbeat():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.02)
                ticks += 1

        beat = asyncio.create_task(heartbeat())
        started = time.monotonic()
        with pytest.raises(RequestValidationError) as e:
            await scans.resolve_target("slow.example.com")
        beat.cancel()
        return time.monotonic() - started, ticks, e.value.errors()[0]["msg"]

    try:
        took, ticks, msg = asyncio.run(go())
    finally:
        release.set()
    assert 0.25 < took < 2 and ticks >= 5, (took, ticks)  # the loop kept running while the lookup hung
    assert "no answer" in msg


@pytest.mark.parametrize("target, expect", [("metadata.example.com", 422), ("good.example.com", 200)])
def test_the_api_applies_the_same_rules_to_names(client, auth_headers, target, expect, monkeypatch):
    from unittest.mock import patch

    real, answers = socket.getaddrinfo, {"metadata.example.com": "169.254.169.254", "good.example.com": PUBLIC_V4}
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: _records(answers[host]) if host in answers else real(host, *a, **k))
    with patch("app.routers.scans.run_scan"):
        r = client.post("/api/v1/scans/", json={"target": target}, headers=auth_headers)
    assert r.status_code == expect, r.text
    if expect == 422:
        assert r.json()["error"] == "validation_error" and "169.254.169.254" in str(r.json()["detail"])


# --- discovered subdomains: screened at every handoff, with fresh DNS ---

ROOT = "example.com"
OK = {"status": "success", "detail": None}


def _sub(host):
    return {"source": "subfinder", "type": "subdomain", "title": f"Subdomain: {host}", "raw_data": {"host": host}}


def _live(host):
    return {"source": "httpx", "type": "technology", "title": f"Live Host: {host}",
            "raw_data": {"url": f"http://{host}"}}


def _run(discovered, httpx_flip=None, live=None):
    """Run the real pipeline with the four scanners mocked; returns
    (stage_status, httpx_args, nmap_args, nuclei_args)."""
    from app.tasks import scan_tasks

    live = discovered if live is None else live

    async def fake_httpx(targets):
        if httpx_flip:
            httpx_flip()
        return [_live(t) for t in targets if t == ROOT or t in live], OK

    httpx_mock = AsyncMock(side_effect=fake_httpx)
    nmap_mock = AsyncMock(return_value=([], OK))
    nuclei_mock = AsyncMock(return_value=([], OK))
    with patch("app.scanners.subfinder.run", new=AsyncMock(return_value=([_sub(h) for h in discovered], OK))), \
         patch("app.scanners.httpx.run", new=httpx_mock), \
         patch("app.scanners.nmap.run", new=nmap_mock), \
         patch("app.scanners.nuclei.run", new=nuclei_mock):
        _findings, stage_status = asyncio.run(scan_tasks._run_pipeline(ROOT))
    return stage_status, httpx_mock, nmap_mock, nuclei_mock


def test_discovered_subdomain_resolving_to_a_blocked_address_never_reaches_a_scanner(dns):
    dns.update({ROOT: [PUBLIC_V4], "www.example.com": [PUBLIC_V4],
                "meta.example.com": ["169.254.169.254"], "cgnat.example.com": ["100.100.100.200"],
                "mixed.example.com": [PUBLIC_V4, "fd00:ec2::254"], "gone.example.com": []})
    hosts = ["www.example.com", "meta.example.com", "cgnat.example.com", "mixed.example.com",
             "gone.example.com", "example.com.evil.test"]
    del dns["gone.example.com"]  # NXDOMAIN
    status, httpx_mock, nmap_mock, nuclei_mock = _run(hosts)

    httpx_mock.assert_awaited_once_with([ROOT, "www.example.com"])
    nmap_mock.assert_awaited_once_with([ROOT, "www.example.com"])
    nuclei_mock.assert_awaited_once_with(["http://example.com", "http://www.example.com"])
    # 5 dropped before httpx: 3 blocked, 1 unresolvable, 1 outside the target's name space
    assert status["httpx"]["dropped"] == {
        "count": 5, "reasons": {"blocked_address": 3, "unresolvable": 1, "out_of_scope": 1}}
    assert "dropped" not in status["nmap"] and "dropped" not in status["nuclei"]
    assert status["subfinder"] == OK


def test_clean_scan_records_nothing_extra(dns):
    dns.update({ROOT: [PUBLIC_V4], "www.example.com": [PUBLIC_V4, PUBLIC_V6]})
    status, *_ = _run(["www.example.com"])
    assert status == {"subfinder": OK, "httpx": OK, "nmap": OK, "nuclei": OK}


def test_rebinding_while_httpx_runs_drops_the_host_before_nmap_and_nuclei(dns):
    dns.update({ROOT: [PUBLIC_V4], "www.example.com": [PUBLIC_V4], "rebind.example.com": [PUBLIC_V4]})
    status, httpx_mock, nmap_mock, nuclei_mock = _run(
        ["www.example.com", "rebind.example.com"],
        httpx_flip=lambda: dns.__setitem__("rebind.example.com", ["169.254.169.254"]))

    # it was public when queued and when httpx was handed it ...
    httpx_mock.assert_awaited_once_with([ROOT, "www.example.com", "rebind.example.com"])
    # ... and is gone before the active scanners, with the reason recorded
    nmap_mock.assert_awaited_once_with([ROOT, "www.example.com"])
    nuclei_mock.assert_awaited_once_with(["http://example.com", "http://www.example.com"])
    assert status["httpx"]["dropped"] == {"count": 1, "reasons": {"blocked_address": 1}}


def test_every_screen_resolves_again(dns):
    from app.tasks.scan_tasks import _screen

    dns.update({"a.example.com": [PUBLIC_V4]})
    assert _screen(["a.example.com"], ROOT)[0] == ["a.example.com"]
    dns["a.example.com"] = ["10.0.0.9"]  # DNS changed between handoffs
    kept, dropped = _screen(["a.example.com"], ROOT)
    assert kept == [] and dict(dropped) == {"blocked_address": 1}


def test_root_that_now_resolves_internal_fails_the_scan(dns):
    from app.tasks import scan_tasks

    dns[ROOT] = ["169.254.169.254"]
    with pytest.raises(ValueError, match="no longer safe"):
        asyncio.run(scan_tasks._run_pipeline(ROOT))


def test_demo_allowlisted_name_is_never_resolved(no_dns):
    """Documents the demo path: it is a name allowlist with no address check
    (the bundled target is meant to be internal), so no DNS lookup happens."""
    from app.tasks.scan_tasks import _scope_reason

    assert _scope_reason("juice-shop", "juice-shop") is None
    assert _scope_reason("evil.juice-shop", "juice-shop") == "out_of_scope"

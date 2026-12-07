"""Audit-hardening checks that need no database: hostname syntax (AS-7), nmap
argv and XML parsing (AS-7, AS-15), the API key check (AS-6), ANSI stripping
(CL-5), what failed stages and logs reveal, and the API's response headers."""
import asyncio
import logging
from unittest.mock import AsyncMock, patch

import pytest

from app.config import Settings
from app.scanners import nmap as nmap_scanner
from app.scanners.utils import TargetRejected, blocked_address, is_valid_hostname, run_subprocess, strip_ansi


def test_strip_ansi_removes_colour_codes():
    assert strip_ansi(chr(27) + "[31mred" + chr(27) + "[0m") == "red"


@pytest.mark.parametrize("name", ["example.com", "a.b-c.example.org", "xn--bcher-kva.example", "_dmarc.example.com", "localhost", "a" * 63 + ".com"])
def test_valid_hostnames(name):
    assert is_valid_hostname(name)


@pytest.mark.parametrize("name", ["", "-abc.example.com", "--script=http-title.example.com", "abc-.example.com", "a..b.com",
                                  ".example.com", "a" * 64 + ".com", "ex ample.com", "a;b.com", ("a." * 130) + "com"])
def test_invalid_hostnames(name):
    assert not is_valid_hostname(name)


@pytest.mark.parametrize("name", ["-abc.example.com", "--script=http-title.example.com", "a..b.com"])
def test_blocked_address_rejects_option_like_names_before_any_lookup(name):
    with patch("socket.getaddrinfo", side_effect=AssertionError("must not resolve")):
        with pytest.raises(TargetRejected) as err:
            blocked_address(name)
    assert err.value.reason == "invalid"


def test_nmap_argv_ends_options_before_targets():
    seen = {}

    async def fake(command, timeout=300, input_bytes=None):
        seen["command"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(nmap_scanner, "run_subprocess", new=fake):
        asyncio.run(nmap_scanner.run(["example.com", "sub.example.com"]))
    command = seen["command"]
    assert command[-3:] == ["--", "example.com", "sub.example.com"]
    assert command.count("--") == 1


def test_nmap_xml_with_entities_is_refused_not_expanded():
    xml = ('<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
           '<nmaprun><host><address addr="1.2.3.4"/></host>&b;</nmaprun>')

    async def fake(command, timeout=300, input_bytes=None):
        return xml, "", {"status": "success", "detail": None}

    with patch.object(nmap_scanner, "run_subprocess", new=fake):
        findings, status = asyncio.run(nmap_scanner.run(["example.com"]))
    assert findings == []
    assert status == {"status": "failed", "detail": "failed to parse XML output"}


@pytest.mark.parametrize("key", ["", "change-me-in-production", "generate-a-long-random-value-here", "short", "x" * 31])
def test_placeholder_or_short_api_key_is_refused(key):
    with pytest.raises(RuntimeError, match="API_KEY"):
        Settings(API_KEY=key, DEMO_MODE=False).require_real_api_key()


def test_real_api_key_and_demo_mode_start():
    Settings(API_KEY="k" * 40, DEMO_MODE=False).require_real_api_key()
    Settings(API_KEY="change-me-in-production", DEMO_MODE=True).require_real_api_key()  # the demo needs no key


def test_failed_stage_detail_has_no_stderr_and_stderr_goes_to_the_log(caplog):
    secret_path = "/opt/nuclei-templates/internal/path.yaml"
    code = f"import sys; print({secret_path!r}, file=sys.stderr); sys.exit(2)"
    with caplog.at_level(logging.WARNING, logger="app.scanners.utils"):
        _, _, status = asyncio.run(run_subprocess([__import__("sys").executable, "-c", code]))
    assert status == {"status": "failed", "detail": "exit code 2"}
    assert secret_path in caplog.text


def test_missing_binary_detail_names_the_tool_not_the_path():
    with patch("asyncio.create_subprocess_exec", new=AsyncMock(side_effect=FileNotFoundError())):
        _, _, status = asyncio.run(run_subprocess(["/usr/local/bin/nmap", "-V"]))
    assert status == {"status": "no_binary", "detail": "nmap not found"}


def test_database_engines_log_no_sql_and_hide_parameters():
    # Read from the source: conftest swaps the live engines for test ones, so
    # inspecting them would depend on test order.
    import inspect
    import app.database as database
    import app.tasks.scan_tasks as scan_tasks
    for module, call in ((database, "create_async_engine("), (scan_tasks, "create_engine(")):
        line = next(l for l in inspect.getsource(module).splitlines() if l.startswith("engine = ") and call in l)
        assert "hide_parameters=True" in line
        assert "echo" not in line


def test_api_responses_carry_security_headers():
    from fastapi.testclient import TestClient
    from app.main import app
    headers = TestClient(app).get("/health").headers  # no lifespan: no database needed
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    # All seven, the same set the UI's nginx sends (audit AS-9).
    for name in ("permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy"):
        assert headers[name], name


def test_health_says_nothing_but_its_verdict():
    from fastapi.testclient import TestClient
    from app.main import app
    body = TestClient(app).get("/health").json()
    assert set(body) == {"status"} and body["status"] in {"ok", "degraded"}


# --- DI-3: Postgres and Redis passwords -------------------------------------
import pytest as _pytest  # noqa: E402

from app.config import Settings  # noqa: E402

_GOOD = "a1" * 20


def _settings(db_password=_GOOD, redis_password=_GOOD, db_user="postgres"):
    return Settings(
        DATABASE_URL=f"postgresql+asyncpg://{db_user}:{db_password}@db:5432/argus",
        REDIS_URL=f"redis://:{redis_password}@redis:6379/0" if redis_password is not None else "redis://redis:6379/0",
        _env_file=None,
    )


def test_real_passwords_are_accepted():
    _settings().require_real_service_passwords()


@_pytest.mark.parametrize("bad", ["", "postgres", "password", "change-me-in-production",
                                  "generate-a-long-random-value-here", "short", "x" * 31])
def test_weak_postgres_password_is_refused(bad):
    with _pytest.raises(RuntimeError, match="DATABASE_URL"):
        _settings(db_password=bad).require_real_service_passwords()


@_pytest.mark.parametrize("bad", [None, "", "redis", "short", "y" * 31])
def test_weak_redis_password_is_refused(bad):
    with _pytest.raises(RuntimeError, match="REDIS_URL"):
        _settings(redis_password=bad).require_real_service_passwords()


def test_the_old_defaults_are_refused_and_the_message_holds_no_password():
    with _pytest.raises(RuntimeError) as e:
        Settings(DATABASE_URL=Settings.model_fields["DATABASE_URL"].default, _env_file=None).require_real_service_passwords()
    assert "postgres:postgres" not in str(e.value) and "POSTGRES_PASSWORD" in str(e.value)


def test_demo_mode_does_not_exempt_the_passwords():
    s = _settings(db_password="postgres")
    s.DEMO_MODE = True
    with _pytest.raises(RuntimeError):
        s.require_real_service_passwords()


# --- AS-3: the egress firewall's list is the application's list -------------
def test_egress_guard_blocks_exactly_what_the_app_blocks():
    import ipaddress
    from pathlib import Path
    from app.scanners.utils import _BLOCKED_NETWORKS

    text = (Path(__file__).resolve().parents[2] / "egress-guard" / "blocked.txt").read_text()
    listed = {ipaddress.ip_network(line.strip()) for line in text.splitlines() if line.strip() and not line.startswith("#")}
    assert listed == set(_BLOCKED_NETWORKS)
    # The metadata addresses named in the audit sit inside it.
    for ip in ("169.254.169.254", "100.100.100.200", "192.0.0.192", "fd00:ec2::254", "::1", "127.0.0.1"):
        assert any(ipaddress.ip_address(ip) in net for net in listed), ip


def test_run_subprocess_caps_what_it_keeps_and_still_finishes(monkeypatch):
    """A tool that writes without end cannot grow the worker's memory without bound (audit N-8):
    the first MAX_OUTPUT_BYTES are kept, the rest is read and discarded, and the run is a failure."""
    import sys

    import app.scanners.utils as utils

    monkeypatch.setattr(utils, "MAX_OUTPUT_BYTES", 100_000)
    code = "import sys\nfor _ in range(200): sys.stdout.write('x' * 10_000)\nsys.stdout.flush()\nprint('done', file=sys.stderr)"
    out, err, status = asyncio.run(run_subprocess([sys.executable, "-c", code]))
    assert status["status"] == "failed" and "size limit" in status["detail"]
    assert 0 < len(out) <= 100_000  # 2 MB written; only whole chunks that fit under the cap are kept
    assert err.strip() == "done"

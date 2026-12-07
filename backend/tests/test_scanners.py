"""
Scanner wrapper tests — no subprocess, no DB, no Docker. Mocks
app.scanners.utils.run_subprocess (or, for the shell-vs-exec regression
guard, asyncio.create_subprocess_exec/shell directly) at the point each
scanner module imported it, and checks the constructed argv plus the
status classification for timeout/no_binary/malformed-output cases.
"""
import asyncio
import json
import sys
from unittest.mock import AsyncMock, patch

import pytest

from app.scanners.utils import normalize_target, run_subprocess


# --- run_subprocess: the shared no_binary/timeout/failed/success classifier ---

def test_run_subprocess_uses_exec_not_shell():
    with patch("asyncio.create_subprocess_exec", new=AsyncMock(side_effect=FileNotFoundError())) as mock_exec, \
         patch("asyncio.create_subprocess_shell") as mock_shell:
        asyncio.run(run_subprocess(["/bin/echo", "hi"]))
    mock_exec.assert_awaited_once()
    mock_shell.assert_not_called()


def test_run_subprocess_no_binary():
    with patch("asyncio.create_subprocess_exec", new=AsyncMock(side_effect=FileNotFoundError())):
        _, _, status = asyncio.run(run_subprocess(["/no/such/binary"]))
    assert status["status"] == "no_binary"


# Real child processes (this interpreter), so the streaming read path runs for real.
def _py(code):
    return [sys.executable, "-c", code]


def test_run_subprocess_timeout_keeps_partial_output():
    code = "import sys,time; print('line-1', flush=True); print('err-1', file=sys.stderr, flush=True); time.sleep(30)"
    stdout, stderr, status = asyncio.run(run_subprocess(_py(code), timeout=2))
    assert status == {"status": "timeout", "detail": "exceeded 2s"}
    assert stdout.strip() == "line-1"
    assert "err-1" in stderr


def test_run_subprocess_nonzero_exit():
    code = "import sys; print('boom', file=sys.stderr); sys.exit(1)"
    _, _, status = asyncio.run(run_subprocess(_py(code)))
    assert status["status"] == "failed"
    # stderr is for the log, not for the detail the API serves (error-leak review)
    assert status["detail"] == "exit code 1"


def test_run_subprocess_exec_not_permitted_is_a_failed_stage(monkeypatch):
    # What the kernel does when nmap's CAP_NET_RAW file capability is missing
    # from the container: exec fails with EPERM. It must not crash the scan.
    async def refuse(*args, **kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", refuse)
    stdout, stderr, status = asyncio.run(run_subprocess(["/usr/local/bin/nmap", "-V"]))
    assert (stdout, stderr, status["status"]) == ("", "", "failed")
    assert "not permitted" in status["detail"]


def test_run_subprocess_success_with_stdin():
    code = "import sys; print(sys.stdin.read().upper())"
    stdout, _, status = asyncio.run(run_subprocess(_py(code), input_bytes=b"ok"))
    assert status == {"status": "success", "detail": None}
    assert stdout.strip() == "OK"


# --- normalize_target: consistent across every scanner ---

@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("EXAMPLE.com:8080", "example.com"),
    ("example.com/path", "example.com"),
    ("http://Example.com/path?x=1", "example.com"),
    ("example.com.", "example.com"),
    ("juice-shop", "juice-shop"),
    ("192.168.1.1", "192.168.1.1"),
])
def test_normalize_target(raw, expected):
    assert normalize_target(raw) == expected


# --- argv construction: every scanner passes a list, never a shell string ---

def test_subfinder_argv():
    import app.scanners.subfinder as subfinder

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(subfinder, "run_subprocess", fake_run_subprocess), \
         patch.object(subfinder, "_is_wildcard_domain", return_value=False):
        asyncio.run(subfinder.run("EXAMPLE.com"))

    assert isinstance(captured["command"], list)
    assert captured["command"] == ["/usr/local/bin/subfinder", "-d", "example.com", "-silent", "-all"]


def test_local_juice_shop_does_not_need_internet_for_subfinder():
    import app.scanners.subfinder as subfinder

    with patch.object(subfinder, "run_subprocess") as subprocess:
        findings, status = asyncio.run(subfinder.run("juice-shop"))
    assert findings == []
    assert status["status"] == "success"
    subprocess.assert_not_called()


def test_httpx_argv_and_stdin():
    import app.scanners.httpx as httpx_mod

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"] = command
        captured["input_bytes"] = input_bytes
        return "", "", {"status": "success", "detail": None}

    with patch.object(httpx_mod, "run_subprocess", fake_run_subprocess):
        asyncio.run(httpx_mod.run(["example.com", "Sub.example.com"]))

    assert isinstance(captured["command"], list)
    assert captured["command"][0] == "/usr/local/bin/httpx"
    assert "-tech-detect" in captured["command"]
    assert "-follow-redirects" not in captured["command"]
    stdin_urls = captured["input_bytes"].decode().split("\n")
    # Each normalized target expands to its default scheme URLs plus the
    # common non-standard web ports (httpx's own "-ports" flag is broken in
    # the pinned binary, see httpx.py's EXTRA_PORTS comment).
    assert "http://example.com" in stdin_urls
    assert "https://example.com" in stdin_urls
    assert "http://example.com:3000" in stdin_urls
    assert "http://sub.example.com:3000" in stdin_urls


# --- outdated client-side tech detection (min_secure_version vs. httpx's tech-detect) ---

def test_detect_outdated_tech_flags_old_jquery():
    import app.scanners.httpx as httpx_mod
    # jquery.json's min_secure_version is "3.5.0" — real library data, not a mock.
    assert httpx_mod._detect_outdated_tech(["jQuery:3.4.1"]) is True


def test_detect_outdated_tech_does_not_flag_current_jquery():
    import app.scanners.httpx as httpx_mod
    assert httpx_mod._detect_outdated_tech(["jQuery:3.6.0"]) is False


def test_detect_outdated_tech_ignores_unknown_tech():
    import app.scanners.httpx as httpx_mod
    assert httpx_mod._detect_outdated_tech(["SomeObscureLib:1.0.0"]) is False


def test_detect_outdated_tech_handles_empty_list():
    import app.scanners.httpx as httpx_mod
    assert httpx_mod._detect_outdated_tech([]) is False


def test_nmap_argv():
    import app.scanners.nmap as nmap_mod

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(nmap_mod, "run_subprocess", fake_run_subprocess):
        asyncio.run(nmap_mod.run(["example.com", "sub.example.com"]))

    assert isinstance(captured["command"], list)
    assert captured["command"] == [
        "/usr/local/bin/nmap", "-sV", "--script=default,ssh-auth-methods,banner,redis-info",
        "-T4", "--open", "-oX", "-", "--", "example.com", "sub.example.com",
    ]


def test_nuclei_argv():
    import app.scanners.nuclei as nuclei_mod

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(nuclei_mod, "run_subprocess", fake_run_subprocess):
        asyncio.run(nuclei_mod.run(["example.com", "sub.example.com"]))

    command = captured["command"]
    assert isinstance(command, list)
    assert command[0] == "/usr/local/bin/nuclei"
    assert command.count("-u") == 2
    assert "example.com" in command
    assert "sub.example.com" in command


# --- error classification propagates through to each scanner's return value ---

def test_subfinder_propagates_timeout_status():
    import app.scanners.subfinder as subfinder

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "", "", {"status": "timeout", "detail": "exceeded 300s"}

    with patch.object(subfinder, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(subfinder.run("example.com"))

    assert findings == []
    assert status == {"status": "timeout", "detail": "exceeded 300s"}


def test_nmap_propagates_no_binary_status():
    import app.scanners.nmap as nmap_mod

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "", "", {"status": "no_binary", "detail": "/usr/local/bin/nmap not found"}

    with patch.object(nmap_mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(nmap_mod.run(["example.com"]))

    assert findings == []
    assert status["status"] == "no_binary"


def test_nmap_malformed_xml_is_a_distinct_failed_status():
    import app.scanners.nmap as nmap_mod

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "<not><valid xml", "", {"status": "success", "detail": None}

    with patch.object(nmap_mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(nmap_mod.run(["example.com"]))

    assert findings == []
    assert status["status"] == "failed"
    assert "parse" in status["detail"].lower()


@pytest.mark.parametrize("scanner_name, module_path", [
    ("httpx", "app.scanners.httpx"),
    ("nuclei", "app.scanners.nuclei"),
])
def test_all_malformed_lines_is_a_distinct_failed_status_not_empty_success(scanner_name, module_path):
    import importlib
    mod = importlib.import_module(module_path)

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "not json\nalso not json\n", "", {"status": "success", "detail": None}

    targets = ["example.com"]
    with patch.object(mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(mod.run(targets))

    assert findings == []
    assert status["status"] == "failed"
    assert "parse" in status["detail"].lower()


@pytest.mark.parametrize("module_path", ["app.scanners.httpx", "app.scanners.nuclei"])
def test_genuinely_empty_output_is_success_not_failed(module_path):
    """Distinguishes "tool ran fine, found nothing" from the malformed-output
    case above — both produce zero findings, but only one is a real failure."""
    import importlib
    mod = importlib.import_module(module_path)

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "", "", {"status": "success", "detail": None}

    with patch.object(mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(mod.run(["example.com"]))

    assert findings == []
    assert status == {"status": "success", "detail": None}


def test_nuclei_disables_template_redirects():
    import app.scanners.nuclei as nuclei_mod

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(nuclei_mod, "run_subprocess", fake_run_subprocess):
        asyncio.run(nuclei_mod.run(["example.com"]))

    assert "-dr" in captured["command"]


# Real `-stats -sj` end-of-run lines captured 2026-12-06 against Juice Shop:
# a complete run (-nmhe) and one that hit the host error limit (-mhe 3).
_STATS_COMPLETE = ('{"duration":"0:01:51","errors":"28","hosts":"1","matched":"13","percent":"96",'
                   '"requests":"5511","rps":"49","templates":"3196","total":"5720"}')
_STATS_STOPPED = ('{"duration":"0:00:06","errors":"4","hosts":"1","matched":"0","percent":"4",'
                  '"requests":"273","rps":"45","templates":"3196","total":"5720"}')


def _run_nuclei(stderr=""):
    import app.scanners.nuclei as nuclei_mod

    captured = {}

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        captured["command"], captured["timeout"] = command, timeout
        return "", stderr, {"status": "success", "detail": None}

    with patch.object(nuclei_mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(nuclei_mod.run(["http://example.com"]))
    return captured, status


def _arg(command, flag):
    return command[command.index(flag) + 1]


def test_nuclei_excludes_active_payload_tags():
    captured, _ = _run_nuclei()
    excluded = set(_arg(captured["command"], "-etags").split(","))
    assert {"intrusive", "sqli", "xss", "ssrf", "rce", "lfi"} <= excluded
    assert _arg(captured["command"], "-tags") == "exposure,misconfig,tech"


def test_nuclei_excludes_attack_shaped_template_ids():
    import app.scanners.nuclei as nuclei_mod
    captured, _ = _run_nuclei()
    excluded = set(_arg(captured["command"], "-eid").split(","))
    assert excluded == set(nuclei_mod.EXCLUDE_IDS)
    # One per kind of rule failure, including the two AEM dispatcher-bypass
    # templates excluded on 2026-12-06.
    assert {"git-config-nginxoffbyslash", "aem-gql-servlet", "aem-default-get-servlet",
            "apache-server-status-localhost", "CVE-2023-4966", "unauth-psql",
            "nacos-create-user", "github-personal-access", "waf-detect",
            # read what a service stores (database names, logs, camera images)
            "greptimedb-unauth", "mongodb-unauth", "brickcom-camera-unauth-snapshot",
            # query a web application's data store for records
            "CVE-2020-26413", "CVE-2026-115574", "CVE-2026-33669", "kiwitcms-json-rpc"} <= excluded
    # status/version probes of open services stay: they only prove open access;
    # so do fixed resources a web app publishes at a URL
    assert not {"exposed-redis", "memcached-stats", "manticore-unauth", "exposed-dockerd",
                "generic-env", "jira-serverinfo", "graphql-detect"} & excluded
    assert "default-login" in _arg(captured["command"], "-etags").split(",")


def test_every_nuclei_exclusion_states_its_reason():
    import app.scanners.nuclei as nuclei_mod
    for name, reason in {**nuclei_mod.EXCLUDE_TAGS, **nuclei_mod.EXCLUDE_IDS}.items():
        assert isinstance(reason, str) and len(reason) > 5, name


def test_nuclei_disables_host_skipping_with_timeout_backstop():
    # v3.3.9 dropped a whole target on one refused connection to another port.
    # v3.11.1 fixed that; -nmhe stays because an unresponsive host costs only
    # ~2 min of the 900 s budget (see the comment on -nmhe in nuclei.py).
    captured, _ = _run_nuclei()
    assert "-nmhe" in captured["command"]
    assert "-mhe" not in captured["command"]
    assert captured["timeout"] == 900


def test_nuclei_complete_run_is_plain_success():
    _, status = _run_nuclei(stderr=_STATS_COMPLETE)
    assert status == {"status": "success", "detail": None}


def test_nuclei_host_error_limit_reached_is_reported():
    _, status = _run_nuclei(stderr="[INF] banner\n" + _STATS_STOPPED)
    assert status["status"] == "success"
    assert status["stopped_early"] is True
    assert "stopped early: host error limit reached" in status["detail"]
    assert "273 of 5720" in status["detail"]


def test_nuclei_permanent_skip_below_error_limit_is_reported():
    # Real 2026-12-06 app-argv run from before -nmhe (-mhe 500): only 6 errors,
    # but nuclei marked juice-shop:3000 "unresponsive permanently" after a
    # refused :8081 probe. Kept as the safety-net case.
    stats = ('{"duration":"0:00:09","errors":"6","hosts":"1","matched":"8","percent":"7",'
             '"requests":"451","rps":"47","templates":"3196","total":"5720"}')
    _, status = _run_nuclei(stderr=stats)
    assert status.get("stopped_early") is True
    assert "451 of 5720" in status["detail"]


def test_nuclei_does_not_log_its_argv(caplog):
    import logging
    with caplog.at_level(logging.DEBUG):
        _run_nuclei(stderr="")
    assert "-exclude-tags" not in caplog.text and "nuclei command" not in caplog.text


def test_nuclei_without_stats_line_is_plain_success():
    _, status = _run_nuclei(stderr="")
    assert status == {"status": "success", "detail": None}


def test_nmap_port_findings_include_each_host_address():
    from app.scanners import nmap

    xml = ("<nmaprun>"
           "<host><address addr='192.0.2.1'/><ports><port portid='22' protocol='tcp'>"
           "<state state='open'/><service name='ssh'/></port></ports></host>"
           "<host><address addr='192.0.2.2'/><ports><port portid='22' protocol='tcp'>"
           "<state state='open'/><service name='ssh'/></port></ports></host>"
           "</nmaprun>")
    with patch.object(nmap, "run_subprocess", new=AsyncMock(return_value=(
        xml, "", {"status": "success", "detail": None}
    ))):
        findings, status = asyncio.run(nmap.run(["example.com", "sub.example.com"]))
    assert status["status"] == "success"
    assert [f["raw_data"]["host"] for f in findings] == ["192.0.2.1", "192.0.2.2"]


def test_nmap_does_not_present_a_port_number_guess_as_a_service():
    """method="table" is nmap's guess from the port number (Juice Shop on 3000 -> "ppp"); a probed service is named as before."""
    from app.scanners import nmap

    xml = ("<nmaprun><host><address addr='192.0.2.1'/><ports>"
           "<port portid='3000' protocol='tcp'><state state='open'/><service name='ppp' method='table' conf='3'/></port>"
           "<port portid='22' protocol='tcp'><state state='open'/><service name='ssh' method='probed' conf='10'/></port>"
           "</ports></host></nmaprun>")
    with patch.object(nmap, "run_subprocess", new=AsyncMock(return_value=(xml, "", {"status": "success", "detail": None}))):
        findings, _ = asyncio.run(nmap.run(["example.com"]))
    assert [f["title"] for f in findings] == ["Port 3000/tcp: unidentified service", "Port 22/tcp: ssh"]
    assert [f["raw_data"]["service_guessed"] for f in findings] == [True, False]
    assert findings[0]["raw_data"]["service"] == "ppp"  # what nmap said stays in the record


def test_nuclei_timeout_keeps_streamed_findings():
    import app.scanners.nuclei as nuclei_mod

    line = json.dumps({"template-id": "swagger-api", "info": {"name": "Public Swagger API - Detect",
                       "severity": "info", "tags": ["exposure", "api"]}, "matched-at": "http://example.com/api-docs"})
    partial = line + "\n" + line.replace("swagger-api", "tech-detect") + '\n{"template-id": "cut-off'

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return partial, "", {"status": "timeout", "detail": f"exceeded {timeout}s"}

    with patch.object(nuclei_mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(nuclei_mod.run(["http://example.com"]))

    assert [f["raw_data"]["template-id"] for f in findings] == ["swagger-api", "tech-detect"]
    assert status == {"status": "success", "timed_out": True,
                      "detail": "2 found (timed out after 900s, partial results)"}


def test_nuclei_timeout_with_no_output_is_still_partial_not_failed():
    import app.scanners.nuclei as nuclei_mod

    async def fake_run_subprocess(command, timeout=300, input_bytes=None):
        return "", "", {"status": "timeout", "detail": f"exceeded {timeout}s"}

    with patch.object(nuclei_mod, "run_subprocess", fake_run_subprocess):
        findings, status = asyncio.run(nuclei_mod.run(["http://example.com"]))
    assert findings == [] and status["timed_out"] is True and status["status"] == "success"

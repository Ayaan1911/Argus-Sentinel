"""The worker refuses to scan when its egress firewall is not in effect (audit N-11)."""
import socket
from unittest.mock import AsyncMock, patch

import pytest

from app import egress_selftest
from app.config import settings
from app.egress_selftest import EgressGuardBroken, verify_egress_guard
from tests.test_scan_tasks import _fetch_scan, _insert_pending_scan


@pytest.fixture
def selftest_on(monkeypatch):
    monkeypatch.setattr(settings, "EGRESS_SELFTEST", True)


def test_a_real_unguarded_network_is_detected(selftest_on):
    """No firewall here, so the listener on our own loopback accepts the connection."""
    with patch.object(egress_selftest, "FIREWALLED_PEERS", ()):
        with pytest.raises(EgressGuardBroken, match="loopback"):
            verify_egress_guard()


def test_refused_connections_pass(selftest_on):
    with patch.object(egress_selftest, "_connects", return_value=False), \
         patch.object(egress_selftest, "_loopback_connects", return_value=False):
        verify_egress_guard()


@pytest.mark.parametrize("leak,words", [
    (("api", 8000), "the API container"),
    (("169.254.169.254", 80), "metadata"),
    (("100.100.100.200", 80), "Alibaba"),
])
def test_each_peer_that_connects_aborts(selftest_on, leak, words):
    with patch.object(egress_selftest, "_loopback_connects", return_value=False), \
         patch.object(egress_selftest, "_connects", side_effect=lambda h, p: (h, p) == leak):
        with pytest.raises(EgressGuardBroken, match=words):
            verify_egress_guard()


def test_off_switch_skips_the_probes(monkeypatch):
    monkeypatch.setattr(settings, "EGRESS_SELFTEST", False)
    with patch.object(egress_selftest, "leaks", side_effect=AssertionError("must not probe")):
        verify_egress_guard()


def test_connects_is_false_for_a_dead_port_and_true_for_a_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    assert egress_selftest._connects("127.0.0.1", port) is True
    srv.close()
    assert egress_selftest._connects("127.0.0.1", port) is False
    assert egress_selftest._connects("name.invalid", 80) is False


def test_scan_is_refused_with_a_failed_firewall_stage_and_no_scanner_runs(clean_db, selftest_on):
    from app.tasks.scan_tasks import run_scan

    scan_id = _insert_pending_scan(clean_db["sync_engine"])
    never = AsyncMock(side_effect=AssertionError("a scanner ran with a broken guard"))
    with patch.object(egress_selftest, "_loopback_connects", return_value=True), \
         patch.object(egress_selftest, "_connects", return_value=False), \
         patch("app.scanners.subfinder.run", new=never), patch("app.scanners.httpx.run", new=never), \
         patch("app.scanners.nmap.run", new=never), patch("app.scanners.nuclei.run", new=never):
        run_scan(scan_id, "example.com", "student")

    row = _fetch_scan(clean_db["sync_engine"], scan_id)
    assert row["status"] == "failed"
    assert row["stage_status"]["firewall"]["status"] == "failed"
    assert "egress firewall is not in effect" in row["stage_status"]["firewall"]["detail"]
    assert set(row["stage_status"]) == {"firewall"}


def test_worker_startup_exits_when_the_guard_stays_broken(selftest_on):
    from app.tasks import scan_tasks

    with patch.object(egress_selftest, "_loopback_connects", return_value=True),          patch.object(egress_selftest, "_connects", return_value=False),          patch.object(scan_tasks, "STARTUP_WAIT", 0), patch.object(scan_tasks, "STARTUP_ATTEMPTS", 3):
        with pytest.raises(SystemExit):
            scan_tasks._verify_guard_at_startup()


def test_worker_startup_waits_for_a_guard_that_is_still_loading(selftest_on):
    from app.tasks import scan_tasks

    answers = iter([["loopback (IPv4)"], ["loopback (IPv4)"], []])   # open twice, then the rules are in
    with patch.object(egress_selftest, "leaks", side_effect=lambda: next(answers)),          patch.object(scan_tasks, "STARTUP_WAIT", 0):
        scan_tasks._verify_guard_at_startup()

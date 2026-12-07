"""The throwaway-Postgres readiness check (tests/conftest.py): a connection that is accepted and then dropped, or never accepted, is not "ready"."""
import socket
import subprocess
import threading

import pytest

from tests import conftest


@pytest.fixture()
def fake_docker_logs(monkeypatch):
    monkeypatch.setattr(conftest.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, "database system is shut down\n", ""))


def test_a_closed_port_is_not_ready_and_the_failure_says_why(fake_docker_logs):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # nothing listens here once the socket closes
    with pytest.raises(pytest.fail.Exception, match=r"(?s)did not accept a login within 1 s.*last error.*database system is shut down"):
        conftest.wait_for_postgres(f"postgresql://test:test@127.0.0.1:{port}/argus_test", "argus-test-postgres", deadline_seconds=1)


def test_a_server_that_accepts_and_drops_the_connection_is_not_ready(fake_docker_logs):
    """What the official image's temporary startup server looks like from the host: the port answers, no login works."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    stop = threading.Event()

    def drop():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=drop, daemon=True)
    thread.start()
    try:
        with pytest.raises(pytest.fail.Exception, match="did not accept a login"):
            conftest.wait_for_postgres(f"postgresql://test:test@127.0.0.1:{server.getsockname()[1]}/argus_test",
                                       "argus-test-postgres", deadline_seconds=1)
    finally:
        stop.set()
        thread.join(2)
        server.close()

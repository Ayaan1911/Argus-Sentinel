"""The worker's check that its firewall is really there (audit AS-3, N-11).

The worker has no network of its own: it shares the egress guard's, whose rules
reject loopback, metadata and private addresses. If the guard is missing,
unhealthy or half-loaded, the worker would have a normal network and could be
pointed at the API, Redis, Postgres or a cloud metadata service. Before every
scan, and once at startup, the worker therefore tries to open connections that
the firewall must refuse and treats any success as a broken guard.

Probes:
  - a listener the worker opens on its own loopback (127.0.0.1, and ::1 where
    IPv6 exists) and connects to. Without the guard this always succeeds, so it
    cannot pass by accident on a host that merely has nothing at the other end;
  - the API container (api:8000) and the cloud metadata addresses.
A refusal, a timeout or an unresolvable name all count as blocked.

Set EGRESS_SELFTEST=off only for a worker run outside Docker, which has no guard.
"""
import logging
import socket
from concurrent.futures import ThreadPoolExecutor

from app.config import settings

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT = 2.0
# (label, host, port): connections that must fail.
FIREWALLED_PEERS = (
    ("the API container", "api", 8000),
    ("the AWS/GCP/Azure metadata address", "169.254.169.254", 80),
    ("the Alibaba metadata address", "100.100.100.200", 80),
)


class EgressGuardBroken(RuntimeError):
    """The worker could open a connection its firewall must refuse."""


def _connects(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return True
    except (OSError, UnicodeError):
        return False


def _loopback_connects(family: int, address: str) -> bool | None:
    """True if a connection to a listener of our own on loopback went through,
    None if this family has no loopback here."""
    try:
        srv = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return None
    try:
        srv.bind((address, 0))
        srv.listen(1)
        return _connects(address, srv.getsockname()[1])
    except OSError:
        return None
    finally:
        srv.close()


def leaks() -> list[str]:
    """Descriptions of every connection that succeeded but must be refused."""
    found = []
    for label, family, address in (("loopback (IPv4)", socket.AF_INET, "127.0.0.1"),
                                   ("loopback (IPv6)", socket.AF_INET6, "::1")):
        if _loopback_connects(family, address):
            found.append(label)
    with ThreadPoolExecutor(max_workers=max(1, len(FIREWALLED_PEERS))) as pool:
        results = list(pool.map(lambda p: _connects(p[1], p[2]), FIREWALLED_PEERS))
    found.extend(f"{label} ({host}:{port})" for (label, host, port), up in zip(FIREWALLED_PEERS, results) if up)
    return found


def verify_egress_guard() -> None:
    """Raise EgressGuardBroken unless the firewall refuses what it must."""
    if not settings.EGRESS_SELFTEST:
        return
    found = leaks()
    if found:
        raise EgressGuardBroken(
            "the worker's egress firewall is not in effect: it could connect to "
            + ", ".join(found) + ". No scan was run."
        )

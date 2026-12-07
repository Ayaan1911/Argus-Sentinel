from pydantic import BaseModel, UUID4, field_validator
from typing import Any, Dict, List, Literal, Optional
from datetime import datetime
from .finding import FindingRead
from app.config import settings
from app.scanners.utils import TargetRejected, blocked_address, normalize_target

# The bundled juice-shop container is the intended default authorized local
# test target (see docker-compose.yml) and is explicitly exempt from the
# private/internal IP block below even though it resolves to an internal
# Docker network address.
ALLOWED_INTERNAL_HOSTNAMES = {"juice-shop"}

# The public demo worker has no outbound route. Only the bundled target can
# be scanned there; normal self-hosted mode still permits authorized hosts.
DEMO_ALLOWED_TARGETS = {"juice-shop"}


def validate_scan_target(raw_target: str, resolve: bool = True) -> str:
    """The normalized target, or TargetRejected. resolve=False skips the DNS lookup (see
    blocked_address); a caller on the event loop passes it and resolves in a thread."""
    hostname = normalize_target(raw_target)
    if not hostname:
        raise ValueError("target is required")

    if settings.DEMO_MODE:
        # Inverted from the normal allowlist-exception below: in a public
        # demo deployment, the bundled/authorized targets aren't just exempt
        # from the private-IP block, they're the ONLY valid targets, full
        # stop — including domains that would otherwise pass every check below.
        if hostname not in DEMO_ALLOWED_TARGETS:
            raise ValueError(
                "This is a public demo deployment — scans are locked to the authorized "
                f"demo targets ({', '.join(sorted(DEMO_ALLOWED_TARGETS))}). "
                "Self-host Argus Sentinel to scan your own targets."
            )
        return hostname

    if hostname in ALLOWED_INTERNAL_HOSTNAMES:
        return hostname

    # ponytail: this resolves once at queue time. scan_tasks re-resolves at every
    # scanner handoff, but each tool still resolves again itself, so a rebind
    # inside that gap needs IP pinning or a worker egress firewall (AS-3).
    blocked = blocked_address(hostname, resolve)
    if blocked:
        raise TargetRejected(
            f"Target '{hostname}' is or resolves to a disallowed address ({blocked}); "
            "only public addresses are permitted (no loopback, link-local, private, "
            "shared/CGNAT, metadata, multicast or reserved ranges)",
            "blocked_address",
        )

    # Store (and dedup against) the normalized form so "example.com",
    # "EXAMPLE.com:8080", and "example.com/path" are all the same target
    # across the DB, the dedup check, and every scanner.
    return hostname


class ScanBase(BaseModel):
    target: str
    audience: str = "student"

class ScanCreate(ScanBase):
    # Input only: scans stored before this check may hold any string, and
    # ScanRead must keep reading them (AS-14).
    audience: Literal["student", "developer", "bug_bounty_hunter", "pentester", "security_team"] = "student"

    # Input only. ScanRead must not run this: it is a live DNS lookup, so an
    # expired domain or a target that has since become internal made every
    # stored scan of it return 500 (audit AS-8). The model itself does not
    # resolve names: this runs on the event loop and getaddrinfo blocks. The
    # route (routers/scans.py, resolve_target) does that lookup in a thread.
    @field_validator("target")
    @classmethod
    def _validate_target(cls, v: str) -> str:
        return validate_scan_target(v, resolve=False)

    # Bypasses reuse of a recent completed scan for the same target
    # (see routers/scans.py's create_scan) and forces a fresh one.
    force_rescan: bool = False

class ScanStatusUpdate(BaseModel):
    status: str

class ScanRead(ScanBase):
    id: UUID4
    status: str
    stage_status: Dict[str, Any] = {}
    created_at: datetime
    updated_at: Optional[datetime] = None
    findings: List[FindingRead] = []

    class Config:
        from_attributes = True

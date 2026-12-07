import asyncio
import logging
import urllib.parse
import socket
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

from celery import Celery
from celery.signals import worker_init
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.egress_selftest import EgressGuardBroken, verify_egress_guard
from app.schemas.scan import validate_scan_target
from app.scanners.utils import TargetRejected, blocked_address
from app.models.scan import Scan
from app.models.finding import Finding

from app.scanners import subfinder, httpx, nmap, nuclei
from app.scanners.processor import FindingProcessor
from app.engines import correlation_engine

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# The worker, like the API, refuses to run with a placeholder or short Postgres
# or Redis password (audit DI-3).
settings.require_real_service_passwords()

# Setup sync database for celery
sync_url = settings.DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://")
engine = create_engine(sync_url, hide_parameters=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

celery_app = Celery("argus", broker=settings.REDIS_URL, backend=settings.REDIS_URL)

# ponytail: embedded beat (see docker-compose.yml's worker `-B` flag) runs in
# the same process as the worker, which double-schedules this task if the
# worker is ever scaled to multiple replicas — move to a dedicated `beat`
# service first if that happens. Hourly is plenty of margin for a 24h window.
celery_app.conf.beat_schedule = {
    "prune-demo-scans-hourly": {
        "task": "prune_demo_scans",
        "schedule": 3600.0,
    },
}

DEMO_SCAN_RETENTION = timedelta(hours=24)
STARTUP_ATTEMPTS = 30
STARTUP_WAIT = 2.0


@worker_init.connect
def _verify_guard_at_startup(**_):
    """A worker that finds its firewall missing does not start (audit N-11). It
    waits up to a minute first: when the guard restarts, the worker starts in its
    new namespace a moment before the guard has loaded the rules. Docker restarts
    a worker that gave up (restart: on-failure) once the guard is healthy."""
    for attempt in range(STARTUP_ATTEMPTS):
        try:
            verify_egress_guard()
            return
        except EgressGuardBroken as e:
            logger.warning("%s (attempt %d of %d)", e, attempt + 1, STARTUP_ATTEMPTS)
            if attempt + 1 == STARTUP_ATTEMPTS:
                logger.critical("%s", e)
                raise SystemExit(1) from e
            time.sleep(STARTUP_WAIT)


def _in_scope_name(host: str, root: str) -> bool:
    host = host.rstrip(".").lower()
    if root == "juice-shop":
        return host == root
    return host == root or host.endswith("." + root)


def _scope_reason(host: str, root: str) -> str | None:
    """Why `host` may not be scanned under `root`, or None if it may. Resolves
    again on every call: DNS can change between queueing and each handoff."""
    host = host.rstrip(".").lower()
    if not _in_scope_name(host, root):
        return "out_of_scope"
    # The bundled test container is the only deliberate internal exception.
    if root == "juice-shop":
        return None
    try:
        if validate_scan_target(host) != host:
            return "invalid"
        # Defense in depth if a public demo target is ever added again: the
        # demo branch of validate_scan_target does not resolve anything.
        if settings.DEMO_MODE and blocked_address(host):
            return "blocked_address"
        return None
    except TargetRejected as e:
        return e.reason
    except (ValueError, socket.gaierror):
        return "invalid"


def _check_scope(host: str, root: str) -> bool:
    """Recheck resolved destinations at each active scanner handoff."""
    return _scope_reason(host, root) is None


def _screen(hosts: list[str], root: str) -> tuple[list[str], Counter]:
    """Splits hosts into those still safe to scan and a count of the dropped
    ones by reason. Each call resolves afresh."""
    kept, dropped = [], Counter()
    for h in hosts:
        reason = _scope_reason(h, root)
        if reason is None:
            kept.append(h)
        else:
            dropped[reason] += 1
    return kept, dropped


def _with_dropped(status: dict, dropped: Counter) -> dict:
    """The stage's status plus, only if something was dropped before it ran,
    {"dropped": {"count": n, "reasons": {reason: n}}}."""
    if not dropped:
        return status
    return {**status, "dropped": {"count": sum(dropped.values()), "reasons": dict(dropped)}}


def _checked_root(root: str) -> str:
    if not _check_scope(root, root):
        raise ValueError(f"Target {root!r} is no longer safe to scan")
    return root


def _live_hostnames(httpx_results: list[dict]) -> set:
    hosts = set()
    for f in httpx_results:
        url = f.get("raw_data", {}).get("url", "")
        host = urllib.parse.urlparse(url).hostname
        if host:
            hosts.add(host)
    return hosts


def _live_urls_by_host(httpx_results: list[dict]) -> dict:
    """host -> the full URL (with real port) httpx confirmed live on it, so
    downstream stages hit the actual working endpoint instead of re-guessing
    default ports 80/443."""
    urls = {}
    for f in httpx_results:
        url = f.get("raw_data", {}).get("url", "")
        host = urllib.parse.urlparse(url).hostname
        if host:
            urls.setdefault(host, url)
    return urls


async def _run_pipeline(target: str):
    """Sequential recon pipeline: subfinder discovers subdomains -> httpx
    confirms which of (target + discovered subdomains) are actually live ->
    nmap/nuclei only scan the target plus confirmed-live discovered
    subdomains, not the full unfiltered subdomain list."""
    stage_status = {}

    _checked_root(target)
    subfinder_results, subfinder_status = await subfinder.run(target)
    stage_status["subfinder"] = subfinder_status

    reported = [f for f in subfinder_results if f.get("raw_data", {}).get("host")]
    subfinder_results = [f for f in reported if _in_scope_name(f["raw_data"]["host"], target)]

    # Every handoff re-screens the discovered hosts (fresh DNS each time) and
    # records what it dropped on the stage about to run, so a name that was
    # public when subfinder found it but resolves to a metadata or private
    # address now never reaches httpx, nmap or nuclei.
    _checked_root(target)
    discovered, dropped = _screen([f["raw_data"]["host"] for f in reported], target)
    httpx_results, httpx_status = await httpx.run([target] + discovered)

    # Screen again now that httpx has run: a name that rebinds while it runs
    # loses its results and is counted too.
    safe_hosts, late = _screen(sorted(_live_hostnames(httpx_results)), target)
    httpx_results = [
        f for f in httpx_results
        if urllib.parse.urlparse(f.get("raw_data", {}).get("url", "")).hostname in safe_hosts
    ]
    stage_status["httpx"] = _with_dropped(httpx_status, dropped + late)
    live_hosts = set(safe_hosts)
    # The original target is always in scope regardless of its own httpx
    # result — only the *discovered* subdomains get filtered by liveness.
    live_discovered = [h for h in discovered if h in live_hosts]

    _checked_root(target)
    live_discovered, dropped = _screen(live_discovered, target)
    scan_targets = [target] + live_discovered
    nmap_results, nmap_status = await nmap.run(scan_targets)
    stage_status["nmap"] = _with_dropped(nmap_status, dropped)

    live_urls = _live_urls_by_host(httpx_results)
    _checked_root(target)
    live_discovered, dropped = _screen(live_discovered, target)
    nuclei_targets = [live_urls.get(t, t) for t in [target] + live_discovered]
    nuclei_results, nuclei_status = await nuclei.run(nuclei_targets)
    stage_status["nuclei"] = _with_dropped(nuclei_status, dropped)

    all_findings = subfinder_results + httpx_results + nmap_results + nuclei_results
    return all_findings, stage_status


@celery_app.task(name="run_scan")
def run_scan(scan_id: str, target: str, audience: str):
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            logger.error(f"Scan {scan_id} not found")
            return

        # Before anything is sent anywhere: is the firewall really in effect?
        try:
            verify_egress_guard()
        except EgressGuardBroken as e:
            logger.error("Scan %s refused: %s", scan_id, e)
            scan.stage_status = {"firewall": {"status": "failed", "detail": str(e)}}
            scan.status = "failed"
            db.commit()
            return

        scan.status = "running"
        db.commit()

        logger.info(f"Running scan pipeline for {target}")
        raw_findings, stage_status = asyncio.run(_run_pipeline(target))

        scan.stage_status = stage_status
        db.commit()

        logger.info(f"Total raw findings: {len(raw_findings)}")

        processor = FindingProcessor()
        db_findings = []

        for raw_f in raw_findings:
            processed = processor.process(raw_f, scan_id, audience)
            db_finding = Finding(**processed)
            db_findings.append(db_finding)

        if db_findings:
            db.add_all(db_findings)
            db.flush()

            # Convert to dicts for correlation engine
            findings_dicts = []
            for f in db_findings:
                findings_dicts.append({
                    "id": str(f.id),
                    "type": f.type,
                    "title": f.title,
                    "raw_data": f.raw_data,
                    "risk_score": f.risk_score,
                    "severity": f.severity,
                    # A copy, not the ORM's own list: apply_modifiers appends to
                    # it in place, and reassigning the *same* list object back
                    # onto the JSON column is invisible to SQLAlchemy's change
                    # detection, so the correlation rows were silently dropped.
                    "reasoning_breakdown": list(f.reasoning_breakdown),
                    "final_risk_score": f.final_risk_score,
                    "correlation_modifier": f.correlation_modifier
                })

            correlation_result = correlation_engine.correlate(findings_dicts)
            updated_dicts = correlation_engine.apply_modifiers(findings_dicts, correlation_result)
            # Zero correlations is often the correct answer (this scan's findings
            # genuinely don't match any rule), but logged explicitly so it's never
            # silently indistinguishable from a rule/data-shape mismatch bug.
            if correlation_result.correlations_found:
                rule_names = [c.rule_name for c in correlation_result.correlations_found]
                logger.info(f"Correlation engine: {len(rule_names)} rule(s) matched: {rule_names}")
            else:
                logger.info("Correlation engine: no rules matched this scan's findings — all correlation_modifier values are 0.0")

            # Update DB with final scores
            for ud in updated_dicts:
                f_obj = next((x for x in db_findings if str(x.id) == ud["id"]), None)
                if f_obj:
                    f_obj.final_risk_score = ud["final_risk_score"]
                    f_obj.severity = ud["severity"]
                    f_obj.business_impact = (
                        "Significant business risk" if ud["severity"] in ("critical", "high")
                        else "Moderate business risk" if ud["severity"] == "medium"
                        else "Minimal business risk"
                    )
                    f_obj.correlation_modifier = ud["correlation_modifier"]
                    f_obj.reasoning_breakdown = ud["reasoning_breakdown"]

        scan.status = "completed" if all(
            stage.get("status") == "success" for stage in stage_status.values()
        ) else "failed"
        db.commit()
        logger.info("Scan %s finished with status %s", scan_id, scan.status)

    except Exception:
        logger.exception("Scan %s failed", scan_id)
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            db.commit()
    finally:
        db.close()


@celery_app.task(name="prune_demo_scans")
def prune_demo_scans():
    """Deletes demo-mode scan records (and their findings) once older than
    DEMO_SCAN_RETENTION. Only ever touches rows with is_demo=True — a
    self-hosted deployment's real scan history is never marked is_demo (see
    routers/scans.py::create_scan), so running this unconditionally is a
    harmless no-op there rather than something that needs its own on/off
    switch."""
    db = SessionLocal()
    try:
        cutoff = datetime.now(timezone.utc) - DEMO_SCAN_RETENTION
        expired_ids = [
            row[0] for row in
            db.query(Scan.id).filter(Scan.is_demo.is_(True), Scan.created_at < cutoff).all()
        ]
        if not expired_ids:
            logger.info("prune_demo_scans: nothing expired")
            return {"pruned": 0}

        # No DB-level ON DELETE CASCADE on findings.scan_id, so findings are
        # deleted explicitly first, in the same transaction as the scans.
        db.query(Finding).filter(Finding.scan_id.in_(expired_ids)).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.id.in_(expired_ids)).delete(synchronize_session=False)
        db.commit()
        logger.info(f"prune_demo_scans: pruned {len(expired_ids)} expired demo scan(s)")
        return {"pruned": len(expired_ids)}
    finally:
        db.close()

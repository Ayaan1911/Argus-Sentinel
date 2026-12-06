"""force_rescan: self-hosted may skip the 24 h reuse of a completed scan; the
public demo may not, because that reuse is what protects its shared daily
scan ceiling. Runs against the throwaway Postgres (see conftest.py)."""
import uuid
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy import text

from app.config import settings


def _scan(engine, target, status, is_demo=False, age=timedelta(hours=1)):
    scan_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO scans (id, target, status, audience, stage_status, is_demo, created_at) "
                 "VALUES (:id, :t, :s, 'student', '{}', :d, :c)"),
            {"id": scan_id, "t": target, "s": status, "d": is_demo, "c": datetime.utcnow() - age})
    return scan_id


def _count(engine, target):
    with engine.begin() as conn:
        return conn.execute(text("SELECT count(*) FROM scans WHERE target = :t"), {"t": target}).scalar_one()


def _redis(start=0):
    """A fake Redis whose counter we can read back, so a test can prove the
    daily ceiling was (or was not) touched."""
    state = {"count": start}
    client = MagicMock()

    async def incr(_key):
        state["count"] += 1
        return state["count"]

    client.incr, client.expire, client.aclose = incr, AsyncMock(), AsyncMock()
    cls = MagicMock()
    cls.from_url = MagicMock(return_value=client)
    return cls, state


# --- self-hosted ---

def test_self_hosted_force_rescan_starts_a_new_scan_and_plain_post_reuses(client, clean_db, auth_headers):
    engine = clean_db["sync_engine"]
    done = _scan(engine, "example.com", "completed")

    with patch("app.routers.scans.run_scan") as task:
        reused = client.post("/api/v1/scans/", json={"target": "example.com"}, headers=auth_headers)
        assert reused.json()["id"] == done
        task.delay.assert_not_called()

        forced = client.post("/api/v1/scans/", json={"target": "example.com", "force_rescan": True},
                             headers=auth_headers)

    assert forced.status_code == 200
    assert forced.json()["id"] != done and forced.json()["status"] == "pending"
    task.delay.assert_called_once()
    assert _count(engine, "example.com") == 2


def test_self_hosted_force_rescan_still_returns_a_scan_already_in_flight(client, clean_db, auth_headers):
    engine = clean_db["sync_engine"]
    running = _scan(engine, "example.com", "running")
    with patch("app.routers.scans.run_scan") as task:
        r = client.post("/api/v1/scans/", json={"target": "example.com", "force_rescan": True}, headers=auth_headers)
    assert r.json()["id"] == running
    task.delay.assert_not_called()
    assert _count(engine, "example.com") == 1


# --- public demo ---

def test_demo_refuses_force_rescan_and_touches_nothing(client, clean_db, auth_headers, monkeypatch):
    engine = clean_db["sync_engine"]
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    done = _scan(engine, "juice-shop", "completed", is_demo=True)
    fake_redis, counter = _redis()

    with patch("app.routers.scans.run_scan") as task, patch("app.routers.scans.Redis", fake_redis):
        refused = client.post("/api/v1/scans/", json={"target": "juice-shop", "force_rescan": True})
        reused = client.post("/api/v1/scans/", json={"target": "juice-shop"})

    assert refused.status_code == 403
    assert reused.status_code == 200 and reused.json()["id"] == done  # the normal path still reuses
    task.delay.assert_not_called()
    assert counter["count"] == 0          # the daily ceiling was never consulted
    assert _count(engine, "juice-shop") == 1


def test_demo_force_rescan_cannot_bypass_the_ceiling(client, clean_db, auth_headers, monkeypatch):
    """Ceiling already spent, no completed scan to reuse: a plain request is
    429, and force_rescan gets nothing a plain request does not."""
    engine = clean_db["sync_engine"]
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_SCAN_DAILY_LIMIT", 1)
    fake_redis, counter = _redis(start=1)  # the one scan of the day is already used

    with patch("app.routers.scans.run_scan") as task, patch("app.routers.scans.Redis", fake_redis):
        plain = client.post("/api/v1/scans/", json={"target": "juice-shop"})
        forced = client.post("/api/v1/scans/", json={"target": "juice-shop", "force_rescan": True})

    assert plain.status_code == 429
    assert forced.status_code == 403
    task.delay.assert_not_called()
    assert counter["count"] == 2  # only the plain request reached the ceiling check (1 -> 2)
    assert _count(engine, "juice-shop") == 0


def test_demo_force_rescan_requests_are_still_rate_limited(client, clean_db, auth_headers, monkeypatch):
    engine = clean_db["sync_engine"]
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    _scan(engine, "juice-shop", "completed", is_demo=True)
    fake_redis, _ = _redis()

    with patch("app.routers.scans.run_scan") as task, patch("app.routers.scans.Redis", fake_redis):
        codes = [client.post("/api/v1/scans/", json={"target": "juice-shop", "force_rescan": True}).status_code
                 for _ in range(5)]

    assert codes == [403, 403, 403, 429, 429]  # 3/minute in demo mode: refusals count against it
    task.delay.assert_not_called()
    assert _count(engine, "juice-shop") == 1

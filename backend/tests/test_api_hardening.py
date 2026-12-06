"""Route-level hardening checks against the throwaway Postgres (conftest.py):
malformed ids are 422 not 500 (AS-13), audience is one of the five personas
(AS-14), search labels (CL-4), and confidence for an unmatched finding (CL-3)."""
import uuid
from unittest.mock import patch

import pytest

BAD_ID = "not-a-uuid"


@pytest.mark.parametrize("path", [
    f"/api/v1/scans/{BAD_ID}", f"/api/v1/scans/{BAD_ID}/status", f"/api/v1/scans/{BAD_ID}/diff",
    f"/api/v1/findings/scan/{BAD_ID}", f"/api/v1/findings/scan/{BAD_ID}/summary", f"/api/v1/findings/{BAD_ID}",
    f"/api/v1/scans/{uuid.uuid4()}/diff?compare_to={BAD_ID}",
])
def test_malformed_ids_are_422(client, auth_headers, path):
    r = client.get(path, headers=auth_headers)
    assert r.status_code == 422
    assert r.json()["error"] == "validation_error"


def test_delete_with_malformed_id_is_422(client, auth_headers):
    assert client.delete(f"/api/v1/scans/{BAD_ID}", headers=auth_headers).status_code == 422


def test_unknown_but_well_formed_id_is_404(client, auth_headers):
    assert client.get(f"/api/v1/scans/{uuid.uuid4()}", headers=auth_headers).status_code == 404


@pytest.mark.parametrize("audience", ["x", "<script>alert(1)</script>", "Student", "a" * 5000, ""])
def test_unknown_audience_is_422(client, auth_headers, audience):
    with patch("app.routers.scans.run_scan"):
        r = client.post("/api/v1/scans/", json={"target": "juice-shop", "audience": audience}, headers=auth_headers)
    assert r.status_code == 422


@pytest.mark.parametrize("audience", ["student", "developer", "bug_bounty_hunter", "pentester", "security_team"])
def test_each_persona_is_accepted(client, auth_headers, audience):
    with patch("app.routers.scans.run_scan"):
        r = client.post("/api/v1/scans/", json={"target": "juice-shop", "audience": audience, "force_rescan": True},
                        headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    assert r.json()["audience"] == audience


def test_intelligence_search_labels_are_whole_words(client, auth_headers):
    r = client.get("/api/v1/intelligence/search", params={"q": "a"}, headers=auth_headers)
    assert r.status_code == 200
    assert {x["type"] for x in r.json()} <= {"service", "technology", "vulnerability"}
    assert {x["type"] for x in r.json()} >= {"service", "vulnerability"}


def test_unmatched_nuclei_finding_is_not_scored_as_confirmed():
    from app.scanners.processor import FindingProcessor
    raw = {"source": "nuclei", "type": "vulnerability", "title": "Zzz Unknown Template: http://x",
           "raw_data": {"template-id": "zzz-no-such-template-id", "info": {"severity": "high", "tags": ["zzz-none"]}}}
    out = FindingProcessor().process(raw, str(uuid.uuid4()), "student")
    assert out["confidence"] == pytest.approx(0.90)  # scanner reliability only; no library bonus without a match


def test_every_route_has_a_default_rate_limit(client, auth_headers):
    # Cheap 422s: nothing reaches the database, so 1,200 of them take seconds.
    codes = [client.get("/api/v1/scans/not-a-uuid", headers=auth_headers).status_code for _ in range(1205)]
    assert codes[:1200] == [422] * 1200
    assert codes[1200:] == [429] * 5


def test_default_limits_by_mode(monkeypatch):
    from app.config import settings
    from app.rate_limit import _default_limit
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    assert _default_limit() == "1200/minute"
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    assert _default_limit() == "300/minute"


# --- CL-6: one definition of a scan's combined risk -------------------------

@pytest.mark.parametrize("max_final, high_count, expected", [
    (8.0, 3, 9.5), (8.0, 2, 8.0), (9.5, 5, 10.0), (0.0, 0, 0.0),
])
def test_combined_risk_score(max_final, high_count, expected):
    from app.engines.correlation import combined_risk_score
    assert combined_risk_score(max_final, high_count) == expected


def test_both_call_sites_use_combined_risk_score(client, auth_headers, clean_db):
    """The correlation engine and the summary route must both go through
    combined_risk_score: replace it and both answers must follow."""
    from sqlalchemy import text
    from app.engines.correlation import CorrelationEngine

    scan_id = str(uuid.uuid4())
    engine = clean_db["sync_engine"]
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO scans (id, target, status, audience) VALUES (:i, 'example.com', 'completed', 'student')"),
                     {"i": scan_id})
        conn.execute(text(
            "INSERT INTO findings (id, scan_id, type, title, severity, confidence, risk_score, final_risk_score, correlation_modifier) "
            "VALUES (:id, :s, 'port', 'f', 'low', 0.9, 3.0, 3.0, 0.0)"), {"id": str(uuid.uuid4()), "s": scan_id})

    def level(patched: bool):
        url = f"/api/v1/findings/scan/{scan_id}/summary"
        if not patched:
            return client.get(url, headers=auth_headers).json()["combined_risk_level"], \
                CorrelationEngine().correlate([{"id": "a", "type": "port", "title": "t", "risk_score": 3.0}]).combined_risk_level
        with patch("app.routers.findings.combined_risk_score", return_value=10.0), \
             patch("app.engines.correlation.combined_risk_score", return_value=10.0):
            return client.get(url, headers=auth_headers).json()["combined_risk_level"], \
                CorrelationEngine().correlate([{"id": "a", "type": "port", "title": "t", "risk_score": 3.0}]).combined_risk_level

    assert level(False) == ("low", "low")
    assert level(True) == ("critical", "critical")

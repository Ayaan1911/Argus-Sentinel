"""Reading scans stored by older versions (audit AS-8). Rows are inserted with
raw SQL, shaped the way older code or scripts/strip_scanner_content.py left
them, then read through the real API against a throwaway Postgres."""
import json
import socket
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from app.scanners.processor import stored_raw_data

# Nuclei's full output as scans stored it before DH-1, with the content the
# strip script removes.
OLD_NUCLEI_RAW = {
    "template-id": "git-config", "info": {"name": "Git Config", "severity": "medium", "tags": ["exposure"]},
    "matched-at": "http://old.example.com/.git/config", "matcher-name": "cfg", "timestamp": "2026-01-01T00:00:00Z",
    "type": "http", "host": "old.example.com", "request": "GET /.git/config", "response": "[core] SECRET",
    "extracted-results": ["AKIAFAKE"], "curl-command": "curl http://old.example.com/.git/config",
}
OLD_NMAP_RAW = {"host": "old.example.com", "port": 22, "protocol": "tcp", "service": "ssh",
                "scripts": {"banner": "SSH-2.0-OpenSSH_7.4 raw banner"}}


def _scan(engine, target, status="completed", stage_status="{}", age_days=40):
    scan_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO scans (id, target, status, audience, stage_status, created_at) "
                 "VALUES (:id, :t, :s, 'student', :ss, :c)"),
            {"id": scan_id, "t": target, "s": status, "ss": stage_status,
             "c": datetime.utcnow() - timedelta(days=age_days)})
    return scan_id


def _finding(engine, scan_id, type_, title, raw_data, **cols):
    """NULL for every optional column unless given, as older rows had them."""
    values = {"id": str(uuid.uuid4()), "scan_id": scan_id, "type": type_, "title": title,
              "raw_data": None if raw_data is None else json.dumps(raw_data),
              "correlation_modifier": None, "technical_impact": None, "business_impact": None,
              "learning_resources": None, "related_findings": None, "audience_guidance": None,
              "reasoning_breakdown": None, "attack_patterns": None, "recommended_actions": None}
    values.update(cols)
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO findings (id, scan_id, type, title, raw_data, severity, confidence, risk_score, "
                 "final_risk_score, correlation_modifier, technical_impact, business_impact, learning_resources, "
                 "related_findings, audience_guidance, reasoning_breakdown, attack_patterns, recommended_actions) "
                 "VALUES (:id, :scan_id, :type, :title, CAST(:raw_data AS JSONB), 'medium', 0.5, 5.0, 5.0, "
                 ":correlation_modifier, :technical_impact, :business_impact, "
                 "CAST(:learning_resources AS JSONB), CAST(:related_findings AS JSONB), "
                 "CAST(:audience_guidance AS JSONB), CAST(:reasoning_breakdown AS JSONB), "
                 "CAST(:attack_patterns AS JSONB), CAST(:recommended_actions AS JSONB))"),
            values)
    return values["id"]


def _read_everything(client, auth_headers, scan_id, expect_findings):
    r = client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["findings"]) == expect_findings
    assert all(f["correlation_modifier"] == 0.0 for f in body["findings"])
    assert client.get(f"/api/v1/scans/{scan_id}/status", headers=auth_headers).status_code == 200
    for path in ("", "/summary"):
        page = client.get(f"/api/v1/findings/scan/{scan_id}{path}", headers=auth_headers)
        assert page.status_code == 200, page.text
    return body


@pytest.mark.parametrize("target", [
    "expired-domain.invalid",     # no longer resolves
    "localhost",                  # now internal
    "100.100.100.200",            # a range older versions let through, now blocked
    "169.254.169.254",
])
def test_old_scan_whose_target_would_be_rejected_today_still_reads(client, auth_headers, clean_db, target):
    engine = clean_db["sync_engine"]
    scan_id = _scan(engine, target)
    _finding(engine, scan_id, "port", "Port 22/tcp: ssh", OLD_NMAP_RAW)
    body = _read_everything(client, auth_headers, scan_id, 1)
    assert body["target"] == target
    assert client.get(f"/api/v1/scans/target/{target}/history", headers=auth_headers).status_code == 200


def test_reading_never_resolves_dns(client, auth_headers, clean_db, monkeypatch):
    scan_id = _scan(clean_db["sync_engine"], "anything.example.com")

    real = socket.getaddrinfo

    def forbidden(host, *args, **kwargs):
        if host == "anything.example.com":  # the database connection resolves its own host
            raise AssertionError("a read must not do a DNS lookup of the scan's target")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers).status_code == 200


def test_old_shaped_record_nulls_and_missing_stage_status_keys(client, auth_headers, clean_db):
    """Older rows: NULL correlation_modifier and optional columns, no raw_data,
    and a stage_status written before some keys (or any) existed."""
    engine = clean_db["sync_engine"]
    scan_id = _scan(engine, "old.example.com", stage_status=json.dumps({"subfinder": {"status": "success"}}))
    _finding(engine, scan_id, "subdomain", "Subdomain: a.old.example.com", None)
    _finding(engine, scan_id, "technology", "Live Host", {})
    _finding(engine, scan_id, "vulnerability", "Git Config", OLD_NUCLEI_RAW)
    body = _read_everything(client, auth_headers, scan_id, 3)
    assert body["stage_status"] == {"subfinder": {"status": "success"}}
    status = client.get(f"/api/v1/scans/{scan_id}/status", headers=auth_headers).json()
    assert status["stage_status"] == {"subfinder": {"status": "success"}}

    empty = _scan(engine, "older.example.com")  # stage_status '{}', before the column was filled in
    assert client.get(f"/api/v1/scans/{empty}", headers=auth_headers).json()["stage_status"] == {}


def test_stripped_record_reads_and_diffs(client, auth_headers, clean_db):
    """Rows rewritten by scripts/strip_scanner_content.py keep only
    stored_raw_data()'s fields; the API must read them and diff them. Every
    other column is current, so this isolates the stripped shape: it reads
    fine on its own (the 500s came from the target check and NULL columns)."""
    engine = clean_db["sync_engine"]
    stripped_vuln = stored_raw_data("vulnerability", OLD_NUCLEI_RAW)
    stripped_port = stored_raw_data("port", OLD_NMAP_RAW)
    assert "response" not in stripped_vuln and "scripts" not in stripped_port

    ids = []
    for age in (40, 5):
        scan_id = _scan(engine, "old.example.com", age_days=age)
        _finding(engine, scan_id, "vulnerability", "Git Config", stripped_vuln, correlation_modifier=0.0)
        _finding(engine, scan_id, "port", "Port 22/tcp: ssh", stripped_port, correlation_modifier=0.0)
        _finding(engine, scan_id, "port", "Port 80/tcp: http", {"host": "old.example.com"},
                 correlation_modifier=0.0)  # nothing but host left
        ids.append(scan_id)

    body = _read_everything(client, auth_headers, ids[1], 3)
    vuln = next(f for f in body["findings"] if f["type"] == "vulnerability")
    assert vuln["raw_data"] == stripped_vuln
    r = client.get(f"/api/v1/scans/{ids[1]}/diff", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["summary"]["unchanged"] == 3

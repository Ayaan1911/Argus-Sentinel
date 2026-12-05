"""Regression tests for audit finding CL-1: Nuclei severity must be read from
``info.severity``. Real Nuclei JSONL has no top-level ``severity`` key, and an
earlier fixture that invented one hid the bug.

_REAL_NUCLEI_RECORD is real output captured on 2026-12-06 from nuclei v3.3.9
(the version pinned in backend/Dockerfile) against the bundled Juice Shop, using
the app's own tag/severity flags. Only the 28 KB "response" body was dropped,
and nothing reads it for vulnerability scoring. The other tests reuse this
record and change only the value of info.severity, never its shape.
"""
import copy
import json
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import text

from app.scanners.processor import FindingProcessor

_REAL_NUCLEI_RECORD = {
    'template': 'http/exposures/configs/prometheus-metrics.yaml',
    'template-url': 'https://cloud.projectdiscovery.io/public/prometheus-metrics',
    'template-id': 'prometheus-metrics',
    'template-path': '/root/nuclei-templates/http/exposures/configs/prometheus-metrics.yaml',
    'info': {'name': 'Prometheus Metrics - Detect',
             'author': ['dhiyaneshdk', 'philippedelteil'],
             'tags': ['exposure', 'prometheus', 'hackerone', 'config', 'vuln'],
             'description': 'Prometheus metrics page was detected.',
             'reference': ['https://github.com/prometheus/prometheus',
                           'https://hackerone.com/reports/1026196'],
             'severity': 'medium',
             'metadata': {'max-request': 2},
             'classification': {'cve-id': None,
                                'cwe-id': ['cwe-200'],
                                'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
                                'cvss-score': 5.3}},
    'type': 'http',
    'host': 'juice-shop:3000',
    'port': '3000',
    'scheme': 'http',
    'url': 'http://juice-shop:3000',
    'matched-at': 'http://juice-shop:3000/metrics',
    'request': 'GET /metrics HTTP/1.1\r\n'
               'Host: juice-shop:3000\r\n'
               'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 '
               '(KHTML, like Gecko) Version/17.4.1 Safari/605.9.21\r\n'
               'Connection: close\r\n'
               'Accept: */*\r\n'
               'Accept-Language: en\r\n'
               'Accept-Encoding: gzip\r\n'
               '\r\n',
    'ip': '172.23.0.4',
    'timestamp': '2026-12-05T20:23:55.076193847Z',
    'curl-command': "curl -X 'GET' -H 'Accept: */*' -H 'Accept-Language: en' -H 'User-Agent: "
                    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, '
                    "like Gecko) Version/17.4.1 Safari/605.9.21' 'http://juice-shop:3000/metrics'",
    'matcher-status': True,
}


def _record(severity):
    rec = copy.deepcopy(_REAL_NUCLEI_RECORD)
    rec["info"]["severity"] = severity
    return rec


def test_real_record_has_no_top_level_severity():
    # Guards the fixture itself: if someone "helpfully" adds a top-level
    # severity key again, the regression below would stop proving anything.
    assert "severity" not in _REAL_NUCLEI_RECORD
    assert _REAL_NUCLEI_RECORD["info"]["severity"] == "medium"


@pytest.mark.parametrize("severity, score, level", [
    ("critical", 9.0, "critical"),
    ("high", 7.0, "high"),
    ("medium", 5.0, "medium"),
    ("low", 3.0, "low"),
    ("info", 1.0, "informational"),
])
def test_nuclei_info_severity_drives_score(severity, score, level):
    raw = {"source": "nuclei", "type": "vulnerability",
           "title": f"Prometheus Metrics - Detect: {_REAL_NUCLEI_RECORD['matched-at']}",
           "raw_data": _record(severity)}
    result = FindingProcessor().process(raw, "scan", "student")
    assert result["risk_score"] == score
    assert result["severity"] == level


def test_critical_nuclei_finding_is_stored_as_critical(clean_db):
    """End-to-end through the real nuclei parser, processor, correlation and
    Postgres: a critical finding must be stored as critical, not 1.0."""
    from app.tasks.scan_tasks import run_scan

    scan_id = str(uuid.uuid4())
    with clean_db["sync_engine"].begin() as conn:
        conn.execute(text("INSERT INTO scans (id, target, status, audience, stage_status, is_demo) "
                          "VALUES (:id, 'juice-shop', 'pending', 'student', '{}', false)"), {"id": scan_id})

    empty = AsyncMock(return_value=("", "", {"status": "success", "detail": None}))
    nuclei_out = AsyncMock(return_value=(json.dumps(_record("critical")), "", {"status": "success", "detail": None}))
    with patch("app.scanners.httpx.run_subprocess", new=empty), \
         patch("app.scanners.nmap.run_subprocess", new=empty), \
         patch("app.scanners.nuclei.run_subprocess", new=nuclei_out):
        run_scan(scan_id, "juice-shop", "student")

    with clean_db["sync_engine"].begin() as conn:
        row = conn.execute(text("SELECT severity, risk_score, final_risk_score FROM findings "
                                "WHERE scan_id = :id AND type = 'vulnerability'"), {"id": scan_id}).one()
    assert row == ("critical", 9.0, 9.0)

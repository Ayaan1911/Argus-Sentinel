"""Argus stores proof that something is exposed, never what was exposed
(SECURITY_AUDIT DH-1). A real-shaped generic-env match whose response holds a
fake AWS key goes through the real parsers, processor, correlation and
Postgres; the key must appear nowhere in the database or any API response."""
import json
import sys
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import text

from app.scanners.processor import stored_raw_data

# Built at runtime so the repo never holds a key-shaped literal.
KEY_ID = "AKIA" + "ARGUSFAKE0000001"
SECRET = "argusFake" + "Secret0000000000000000000000000000"
ENV_BODY = f"APP_ENV=production\nAWS_ACCESS_KEY_ID={KEY_ID}\nAWS_SECRET_ACCESS_KEY={SECRET}\n"

NUCLEI_MATCH = {
    "template": "http/exposures/configs/generic-env.yaml",
    "template-url": "https://cloud.projectdiscovery.io/public/generic-env",
    "template-id": "generic-env",
    "template-path": "/opt/nuclei-templates/http/exposures/configs/generic-env.yaml",
    "info": {"name": "Generic Env File Disclosure", "author": ["x"],
             "tags": ["config", "exposure", "generic"], "severity": "high"},
    "type": "http",
    "host": "juice-shop:3000",
    "port": "3000",
    "scheme": "http",
    "url": "http://juice-shop:3000",
    "matched-at": "http://juice-shop:3000/.env",
    "matcher-name": "env-file",
    "extracted-results": [f"AWS_SECRET_ACCESS_KEY={SECRET}", KEY_ID],
    "request": "GET /.env HTTP/1.1\r\nHost: juice-shop:3000\r\n\r\n",
    "response": f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{ENV_BODY}",
    "meta": {"paths": "/.env"},
    "ip": "172.23.0.4",
    "timestamp": "2026-12-06T10:00:00Z",
    "curl-command": f"curl -X 'GET' 'http://juice-shop:3000/.env' # {KEY_ID}",
    "matcher-status": True,
}

NMAP_XML = f"""<?xml version="1.0"?><nmaprun><host><address addr="172.23.0.4" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="3000"><state state="open"/>
<service name="ppp" product="" version=""/>
<script id="fingerprint-strings" output="GetRequest: HTTP/1.1 200 OK {ENV_BODY}"/>
</port></ports></host></nmaprun>"""


def _ok(out: str) -> AsyncMock:
    return AsyncMock(return_value=(out, "", {"status": "success", "detail": None}))


def _scan(engine) -> str:
    from app.tasks.scan_tasks import run_scan

    scan_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO scans (id, target, status, audience, stage_status, is_demo) "
                          "VALUES (:id, 'juice-shop', 'pending', 'student', '{}', false)"), {"id": scan_id})
    with patch("app.scanners.httpx.run_subprocess", new=_ok("")), \
         patch("app.scanners.nmap.run_subprocess", new=_ok(NMAP_XML)), \
         patch("app.scanners.nuclei.run_subprocess", new=_ok(json.dumps(NUCLEI_MATCH))):
        run_scan(scan_id, "juice-shop", "student")
    return scan_id


def _assert_clean(blob: str, where: str) -> None:
    for needle in (KEY_ID, SECRET, "APP_ENV"):
        assert needle not in blob, f"{needle[:8]}... found in {where}"


def test_secret_from_target_is_nowhere_in_db_or_api(client, auth_headers, clean_db):
    engine = clean_db["sync_engine"]
    old, new = _scan(engine), _scan(engine)

    with engine.begin() as conn:
        rows = conn.execute(text("SELECT f::text FROM findings f")).scalars().all()
        rows += conn.execute(text("SELECT s::text FROM scans s")).scalars().all()
        stored = conn.execute(text("SELECT raw_data FROM findings WHERE type = 'vulnerability' "
                                   "AND scan_id = :id"), {"id": new}).scalar_one()
    assert len(rows) == 6
    _assert_clean("\n".join(rows), "the database")
    # the proof is kept
    assert stored["template-id"] == "generic-env" and stored["matched-at"].endswith("/.env")
    assert stored["matcher-name"] == "env-file" and stored["info"]["severity"] == "high"

    finding_ids = [f["id"] for f in client.get(f"/api/v1/findings/scan/{new}", headers=auth_headers).json()]
    assert len(finding_ids) == 2
    paths = ["/api/v1/scans/", "/api/v1/scans/dashboard-stats", f"/api/v1/scans/{new}",
             f"/api/v1/scans/{new}/status", f"/api/v1/scans/{new}/diff",
             "/api/v1/scans/target/juice-shop/history", f"/api/v1/findings/scan/{new}",
             f"/api/v1/findings/scan/{new}/summary", f"/api/v1/scans/{old}"]
    paths += [f"/api/v1/findings/{fid}" for fid in finding_ids]
    for path in paths:
        resp = client.get(path, headers=auth_headers)
        assert resp.status_code == 200, (path, resp.status_code)
        _assert_clean(resp.text, path)


def test_cleanup_script_strips_old_rows_and_is_idempotent(clean_db, monkeypatch, capsys):
    from app.config import settings

    engine = clean_db["sync_engine"]
    scan_id = _scan(engine)
    port_raw = {"host": "172.23.0.4", "port": 3000, "protocol": "tcp", "service": "ppp",
                "scripts": {"fingerprint-strings": ENV_BODY}}
    with engine.begin() as conn:  # put back what scans stored before the fix
        conn.execute(text("UPDATE findings SET raw_data = CAST(:r AS jsonb) WHERE type = 'vulnerability'"),
                     {"r": json.dumps(NUCLEI_MATCH)})
        conn.execute(text("UPDATE findings SET raw_data = CAST(:r AS jsonb) WHERE type = 'port'"),
                     {"r": json.dumps(port_raw)})

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import strip_scanner_content

    monkeypatch.setattr(settings, "DATABASE_URL", engine.url.render_as_string(hide_password=False))
    for argv, expected in ((["--apply"], "stripped: 2 (applied)"), (["--apply"], "stripped: 0 (applied)")):
        monkeypatch.setattr(sys, "argv", ["strip_scanner_content.py", *argv])
        strip_scanner_content.main()
        assert expected in capsys.readouterr().out

    with engine.begin() as conn:
        rows = conn.execute(text("SELECT raw_data::text FROM findings WHERE scan_id = :id"),
                            {"id": scan_id}).scalars().all()
    _assert_clean("\n".join(rows), "the database after cleanup")


def test_vacuum_removes_old_row_versions_from_the_table(clean_db, monkeypatch, capsys):
    """After --apply a plain UPDATE leaves the old content in the heap; --vacuum rewrites the table without it (N-12)."""
    from app.config import settings
    from sqlalchemy import text
    engine = clean_db["sync_engine"]
    scan_id = _scan(engine)
    marker = "VACUUM-TEST-MARKER-" + "x" * 24
    with engine.begin() as conn:
        conn.execute(text("UPDATE findings SET raw_data = CAST(:r AS jsonb) WHERE type = 'vulnerability'"),
                     {"r": json.dumps({**NUCLEI_MATCH, "extracted-results": [marker]})})
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import strip_scanner_content

    def in_table_file() -> bool:  # the heap file itself, as the server has it on disk
        with engine.begin() as conn:
            conn.execute(text("CHECKPOINT"))
            data = conn.execute(text("SELECT pg_read_binary_file(pg_relation_filepath('findings'))")).scalar()
        return marker.encode() in bytes(data)

    monkeypatch.setattr(settings, "DATABASE_URL", engine.url.render_as_string(hide_password=False))
    monkeypatch.setattr(sys, "argv", ["strip_scanner_content.py", "--apply"])
    strip_scanner_content.main()
    assert "stripped: 1 (applied)" in capsys.readouterr().out
    assert in_table_file(), "the old row version is still in the table file after a plain UPDATE"

    monkeypatch.setattr(sys, "argv", ["strip_scanner_content.py", "--apply", "--vacuum"])
    strip_scanner_content.main()
    assert "vacuumed:" in capsys.readouterr().out
    assert not in_table_file()

    monkeypatch.setattr(sys, "argv", ["strip_scanner_content.py", "--vacuum"])
    with pytest.raises(SystemExit):
        strip_scanner_content.main()  # a dry run has nothing to vacuum


def test_stored_raw_data_keeps_what_scoring_and_diff_need():
    kept = stored_raw_data("vulnerability", NUCLEI_MATCH)
    assert set(kept) == {"template-id", "info", "matched-at", "matcher-name", "timestamp",
                         "type", "host", "ip", "port", "scheme", "url"}
    port = {"host": "h", "port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
            "password_auth_enabled": True, "no_authentication": False, "scripts": {"banner": "x"}}
    assert stored_raw_data("port", port) == {k: v for k, v in port.items() if k != "scripts"}
    assert stored_raw_data("vulnerability", kept) == kept  # idempotent

"""Runs the same validation as `python scripts/validate_intelligence.py`
against every argus-intelligence/*.json entry, as part of the normal test
suite — so a malformed contributed entry fails CI immediately instead of
silently breaking the intelligence loader at runtime (loader.py currently
just logs a warning and skips a file it can't parse)."""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_intelligence import validate  # noqa: E402


def test_intelligence_library_entries_are_valid():
    errors = validate()
    assert not errors, "argus-intelligence validation failed:\n" + "\n".join(f"  {e}" for e in errors)


import json  # noqa: E402

import pytest  # noqa: E402

import validate_intelligence  # noqa: E402


def test_service_match_names_are_names_nmap_reports():
    known, source = validate_intelligence.nmap_known_names()
    if known is None:
        pytest.skip(f"nmap data unavailable ({source}); CI checks this inside the worker image")
    assert validate_intelligence.validate_nmap_service_names(known) == []


def test_made_up_nmap_name_fails(tmp_path, monkeypatch):
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "dns.json").write_text(json.dumps({"nmap_service_names": ["dns-server"]}))
    (tmp_path / "services" / "rdp.json").write_text(json.dumps({}))
    (tmp_path / "services" / "subdomain.json").write_text(json.dumps({}))
    monkeypatch.setattr(validate_intelligence, "INTELLIGENCE_DIR", tmp_path)
    known = {"service": {"domain", "ms-wbt-server"}, "product": set()}
    errors = validate_intelligence.validate_nmap_service_names(known)
    assert any("'dns-server' is not a service name nmap reports" in e for e in errors)
    assert any("rdp.json: missing nmap_service_names and nmap_product_names" in e for e in errors)
    assert not any("subdomain" in e for e in errors)


def test_made_up_nmap_product_name_fails(tmp_path, monkeypatch):
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "minio.json").write_text(json.dumps(
        {"nmap_product_names": ["MinIO  s3-COMPATIBLE object store", "MinIO Object Server"]}))
    monkeypatch.setattr(validate_intelligence, "INTELLIGENCE_DIR", tmp_path)
    probes = r"match http m|^HTTP/1\.1 403.*MinIO|s p/MinIO S3-compatible object store/ cpe:/a:minio:minio/"
    known = validate_intelligence._parse_nmap_names("", probes)
    errors = validate_intelligence.validate_nmap_service_names(known)
    # case and spacing are normalized; a product nmap never reports is not
    assert len(errors) == 1 and "'minio object server' is not a product name nmap reports" in errors[0]

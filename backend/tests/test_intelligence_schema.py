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
    errors = validate_intelligence.validate_nmap_service_names({"domain", "ms-wbt-server"})
    assert any("'dns-server' is not a service name nmap reports" in e for e in errors)
    assert any("rdp.json: missing nmap_service_names" in e for e in errors)
    assert not any("subdomain" in e for e in errors)

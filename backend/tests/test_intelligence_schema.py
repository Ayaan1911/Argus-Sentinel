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


# --- learning_resources links are http(s) only (audit AS-4) ---

BAD_LINKS = [
    "javascript:alert(document.domain)", "JaVaScRiPt:alert(1)", "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd", "vbscript:msgbox(1)", "ftp://example.com/x", "mailto:a@example.com",
    "//example.com/x", "/relative", "not a url", "https://", "https:///path", "https://exa mple.com",
    " https://example.com", "https://example.com\n", "HTTPS://example.com", "http:/example.com", "",
]


def _library_with_links(tmp_path, monkeypatch, links):
    """A one-entry copy of the library whose learning_resources are `links`."""
    real = validate_intelligence.INTELLIGENCE_DIR
    entry = json.loads(next((real / "vulnerabilities").glob("*.json")).read_text(encoding="utf-8"))
    entry["learning_resources"] = links
    for category in validate_intelligence.CATEGORIES:
        (tmp_path / category).mkdir()
    (tmp_path / "vulnerabilities" / "x.json").write_text(json.dumps(entry), encoding="utf-8")
    (tmp_path / "schema.json").write_text((real / "schema.json").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(validate_intelligence, "INTELLIGENCE_DIR", tmp_path)
    monkeypatch.setattr(validate_intelligence, "SCHEMA_PATH", tmp_path / "schema.json")
    return validate_intelligence.validate()


@pytest.mark.parametrize("link", BAD_LINKS)
def test_validator_fails_on_a_non_http_link(tmp_path, monkeypatch, link):
    errors = _library_with_links(tmp_path, monkeypatch, ["https://owasp.org/ok", link])
    assert any("learning_resources.1" in e for e in errors), errors
    assert not any("learning_resources.0" in e for e in errors)


def test_schema_alone_rejects_a_javascript_link(tmp_path, monkeypatch):
    """The schema's own pattern must hold without the extra check in validate()."""
    import jsonschema

    schema = json.loads(validate_intelligence.SCHEMA_PATH.read_text(encoding="utf-8"))
    links = {"type": "array", **schema["properties"]["learning_resources"]}
    checker = jsonschema.Draft202012Validator(links)
    assert not list(checker.iter_errors(["https://owasp.org/x", "http://example.com"]))
    for link in ("javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "ftp://x.test/"):
        assert list(checker.iter_errors([link])), link


def test_validator_accepts_http_and_https_links(tmp_path, monkeypatch):
    errors = _library_with_links(tmp_path, monkeypatch, ["https://owasp.org/x?a=1#b", "http://example.com/"])
    assert not [e for e in errors if "learning_resources" in e], errors


def test_link_error_names_the_scheme():
    (error,) = validate_intelligence.check_link_schemes({"learning_resources": ["javascript:alert(1)"]})
    assert "'javascript'" in error and "learning_resources.0" in error

"""
Test: processor correctly matches nuclei findings to Intelligence Library entries
via tag-based lookup — verifying the full chain:
  nuclei finding (tagged) → processor → kb_entry → reasoning + audience guidance
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.scanners.processor import FindingProcessor

processor = FindingProcessor()

# --- Mismapping regressions (2026-12-06). Real template names/tags from
# nuclei-templates v10.5.4: passive tech detections that used to pick up
# attack-class guidance — "sql" tag -> SQL injection entry (since removed),
# and the "rce" title keyword substring-matching "commerce" (entry since removed). ---
def test_sql_client_detection_does_not_get_sqli_guidance():
    raw_data = {"info": {"name": "Elasticsearch - SQL Client Detection", "severity": "info",
                         "tags": ["elasticsearch", "tech", "sql", "discovery"]}}
    entry = processor._match_vuln_entry(raw_data, "Elasticsearch - SQL Client Detection: http://t")
    assert entry is None or "sql injection" not in str(entry.get("service", "")).lower()


def test_commerce_detection_does_not_match_rce():
    raw_data = {"info": {"name": "WooCommerce Detection", "severity": "info",
                         "tags": ["tech", "wordpress", "wp-plugin", "top-100", "top-200", "discovery"]}}
    entry = processor._match_vuln_entry(raw_data, "WooCommerce Detection: http://t")
    assert entry is None


# --- Previously-orphaned entries (added nuclei_tags/title_keywords this
# session — before that, these entries had rich JSON but nothing in
# processor.py ever routed a real finding to them) ---
def test_missing_security_headers_now_matches():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "HTTP Missing Security Headers: http://juice-shop:3000",
        "raw_data": {
            "info": {"name": "HTTP Missing Security Headers", "severity": "info",
                      "tags": ["misconfig", "headers", "generic"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-headers", audience="developer")
    assert result["technical_impact"] != "Unknown"
    assert result["audience_guidance"].get("developer")


def test_exposed_api_docs_now_matches():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "Public Swagger API - Detect: http://juice-shop:3000/api-docs/swagger.yaml",
        "raw_data": {
            "info": {"name": "Public Swagger API - Detect", "severity": "info",
                      "tags": ["swagger", "exposure"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-swagger", audience="developer")
    assert result["technical_impact"] != "Unknown"
    assert "api" in result["technical_impact"].lower() or "swagger" in result["technical_impact"].lower() or "documentation" in result["technical_impact"].lower()


# --- New vulnerability entries added this session ---
def test_exposed_git_matches():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "Git Config File - Detect: http://example.com/.git/config",
        "raw_data": {
            "info": {"name": "Git Config File", "severity": "medium", "tags": ["git", "exposure"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-git", audience="pentester")
    assert result["technical_impact"] != "Unknown"
    assert result["audience_guidance"].get("pentester")


def test_exposed_env_matches():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "Environment File Exposure: http://example.com/.env",
        "raw_data": {
            "info": {"name": "Environment File Exposure", "severity": "critical", "tags": ["exposure", "env"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-env", audience="security_team")
    assert result["technical_impact"] != "Unknown"
    assert result["severity"] in ("critical", "high")  # severity comes from finding_data, not the KB entry


def test_default_credentials_matches_its_panel_templates_by_id():
    # Real loaded template (nuclei-templates v10.5.4): tags panel/exposure would
    # pick exposed_admin_panel; the listed template ID takes precedence.
    raw_data = {"template-id": "ambari-exposure",
                "info": {"name": "Apache Ambari Exposure Admin Login Panel", "severity": "info",
                         "tags": ["panel", "apache", "ambari", "exposure", "discovery"]}}
    entry = processor._match_vuln_entry(raw_data, "Apache Ambari Exposure Admin Login Panel: http://t")
    assert "ambari-exposure" in entry["nuclei_template_ids"]
    assert "default credentials" in entry["vulnerability_class"].lower()


def test_other_panels_still_get_exposed_admin_panel():
    raw_data = {"template-id": "konga-panel",
                "info": {"name": "Konga Panel - Detect", "severity": "info",
                         "tags": ["panel", "konga", "tech", "discovery"]}}
    entry = processor._match_vuln_entry(raw_data, "Konga Panel - Detect: http://t")
    assert entry["vulnerability_class"] == "Exposed Admin Panel"


def test_exposed_cicd_config_matches():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "Exposed GitLab CI Config: http://example.com/.gitlab-ci.yml",
        "raw_data": {
            "info": {"name": "Exposed GitLab CI Config", "severity": "low", "tags": ["exposure", "ci"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-cicd", audience="developer")
    assert result["technical_impact"] != "Unknown"


def test_ambiguous_generic_tag_prefers_more_specific_entry():
    # A finding tagged only with the generic "exposure" tag (shared by 7+
    # entries) should still resolve to the entry with the most specific
    # overlapping tag once a distinguishing tag is present.
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "Some Config Exposure",
        "raw_data": {
            "info": {"name": "Some Config Exposure", "severity": "low", "tags": ["exposure", "git", "config"]},
        }
    }
    result = processor.process(raw, scan_id="test-scan-ambiguous", audience="student")
    assert "git" in result["technical_impact"].lower()


# --- Unmatched finding — should not crash ---
def test_unmatched_finding_returns_base_result():
    raw = {
        "source": "nuclei",
        "type": "vulnerability",
        "title": "FingerprintHub Technology Fingerprint: http://juice-shop:3000",
        "raw_data": {
            "info": {
                "name": "FingerprintHub Technology Fingerprint",
                "severity": "info",
                "tags": ["tech", "discovery"],
            },
            "matched-at": "http://juice-shop:3000",
        }
    }
    result = processor.process(raw, scan_id="test-scan-4", audience="student")

    # Should not crash, should return informational base score
    assert result["final_risk_score"] >= 0
    assert result["severity"] == "informational"
    print(f"  ✓ Unmatched finding: severity={result['severity']}, risk={result['final_risk_score']}")


if __name__ == "__main__":
    print("\n=== Processor Intelligence Library Matching Tests ===\n")

    tests = [
        test_sql_client_detection_does_not_get_sqli_guidance,
        test_commerce_detection_does_not_match_rce,
        test_unmatched_finding_returns_base_result,
    ]

    passed = 0
    failed = 0
    for test in tests:
        print(f"Running {test.__name__}:")
        try:
            test()
            print(f"  PASSED\n")
            passed += 1
        except AssertionError as e:
            print(f"  FAILED: {e}\n")
            failed += 1

    print(f"=== Results: {passed} passed, {failed} failed ===")
    sys.exit(0 if failed == 0 else 1)


# --- SC-1 upgrade re-check (2026-12-06): real template ids/names/tags from
# nuclei-templates v10.5.4. Generic tags ("exposure", "config", "misconfig")
# used to decide matches, with ties broken by load order. ---
def _key(entry):
    data = processor.loader.data
    return next((f"{c}/{k}" for c, d in data.items() for k, v in d.items() if v is entry), None)


def test_prometheus_metrics_gets_debug_endpoint_guidance_not_cicd():
    raw = {"info": {"name": "Prometheus Metrics - Detect",
                    "tags": ["exposure", "prometheus", "hackerone", "config", "vuln"]}}
    entry = processor._match_vuln_entry(raw, "Prometheus Metrics - Detect: http://juice-shop:3000/metrics")
    assert _key(entry) == "vulnerabilities/info_disclosure_debug"


def test_generic_exposure_tag_alone_matches_nothing():
    # backup-directory-listing went to directory_listing; most "exposure"-only
    # templates did, whatever they detect.
    raw = {"info": {"name": "Joomla! Database File List", "tags": ["exposure", "joomla", "database", "edb", "vuln"]}}
    assert processor._match_vuln_entry(raw, "Joomla! Database File List: http://t") is None


def test_misconfig_tag_alone_is_not_missing_security_headers():
    raw = {"info": {"name": "Apache CouchDB - Unauthenticated Access",
                    "tags": ["apache", "couchdb", "unauth", "misconfig", "vuln"]}}
    assert processor._match_vuln_entry(raw, "Apache CouchDB - Unauthenticated Access: http://t") is None


def test_distinctive_tag_still_matches():
    raw = {"info": {"name": "Git Configuration - Detect", "tags": ["config", "git", "exposure", "vuln"]}}
    assert _key(processor._match_vuln_entry(raw, "Git Configuration - Detect: http://t")) == "vulnerabilities/exposed_git"


def test_apache_tag_on_other_products_is_not_apache_httpd():
    raw = {"info": {"name": "Apache CouchDB - Unauthenticated Access", "tags": ["apache", "couchdb", "misconfig"]}}
    assert processor._fallback_service_entry(raw, "Apache CouchDB - Unauthenticated Access: http://t") is None
    httpd = {"info": {"name": "Apache HTTP Server Test Page", "tags": ["tech", "apache", "discovery"]}}
    assert _key(processor._fallback_service_entry(httpd, "Apache HTTP Server Test Page: http://t")) == "technologies/apache"


def test_rsshub_is_not_ssh():
    raw = {"info": {"name": "RSSHub Detect", "tags": ["tech", "rsshub", "discovery"]}}
    assert processor._fallback_service_entry(raw, "RSSHub Detect: http://t") is None


def test_httpx_tech_names_reach_technology_entries():
    # What httpx -td reports (scanme.nmap.org, httpx 1.6.5 and 1.13.0 alike).
    assert _key(processor.loader.get_technology("Apache HTTP Server")) == "technologies/apache"
    assert _key(processor.loader.get_technology("Apache Tomcat")) == "technologies/tomcat"
    assert _key(processor.loader.get_technology("apache")) == "technologies/apache"



# nmap reports its own service names, which differ from the entry names for
# several services (e.g. DNS is "domain"); nmap_service_names maps them.
NMAP_NAME_TO_ENTRY = {"domain": "DNS", "ms-wbt-server": "RDP", "microsoft-ds": "SMB",
                      "netbios-ssn": "SMB", "mongod": "MongoDB", "memcache": "Memcached",
                      "ssh": "SSH", "submission": "SMTP"}


def test_nmap_service_names_reach_their_entries():
    for nmap_name, entry in NMAP_NAME_TO_ENTRY.items():
        assert processor.loader.match_nmap_service(nmap_name)["service"] == entry, nmap_name
    assert processor.loader.match_nmap_service("tcpwrapped") is None
    assert processor.loader.match_nmap_service("") is None


def test_port_finding_uses_nmap_name_and_falls_back_to_generic_port():
    dns = processor.loader.get_service("dns")
    generic = processor.loader.get_service("generic_port")
    for name, want in (("domain", dns), ("tcpwrapped", generic)):
        out = processor.process({"type": "port", "title": f"Port 53/tcp: {name}", "source": "nmap",
                                 "raw_data": {"service": name}}, "scan", "developer")
        assert out["technical_impact"] == want["description"], name


def test_port_finding_matches_nmap_product_exactly(monkeypatch):
    # No entry lists a product yet (real -sV of current MinIO and of
    # Elasticsearch 7.17 and 8.17 reports neither product, 2026-12-06), so a
    # stand-in entry gets a real nmap product string; nmap reports that
    # service as "http".
    es = {"description": "stand-in", "nmap_product_names": ["Elasticsearch REST API"]}
    monkeypatch.setitem(processor.loader.data["services"], "stand_in", es)
    http = processor.loader.get_service("http")
    for product, want in (("Elasticsearch REST API", es), ("elasticsearch  rest API", es),
                          ("Elasticsearch", http), ("Elasticsearch REST API proxy", http)):  # no substrings
        out = processor.process({"type": "port", "title": "Port 9200/tcp: http", "source": "nmap",
                                 "raw_data": {"service": "http", "product": product}}, "scan", "developer")
        assert out["technical_impact"] == want["description"], product


def test_minio_console_matches_httpx_server_or_title_exactly():
    # httpx 1.13.0 on MinIO RELEASE.2026-11-23 port 9001: webserver and title
    # are both "MinIO Console"; port 9000 (the S3 API) reports neither.
    for raw in ({"webserver": "MinIO Console", "title": ""}, {"title": "minio   CONSOLE"}):
        result = processor.process({"type": "technology", "source": "httpx", "title": "Live Host",
                                    "raw_data": raw}, "s", "student")
        assert result["technical_impact"].startswith("The MinIO Console is the administrative"), raw
    for near in ("MinIO Console Login", "MinIO", "Console"):
        assert processor.loader.get_technology(near) is None, near

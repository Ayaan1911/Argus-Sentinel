"""The static red-flag rules of scripts/check_passive_scope.py --static."""
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
os.environ.setdefault("ARGUS_BACKEND", str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_passive_scope as cps  # noqa: E402


def _http(raw: str, tags: str = "exposure") -> dict:
    return {"id": "t", "info": {"tags": tags}, "http": [{"raw": [raw]}]}


def test_plain_get_is_not_flagged_and_an_ssh_handshake_only_for_its_protocol():
    assert cps.red_flags(_http("GET /.env HTTP/1.1\nHost: {{Hostname}}\n")) == []
    ssh = {"id": "s", "info": {"tags": "ssh"}, "javascript": [{
        "code": 'let c = require("nuclei/ssh").SSHClient(); c.ConnectSSHInfoMode(Host, Port);',
        "args": {"Host": "{{Host}}", "Port": "22"}}]}
    # Not a login, so the only flag is that the request dump cannot see non-HTTP traffic.
    assert cps.red_flags(ssh) == ["protocol javascript (not covered by the request dump)"]


def test_red_flags():
    cases = {
        "method POST": _http("POST /api HTTP/1.1\nHost: {{Hostname}}\n\n{}"),
        "cache PURGE": _http("PURGE / HTTP/1.1\nHost: {{Hostname}}\n"),
        "credentials": _http("POST /x HTTP/1.1\nHost: {{Hostname}}\n\nusername=admin&password=admin"),
        "login/registration flow": _http("POST /user/register HTTP/1.1\nHost: {{Hostname}}\n\n{}"),
        "header spoofing": _http("GET /admin HTTP/1.1\nHost: {{Hostname}}\nX-Forwarded-For: 127.0.0.1\n"),
        "third-party host api.github.com": _http("GET /user HTTP/1.1\nHost: api.github.com\n"),
        "tag instrusive": _http("GET / HTTP/1.1\nHost: {{Hostname}}\n", tags="exposure,instrusive"),
        "attack-shaped payload: path traversal": {"id": "p", "info": {}, "http": [{
            "path": ["{{BaseURL}}/{{p}}"], "payloads": {"p": ["../../etc/passwd"]}}]},
        "payloads/fuzzing/attack": {"id": "q", "info": {}, "http": [{
            "path": ["{{BaseURL}}/{{p}}"], "payloads": {"p": ["backup.sql", "db.sql"]}}]},
    }
    for flag, template in cases.items():
        assert flag in cps.red_flags(template), flag
    tcp = {"id": "f", "info": {}, "tcp": [{"inputs": [{"data": "USER anonymous\r\nPASS x\r\n"}]}]}
    assert "login/registration flow" in cps.red_flags(tcp)


def test_static_mode_lists_candidates_without_exclusions():
    cmd = ["nuclei", "-tags", "exposure", "-etags", "sqli,xss", "-eid", "a,b", "-silent"]
    assert cps._without_exclusions(cmd) == ["nuclei", "-tags", "exposure", "-silent"]


def test_every_reviewed_entry_states_flags_and_reason():
    reviewed = json.loads(cps.REVIEWED_FILE.read_text(encoding="utf-8"))
    assert reviewed
    for tid, entry in reviewed.items():
        assert entry["flags"] and len(entry["reason"]) > 10, tid


# The five templates the independent verification found breaking the rule while passing both
# modes (audit N-9), rebuilt from their real requests. Each must be flagged by the static rules.
def _get(path, headers=None, id_="x", name="x", tags="misconfig"):
    return {"id": id_, "info": {"name": name, "tags": tags},
            "http": [{"method": "GET", "path": [path], **({"headers": headers} if headers else {})}]}


N9 = {
    "aem-cached-pages": _get("{{BaseURL}}/dispatcher/invalidate.cache", {"CQ-Handle": "/content", "CQ-Path": "/content"},
                             id_="aem-cached-pages", name="Invalidate / Flush Cached Pages on AEM"),
    "bitbucket-auth-bypass": _get("{{BaseURL}}/admin%20/db", id_="bitbucket-auth-bypass",
                                  name="Bitbucket Server > 4.8 - Authentication Bypass", tags="misconfig,auth-bypass"),
    "ruijie-excu-shell": _http("GET /EXCU_SHELL HTTP/1.1\nHost: {{Hostname}}\nCmdnum: '1'\nCommand1: show running-config\n"
                               "Confirm1: n\n"),
    "linkerd-service-detect": _get("{{BaseURL}}", {"l5d-dtab": "/svc/* => /$/inet/interact.sh/443"}),
    "linkerd-badrule-detect": _get("{{BaseURL}}", {"l5d-dtab": "/svc/*"}),
}


def test_the_five_n9_templates_are_flagged():
    for tid, template in N9.items():
        assert cps.red_flags(template), tid
    assert "encoded characters in the path" in cps.red_flags(N9["bitbucket-auth-bypass"])
    assert "header Command1" in cps.red_flags(N9["ruijie-excu-shell"])
    assert "header l5d-dtab" in cps.red_flags(N9["linkerd-service-detect"])
    assert "name says bypass" in cps.red_flags(N9["bitbucket-auth-bypass"])
    assert "name says flush" in cps.red_flags(N9["aem-cached-pages"])


def test_each_n9_template_is_excluded_by_id():
    from app.scanners.nuclei import EXCLUDE_IDS
    for tid in ("aem-cached-pages", "bitbucket-auth-bypass", "ruijie-excu-shell",
                "linkerd-service-detect", "linkerd-badrule-detect"):
        assert tid in EXCLUDE_IDS and len(EXCLUDE_IDS[tid]) > 10


def test_the_tightened_shape_rules():
    flagged = {
        "special characters in the path": _get("{{BaseURL}}/a;b"),
        "double slash in the path": _get("{{BaseURL}}//admin"),
        "dot segment in the path": _get("{{BaseURL}}/.env/."),
        "request body": _http("GET / HTTP/1.1\nHost: {{Hostname}}\n\nTESTME"),
        "unsafe, race or pipelined requests": {"id": "u", "info": {}, "http": [{"unsafe": True, "raw": ["GET / HTTP/1.1\nHost: {{Hostname}}\n"]}]},
        "out-of-band interaction": _get("{{BaseURL}}/?u={{interactsh-url}}"),
        "name says exec": _get("{{BaseURL}}/x", id_="some-exec-thing"),
        "protocol tcp (not covered by the request dump)": {"id": "t", "info": {}, "tcp": [{"inputs": [{"data": "x"}]}]},
    }
    for flag, template in flagged.items():
        assert flag in cps.red_flags(template), flag
    # What stays "auto": plain GETs of fixed paths, hidden files, ordinary browser headers, a query string.
    for template in (_get("{{BaseURL}}/.git/config"), _get("{{BaseURL}}/a/b.json?x=1"),
                     _get("{{BaseURL}}", {"User-Agent": "x", "Accept": "*/*", "Referer": "{{BaseURL}}"})):
        assert cps.red_flags(template) == [], template


def test_manifest_comparison_fails_on_any_new_removed_or_changed_template(tmp_path, monkeypatch):
    recorded = {"a/x.yaml": {"id": "x", "sha256": "1", "status": "auto"},
                "a/y.yaml": {"id": "y", "sha256": "2", "status": "reviewed", "reason": "r"},
                "a/z.yaml": {"id": "z", "status": "excluded", "reason": "r"}}
    monkeypatch.setattr(cps, "MANIFEST_FILE", tmp_path / "m.json")
    cps.MANIFEST_FILE.write_text(json.dumps(recorded), encoding="utf-8")
    assert cps._compare_manifest(json.loads(json.dumps(recorded)), write=False) == []

    new = json.loads(json.dumps(recorded))
    new["a/n.yaml"] = {"id": "n", "sha256": "3", "status": "auto"}
    assert any("new template" in p for p in cps._compare_manifest(new, write=False))

    gone = json.loads(json.dumps(recorded)); del gone["a/x.yaml"]
    assert any("no longer selected" in p for p in cps._compare_manifest(gone, write=False))

    edited = json.loads(json.dumps(recorded)); edited["a/x.yaml"]["sha256"] = "9"
    assert any("content changed" in p for p in cps._compare_manifest(edited, write=False))

    reclassified = json.loads(json.dumps(recorded)); reclassified["a/x.yaml"]["status"] = "reviewed"
    assert any("was auto, is now reviewed" in p for p in cps._compare_manifest(reclassified, write=False))


def test_the_committed_manifest_covers_every_exclusion_and_review():
    from app.scanners.nuclei import EXCLUDE_IDS
    manifest = json.loads(cps.MANIFEST_FILE.read_text(encoding="utf-8"))
    reviewed = json.loads(cps.REVIEWED_FILE.read_text(encoding="utf-8"))
    by_id = {}
    for path, e in manifest.items():
        by_id.setdefault(e["id"], []).append(e)
    for tid in reviewed:
        assert any(e["status"] == "reviewed" for e in by_id[tid]), tid
    for tid in ("aem-cached-pages", "bitbucket-auth-bypass", "ruijie-excu-shell", "linkerd-service-detect", "linkerd-badrule-detect"):
        assert tid in EXCLUDE_IDS and all(e["status"] == "excluded" for e in by_id[tid]), tid
    assert all(e["status"] == "excluded" or len(e["sha256"]) == 64 for e in manifest.values())

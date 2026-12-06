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


def test_plain_get_and_ssh_handshake_are_not_flagged():
    assert cps.red_flags(_http("GET /.env HTTP/1.1\nHost: {{Hostname}}\n")) == []
    ssh = {"id": "s", "info": {"tags": "ssh"}, "javascript": [{
        "code": 'let c = require("nuclei/ssh").SSHClient(); c.ConnectSSHInfoMode(Host, Port);',
        "args": {"Host": "{{Host}}", "Port": "22"}}]}
    assert cps.red_flags(ssh) == []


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

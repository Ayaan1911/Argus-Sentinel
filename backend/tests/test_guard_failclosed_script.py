"""scripts/check_guard_failclosed.py: its compose helper keeps the base file, and a missing container is a clear error (CI run 47797083282)."""
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_guard_failclosed as g  # noqa: E402

BASE = str(REPO_ROOT / "docker-compose.yml")


def test_plain_compose_gets_the_base_file(monkeypatch):
    monkeypatch.delenv("COMPOSE_FILE", raising=False)
    cmd = g.compose_command("docker compose")
    assert cmd[:4] == ["docker", "compose", "-f", BASE]
    assert Path(BASE).is_file()


def test_plain_compose_follows_COMPOSE_FILE(monkeypatch):
    monkeypatch.setenv("COMPOSE_FILE", "a.yml:b.yml")
    monkeypatch.setenv("COMPOSE_PATH_SEPARATOR", ":")
    assert g.compose_command("docker compose") == ["docker", "compose", "-f", "a.yml", "-f", "b.yml"]


@pytest.mark.parametrize("cmd", [
    "docker compose -f docker-compose.yml -f x.yml",
    "docker compose --file a.yml",
    "docker compose -fa.yml",
])
def test_named_files_are_left_alone(cmd):
    assert g.compose_command(cmd) == cmd.split()


def test_every_compose_call_carries_base_then_override(monkeypatch):
    monkeypatch.delenv("COMPOSE_FILE", raising=False)
    stack = g.Stack("docker compose", "http://x", None)
    calls = []
    monkeypatch.setattr(g, "run", lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    stack.dc("ps", "-aq", "worker")
    assert calls[0][:4] == ["docker", "compose", "-f", BASE] and calls[0][-5:] == ["-f", stack.override.name, "ps", "-aq", "worker"]


def test_cid_without_a_container_explains_itself(monkeypatch):
    stack = g.Stack("docker compose", "http://x", None)
    monkeypatch.setattr(g, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "\n", ""))
    with pytest.raises(RuntimeError, match=r"no container found for service 'egress-guard'.*--compose"):
        stack.cid("egress-guard")

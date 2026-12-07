"""No user-controlled option can reach nmap's command line (audit N-1).

nmap holds CAP_NET_RAW, and its --send-eth option sends Ethernet frames that step
around the egress guard's iptables rules. The guard is therefore not a defence
against a compromised nmap or injected nmap arguments; this is the defence against
the second: the options are a constant and the targets come after "--".
"""
import asyncio
from unittest.mock import patch

import pytest

import app.scanners.nmap as nmap_mod
from app.scanners.utils import TargetRejected
from app.schemas.scan import validate_scan_target

HOSTILE = [
    "--send-eth", "-sS --send-eth", "example.com --send-eth", "example.com\n--send-eth",
    "--send-eth.example.com", "-iL /etc/passwd", "--script=http-title", "-oX /tmp/x",
    "-e eth0", "--datadir=/tmp", "--resume x", "--spoof-mac 0", "example.com;--send-eth",
    "example.com --send-ip", "example.com,--send-eth", "--", "-", "example.com -- --send-eth",
]
BANNED_BEFORE_DASHDASH = ("--send-eth", "--send-ip", "-iL", "--resume", "--datadir", "--script-args",
                          "--spoof-mac", "-e", "-S", "--interface")


def _argv_for(targets):
    seen = {}

    async def fake(command, timeout=300, input_bytes=None):
        seen["argv"] = command
        return "", "", {"status": "success", "detail": None}

    with patch.object(nmap_mod, "run_subprocess", fake):
        asyncio.run(nmap_mod.run(targets))
    return seen["argv"]


def test_the_options_are_a_constant_and_the_targets_come_after_double_dash():
    for targets in (["example.com"], ["a.example.com", "b.example.com"], HOSTILE):
        argv = _argv_for(targets)
        assert argv[:len(nmap_mod.NMAP_ARGV)] == list(nmap_mod.NMAP_ARGV)
        assert argv[len(nmap_mod.NMAP_ARGV)] == "--"
        assert argv.count("--") == 1 or "--" in targets   # a target "--" is still after the first one
        assert len(argv) == len(nmap_mod.NMAP_ARGV) + 1 + len(targets)


def test_the_constant_options_hold_nothing_that_steps_around_the_firewall():
    assert not [a for a in nmap_mod.NMAP_ARGV if a.startswith(BANNED_BEFORE_DASHDASH)]
    assert nmap_mod.NMAP_ARGV[0] == "/usr/local/bin/nmap"          # absolute path, never from PATH


@pytest.mark.parametrize("raw", HOSTILE)
def test_the_scan_target_validator_rejects_option_shaped_input(raw):
    with pytest.raises((ValueError, TargetRejected)):
        validate_scan_target(raw)


@pytest.mark.parametrize("raw", HOSTILE)
def test_even_if_such_a_string_reached_nmap_it_sits_after_double_dash(raw):
    argv = _argv_for([raw])
    cut = argv.index("--")
    assert not any(a.startswith(BANNED_BEFORE_DASHDASH) for a in argv[:cut])
    assert argv[:cut] == list(nmap_mod.NMAP_ARGV)


def test_nothing_but_run_builds_an_nmap_command():
    """Every place that names the nmap binary goes through NMAP_ARGV or is the -V version probe."""
    import pathlib
    root = pathlib.Path(nmap_mod.__file__).resolve().parents[1]
    users = {p.name for p in root.rglob("*.py") if "/usr/local/bin/nmap" in p.read_text(encoding="utf-8")}
    assert users == {"nmap.py"}

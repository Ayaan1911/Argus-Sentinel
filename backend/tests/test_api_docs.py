"""/docs, /redoc and /openapi.json are off unless API_DOCS_ENABLED says so,
and never on in demo mode (audit AS-5). Each case boots the real app in its
own interpreter, because the docs URLs are fixed when app.main is imported."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
PROBE = (
    "import json; from fastapi.testclient import TestClient; from app.main import app; "
    "c = TestClient(app); "
    "print(json.dumps({p: c.get(p).status_code for p in ('/docs', '/redoc', '/openapi.json', '/health')}))"
)


def _statuses(**env):
    base = {k: v for k, v in os.environ.items() if k not in ("API_DOCS_ENABLED", "DEMO_MODE", "ENVIRONMENT")}
    out = subprocess.run([sys.executable, "-c", PROBE], cwd=BACKEND, capture_output=True, text=True,
                         env={**base, **env}, timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


DOCS = ("/docs", "/redoc", "/openapi.json")


def test_docs_are_off_by_default():
    got = _statuses()
    assert all(got[p] == 404 for p in DOCS), got


def test_explicit_true_serves_all_three():
    got = _statuses(API_DOCS_ENABLED="true")
    assert all(got[p] == 200 for p in DOCS), got


def test_demo_mode_serves_none_even_with_the_variable_set():
    got = _statuses(API_DOCS_ENABLED="true", DEMO_MODE="true")
    assert all(got[p] == 404 for p in DOCS), got
    assert got["/health"] == 200


@pytest.mark.parametrize("value", ["", "false", "0", "no", "off", "enabled", "tru", "2", "yes please", " "])
def test_every_value_but_a_clear_yes_means_off(value):
    from app.config import Settings

    assert Settings(API_DOCS_ENABLED=value).api_docs_enabled is False
    assert Settings(API_DOCS_ENABLED=value, DEMO_MODE=True).api_docs_enabled is False


@pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", "on", " True "])
def test_clear_yes_values_enable_docs_except_in_demo_mode(value):
    from app.config import Settings

    assert Settings(API_DOCS_ENABLED=value).api_docs_enabled is True
    assert Settings(API_DOCS_ENABLED=value, DEMO_MODE=True).api_docs_enabled is False


def test_default_is_off():
    from app.config import Settings

    assert Settings().api_docs_enabled is False

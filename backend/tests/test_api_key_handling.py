"""A malformed X-API-Key is a 401 everywhere, and the rate-limit bucket follows the real key only (audit N-3, N-6)."""
import re

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.rate_limit import limiter, rate_limit_key
from tests.conftest import TEST_API_KEY

BAD_KEYS = [
    "é".encode("utf-8"),            # non-ASCII, UTF-8
    "é".encode("latin-1"),          # non-ASCII, Latin-1 (what Starlette decodes headers as)
    b"\xff\xfe\x80",                # not text at all
    b"a" * 5000,                    # absurdly long
    b" ",                           # blank
    b"key with spaces\tand tabs",
]


def _api_routes():
    # From the generated schema: newer FastAPI keeps included routers as opaque route objects.
    for path, item in app.openapi()["paths"].items():
        if path.startswith("/api/v1/"):
            for method in item:
                yield method.upper(), re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", path)


@pytest.fixture(autouse=True)
def _fresh_limits(monkeypatch):
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    limiter.reset()
    yield
    limiter.reset()


def test_there_are_routes_to_check():
    assert len(list(_api_routes())) >= 15


@pytest.mark.parametrize("bad", BAD_KEYS, ids=lambda b: b[:8].hex())
def test_malformed_key_is_401_on_every_route(bad):
    client = TestClient(app, raise_server_exceptions=False)  # a 500 must show as a 500, not as an exception
    for method, path in _api_routes():
        r = client.request(method, path, headers={"x-api-key": bad})
        assert r.status_code == 401, (method, path, r.status_code)


def test_the_real_key_still_gets_through():
    r = TestClient(app, raise_server_exceptions=False).get("/api/v1/scans/not-a-uuid", headers={"x-api-key": TEST_API_KEY})
    assert r.status_code == 422  # past auth, rejected by the path validator


def _key_for(headers: list[tuple[bytes, bytes]], peer="198.51.100.9") -> str:
    scope = {"type": "http", "client": (peer, 1234), "scheme": "http", "headers": headers}
    return rate_limit_key(Request(scope))


def test_bucket_is_shared_only_for_the_real_key():
    assert _key_for([(b"x-api-key", TEST_API_KEY.encode())], "198.51.100.1") == _key_for([(b"x-api-key", TEST_API_KEY.encode())], "198.51.100.2")
    # no key, a wrong key, a malformed key: the caller's own address, never the header's value
    assert _key_for([]) == "198.51.100.9"
    assert _key_for([(b"x-api-key", b"guess")]) == "198.51.100.9"
    assert _key_for([(b"x-api-key", "é".encode("latin-1"))]) == "198.51.100.9"


def test_a_caller_without_the_key_cannot_use_up_the_key_holders_bucket():
    client = TestClient(app, raise_server_exceptions=False)
    for _ in range(1300):  # more than the 1,200/minute default
        client.get("/api/v1/scans/not-a-uuid", headers={"x-api-key": "wrong"})
    r = client.get("/api/v1/scans/not-a-uuid", headers={"x-api-key": TEST_API_KEY})
    assert r.status_code == 422  # the real key's bucket is untouched; the wrong key is the one throttled

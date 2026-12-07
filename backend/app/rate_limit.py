from fastapi import HTTPException, Request
from limits import parse
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import settings
from app.dependencies.auth import api_key_matches


def rate_limit_key(request: Request) -> str:
    # Demo requests carry no key, so the per-visitor limit has to be keyed
    # by remote address (Caddy's X-Forwarded-For, trusted by the API).
    if settings.DEMO_MODE:
        return get_remote_address(request)
    # The shared bucket is for requests that present the real key. Anything else
    # (no key, a wrong or malformed one) is counted against its own address, so a
    # caller who does not hold the key cannot choose, or use up, anyone else's
    # bucket (audit N-3). Through the UI's nginx every browser carries the real
    # key, so they share one bucket by design.
    presented = request.headers.get("x-api-key")
    if presented and api_key_matches(presented):
        return "api-key"
    return get_remote_address(request)


def _default_limit() -> str:
    """Applies to every route that has no limit of its own (audit AS-10): far
    above what the UI does (the scan page polls about 20 times a minute), low
    enough to stop a loop over the list endpoints. Self-hosted users share one
    bucket (the key), so its ceiling is higher than the demo's per-address one."""
    return "300/minute" if settings.DEMO_MODE else "1200/minute"


limiter = Limiter(key_func=rate_limit_key)


async def default_rate_limit(request: Request) -> None:
    """Router dependency that applies _default_limit() to every request. (slowapi's
    own default_limits and middleware find no handler for routes added with
    include_router and silently skip them, so this uses the limiter's storage
    directly.) Routes with a decorator of their own keep it as well."""
    if not limiter.enabled:
        return
    if not limiter.limiter.hit(parse(_default_limit()), "default", rate_limit_key(request)):
        raise HTTPException(status_code=429, detail="Rate limit exceeded", headers={"Retry-After": "60"})

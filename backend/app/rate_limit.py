from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import settings


def rate_limit_key(request: Request) -> str:
    # Demo requests carry no key, so the per-visitor limit has to be keyed
    # by remote address (Caddy's X-Forwarded-For, trusted by the API).
    if settings.DEMO_MODE:
        return get_remote_address(request)
    api_key = request.headers.get("x-api-key")
    return api_key if api_key else get_remote_address(request)


limiter = Limiter(key_func=rate_limit_key)

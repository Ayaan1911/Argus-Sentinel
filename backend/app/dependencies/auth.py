import secrets

from fastapi import Header, HTTPException, status

from app.config import settings


async def verify_api_key(x_api_key: str = Header(default="")) -> None:
    # Demo mode checks no key: any key a public site's pages send is public,
    # so it would protect nothing. Demo requests are bounded instead by the
    # juice-shop-only target allowlist, the per-IP rate limit, the daily scan
    # ceiling and 24h pruning. The self-hosted API_KEY grants nothing extra
    # here either: every demo request gets the same restricted treatment.
    if settings.DEMO_MODE:
        return
    if not secrets.compare_digest(x_api_key, settings.API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key",
        )

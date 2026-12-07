import secrets

from fastapi import Header, HTTPException, status

from app.config import settings


def api_key_matches(presented: str) -> bool:
    """Constant-time comparison of the presented header with the real key, on bytes.
    secrets.compare_digest raises TypeError for a str with a non-ASCII character
    (an X-API-Key of "é" was a 500, audit N-6); encoded, any value just fails to match."""
    return secrets.compare_digest(
        presented.encode("utf-8", "replace"), settings.API_KEY.encode("utf-8", "replace")
    )


async def verify_api_key(x_api_key: str = Header(default="")) -> None:
    # Demo mode checks no key: any key a public site's pages send is public,
    # so it would protect nothing. Demo requests are bounded instead by the
    # juice-shop-only target allowlist, the per-IP rate limit, the daily scan
    # ceiling and 24h pruning. The self-hosted API_KEY grants nothing extra
    # here either: every demo request gets the same restricted treatment.
    if settings.DEMO_MODE:
        return
    if not api_key_matches(x_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key",
        )

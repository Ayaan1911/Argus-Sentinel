import time
import logging
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text
from redis.asyncio import Redis

from app.config import settings
from app.database import get_db
from app.dependencies.auth import verify_api_key
from app.rate_limit import default_rate_limit, limiter
from app.tasks import celery_app

from app.routers import scans, findings, intelligence
from app.intelligence.loader import get_intelligence_loader

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Fail before serving anything. The schema comes from Alembic only (start.sh
    # and the demo command run `alembic upgrade head` first; audit DI-5).
    settings.require_real_api_key()
    settings.require_real_service_passwords()
    # Initialize intelligence loader cache
    get_intelligence_loader()
    yield

_docs = settings.api_docs_enabled

# Responses are JSON: nothing in them should be sniffed, framed or leak a referrer.
API_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

app = FastAPI(
    title="Argus Sentinel API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

allowed_origins = [origin.strip() for origin in settings.ALLOWED_ORIGINS.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    for name, value in API_SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if not _docs:  # the docs pages load scripts from a CDN; JSON needs no resources at all
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    process_time_ms = (time.time() - start_time) * 1000
    logger.info(
        f"{request.method} {request.url.path} "
        f"status_code={response.status_code} "
        f"response_time_ms={process_time_ms:.2f}"
    )
    return response

@app.exception_handler(404)
async def not_found_exception_handler(request: Request, exc):
    return JSONResponse(
        status_code=404,
        content={"error": "not_found", "message": str(exc.detail)}
    )

from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"error": "validation_error", "detail": jsonable_encoder(exc.errors())}
    )

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error")
    return JSONResponse(
        status_code=500,
        content={"error": "internal_error", "message": "An unexpected error occurred"}
    )

app.include_router(
    scans.router, prefix="/api/v1/scans", tags=["scans"],
    dependencies=[Depends(default_rate_limit), Depends(verify_api_key)],
)
app.include_router(
    findings.router, prefix="/api/v1/findings", tags=["findings"],
    dependencies=[Depends(default_rate_limit), Depends(verify_api_key)],
)
app.include_router(
    intelligence.router, prefix="/api/v1/intelligence", tags=["intelligence"],
    dependencies=[Depends(default_rate_limit), Depends(verify_api_key)],
)

@app.get("/health", dependencies=[Depends(default_rate_limit)])
async def health_check():
    # Public and unauthenticated (Caddy routes it in the demo), so it says only
    # whether the dependencies answer: no versions, counts or component names
    # (audit AS-12).
    healthy = True
    try:
        from app.database import AsyncSessionLocal
        async with AsyncSessionLocal() as session:
            await session.execute(text("SELECT 1"))
    except Exception as e:
        healthy = False
        logger.error("DB health check failed: %s", type(e).__name__)
    try:
        r = Redis.from_url(settings.REDIS_URL)
        await r.ping()
        await r.close()
    except Exception as e:
        healthy = False
        logger.error("Redis health check failed: %s", type(e).__name__)
    return {"status": "ok" if healthy else "degraded"}

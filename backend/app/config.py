from pydantic_settings import BaseSettings

PLACEHOLDER_API_KEYS = {"", "change-me-in-production", "generate-a-long-random-value-here"}
MIN_API_KEY_LENGTH = 32


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@db:5432/argus"
    REDIS_URL: str = "redis://redis:6379/0"
    # Not read by any code today (sessions and signing do not exist). Kept so
    # existing .env files, which setup.sh fills in, keep loading; remove both
    # together if nothing starts using it (audit DI-6).
    SECRET_KEY: str = "change-me-in-production"
    ENVIRONMENT: str = "development"
    API_KEY: str = "change-me-in-production"
    ALLOWED_ORIGINS: str = "http://localhost:5173"

    # Locked-down public demo deployment (see DEMO_DEPLOYMENT.md). When true,
    # the target validator only accepts the bundled juice-shop target, the
    # scan-creation rate limit tightens, and no API key is required (see
    # dependencies/auth.py) — everything else is unaffected.
    DEMO_MODE: bool = False
    DEMO_SCAN_DAILY_LIMIT: int = 500

    # /docs, /redoc and /openapi.json list every operation without a key, so
    # they are off unless this is set. A str on purpose: a bool field would
    # refuse to start on a typo, and the typo should simply mean "off".
    API_DOCS_ENABLED: str = ""

    @property
    def api_docs_enabled(self) -> bool:
        """Fail closed: only an explicit true-ish value turns the docs on, and
        never in demo mode, whatever API_DOCS_ENABLED says."""
        return (not self.DEMO_MODE
                and self.API_DOCS_ENABLED.strip().lower() in {"1", "true", "yes", "on"})

    def require_real_api_key(self) -> None:
        """Refuse to run with a placeholder or short key (audit AS-6). The demo
        needs no key, so it is exempt."""
        if self.DEMO_MODE:
            return
        if self.API_KEY in PLACEHOLDER_API_KEYS or len(self.API_KEY) < MIN_API_KEY_LENGTH:
            raise RuntimeError(
                f"API_KEY is a placeholder or shorter than {MIN_API_KEY_LENGTH} characters. "
                "Set a random value in .env, e.g. `openssl rand -hex 32` (scripts/setup.sh does this)."
            )

    class Config:
        env_file = ".env"

settings = Settings()

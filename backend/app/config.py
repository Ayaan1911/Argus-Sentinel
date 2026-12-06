from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@db:5432/argus"
    REDIS_URL: str = "redis://redis:6379/0"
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

    class Config:
        env_file = ".env"

settings = Settings()

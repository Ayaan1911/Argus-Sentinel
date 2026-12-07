from urllib.parse import unquote, urlsplit

from pydantic_settings import BaseSettings

PLACEHOLDER_API_KEYS = {"", "change-me-in-production", "generate-a-long-random-value-here"}
MIN_API_KEY_LENGTH = 32
# Postgres and Redis passwords (audit DI-3): anything the project has ever
# shipped as a default, or short enough to guess.
PLACEHOLDER_PASSWORDS = PLACEHOLDER_API_KEYS | {"postgres", "password", "redis", "test"}
MIN_PASSWORD_LENGTH = 32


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

    # The worker checks before every scan that its egress firewall refuses
    # loopback, the API and metadata addresses (egress_selftest.py). Turn off
    # only for a worker run outside Docker, which has no firewall.
    EGRESS_SELFTEST: bool = True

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

    def require_real_service_passwords(self) -> None:
        """Refuse to run with a missing, placeholder or short Postgres or Redis
        password (audit DI-3), in demo mode too: both services hold scan data
        whatever the mode. The values are never put in the message."""
        for name, url, var in (("DATABASE_URL", self.DATABASE_URL, "POSTGRES_PASSWORD"),
                               ("REDIS_URL", self.REDIS_URL, "REDIS_PASSWORD")):
            password = unquote(urlsplit(url).password or "")
            if password in PLACEHOLDER_PASSWORDS or len(password) < MIN_PASSWORD_LENGTH:
                raise RuntimeError(
                    f"{name} has no password, a placeholder, or one shorter than {MIN_PASSWORD_LENGTH} "
                    f"characters. Set {var} in .env to a random value, e.g. `openssl rand -hex 32` "
                    "(scripts/setup.sh does this; see README.md, Upgrading, for an existing install)."
                )

    class Config:
        env_file = ".env"

settings = Settings()

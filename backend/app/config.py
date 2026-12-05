from pydantic import Field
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
    # scan-creation rate limit tightens, and auth requires DEMO_API_KEY
    # instead of API_KEY — everything else is unaffected.
    DEMO_MODE: bool = False
    DEMO_API_KEY: str = "change-me-in-production"
    DEMO_SCAN_DAILY_LIMIT: int = 500

    # nuclei -mhe: request errors on one host before nuclei silently skips
    # its remaining templates. nuclei's own default (30) was exceeded by every
    # complete run measured on 2026-12-06: scanme.nmap.org produced 400 errors
    # and Juice Shop 28-33. 500 clears the internet-host case. The demo only
    # scans the bundled Juice Shop, which is rate-limited and pruned, so it
    # gets a looser bound that still stops a runaway scan. Not covered by this
    # limit: nuclei v3.3.9 also drops a host on its first "connection refused"
    # on any port, whatever -mhe is. scanners/nuclei.py reports that case as
    # "stopped early".
    NUCLEI_MAX_HOST_ERROR: int = Field(default=500, ge=1)
    NUCLEI_DEMO_MAX_HOST_ERROR: int = Field(default=1000, ge=1)

    class Config:
        env_file = ".env"

    @property
    def active_api_key(self) -> str:
        return self.DEMO_API_KEY if self.DEMO_MODE else self.API_KEY

settings = Settings()

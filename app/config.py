"""Settings read from environment variables and .env (specs.md 5)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_ENV: str = "dev"
    BASE_URL: str = "http://localhost:8000"
    MAX_UPLOAD_MB: int = 10
    JOB_TTL_MINUTES: int = 60
    RATE_LIMIT_PER_MIN: int = 10  # scans per client IP (specs.md 7)
    DATA_DIR: Path = Path("data")  # /data inside the container
    DB_URL: str = "sqlite:///data/safegate.db"

    LLM_PRIMARY: str = "groq"
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = ""
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = ""
    LLM_TIMEOUT_S: float = 12
    # Whole explainer budget across both providers (#27): 12 s + 12 s would break the 15 s scan.
    LLM_BUDGET_S: float = 6
    # Asked first for Urdu. Groq: gemini-3.8-flash gave 503/504 in testing (20 Dec); switch if Groq's Urdu is weak.
    LLM_URDU_PRIMARY: str = "groq"

    TWILIO_ACCOUNT_SID: str = ""
    TWILIO_AUTH_TOKEN: str = ""
    TWILIO_WHATSAPP_FROM: str = "whatsapp:+14155238886"

    # Sandbox (specs.md 3, issue #6). One container per step: analyze, disarm, re-scan.
    SANDBOX_IMAGE: str = "safegate-sandbox:latest"
    SANDBOX_TIMEOUT_S: float = 30  # each container is killed after this
    DOCKER_BIN: str = "docker"
    # Sandboxes allowed at once. Each may use 512 MB; the demo VM has 1 GB in all.
    SANDBOX_MAX_CONCURRENT: int = 1
    SANDBOX_QUEUE_WAIT_S: float = 45  # a scan waiting longer for a free slot gets 429 "busy"

    ADMIN_TOKEN: str = "change-me"
    AUTO_ACCEPT_RULES: bool = False
    # Trusted clean fixtures the Rule Agent validates proposed rules against (#32).
    # The app Docker image copies testdata/clean here; env can point elsewhere locally.
    CLEAN_TESTDATA_DIR: Path = APP_DIR.parent / "testdata" / "clean"
    # Base YARA rules bundled with the sandbox; GET /api/rules lists them (#58).
    BASE_RULES_DIR: Path = APP_DIR.parent / "sandbox" / "rules" / "base"

    # Scoring (specs.md 8.11). Tune with scripts/eval.py; override as JSON in .env,
    # e.g. SCORE_WEIGHTS={"critical":50,"high":30,"medium":15,"low":5,"info":0}
    SCORE_WEIGHTS: dict[str, int] = {"critical": 50, "high": 30, "medium": 15, "low": 5, "info": 0}
    HIGH_RISK_MIN: int = 60
    SUSPICIOUS_MIN: int = 20

    @property
    def max_upload_bytes(self) -> int:
        return self.MAX_UPLOAD_MB * 1024 * 1024

    @property
    def jobs_dir(self) -> Path:
        return self.DATA_DIR / "jobs"

    @property
    def is_prod(self) -> bool:
        return self.APP_ENV == "prod"


@lru_cache
def get_settings() -> Settings:
    return Settings()

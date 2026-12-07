"""Application configuration and structured JSON logging."""

import json
import logging
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

trace_id_ctx: ContextVar[str] = ContextVar("trace_id", default="-")
tenant_id_ctx: ContextVar[str] = ContextVar("tenant_id", default="-")


class Settings(BaseSettings):
    """Environment-backed runtime settings."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "open-agent-control-plane"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: str = "sqlite+aiosqlite:///./control_plane.db"
    auto_create_tables: bool = True
    opa_url: str = "http://localhost:8181"
    opa_timeout_seconds: float = 3.0
    redis_url: str = ""
    rate_limit_per_minute: int = 120
    jwt_secret_key: str = "dev-only-jwt-secret-change-before-production-use"
    jwt_algorithm: str = "HS256"
    jwt_ttl_minutes: int = 60
    bootstrap_admin_secret: str = "dev-only-bootstrap-secret-change-in-prod"


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line JSON with correlation trace and tenant IDs."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "trace_id": trace_id_ctx.get(),
            "tenant_id": tenant_id_ctx.get(),
            "message": record.getMessage(),
        }
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            payload.update(record.extra_fields)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure structured JSON logger."""
    logger = logging.getLogger("control_plane")
    logger.setLevel(level.upper())
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()

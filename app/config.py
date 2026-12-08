"""Application configuration and structured JSON logging."""

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

trace_id_ctx: ContextVar[str] = ContextVar("trace_id", default="-")
tenant_id_ctx: ContextVar[str] = ContextVar("tenant_id", default="-")


class Settings(BaseSettings):
    """Environment-backed runtime settings."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "open-agent-control-plane"
    app_env: str = Field(
        default="development",
        validation_alias=AliasChoices("ENV", "APP_ENV", "app_env"),
    )
    allow_dev_jwt: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("ALLOW_DEV_JWT", "allow_dev_jwt"),
    )
    shadow_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("SHADOW_MODE", "shadow_mode"),
    )
    otel_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("OTEL_ENABLED", "otel_enabled"),
    )
    otel_service_name: str = Field(
        default="open-agent-control-plane",
        validation_alias=AliasChoices("OTEL_SERVICE_NAME", "otel_service_name"),
    )
    otel_exporter_otlp_endpoint: str = Field(
        default="http://localhost:6006/v1/traces",
        validation_alias=AliasChoices("OTEL_EXPORTER_OTLP_ENDPOINT", "otel_exporter_otlp_endpoint"),
    )
    otel_exporter_otlp_headers: str = Field(
        default="",
        validation_alias=AliasChoices("OTEL_EXPORTER_OTLP_HEADERS", "otel_exporter_otlp_headers"),
    )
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


def is_dev_jwt_enabled(settings: Settings) -> bool:
    """Return True only when dev-JWT minting is permitted for the current environment."""
    if settings.app_env.strip().lower() == "production":
        return False
    return settings.allow_dev_jwt is not False


def enforce_dev_jwt_gate(settings: Settings) -> None:
    """Abort startup loudly if production mode tries to enable the dev-JWT endpoint."""
    if settings.app_env.strip().lower() == "production" and settings.allow_dev_jwt is True:
        sys.stderr.write(
            "FATAL: ENV=production cannot be combined with ALLOW_DEV_JWT=true; "
            "refusing to start with dev JWT minting enabled.\n"
        )
        sys.stderr.flush()
        sys.exit(1)


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()

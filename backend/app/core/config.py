"""Application configuration using plain pydantic and os.getenv."""

import os
from functools import lru_cache
from typing import Optional

from pydantic import BaseModel, Field


class Settings(BaseModel):
    """Application settings loaded from environment variables."""

    # Application
    app_name: str = "DARKWEB"
    app_version: str = "1.1.0"
    debug: bool = False
    environment: str = "development"  # development, staging, production

    # Database
    database_url: str = Field(
        default="sqlite:///darkweb.db",
        description="SQLAlchemy database URL",
    )

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_workers: int = 1

    # Scheduler
    scheduler_enabled: bool = True
    cisa_interval_minutes: int = Field(default=360, ge=5, le=10080)
    certin_interval_minutes: int = Field(default=360, ge=5, le=10080)
    nvd_interval_minutes: int = Field(default=720, ge=5, le=10080)

    # External APIs
    nvd_api_key: Optional[str] = None

    # Security
    api_key: Optional[str] = Field(
        default=None,
        description="API key for protected endpoints",
    )
    cors_origins: list[str] = Field(
        default=["*"],
        description="Allowed CORS origins",
    )

    # Logging
    log_level: str = "INFO"
    log_format: str = "json"  # json, console

    # Rate limiting
    rate_limit_requests: int = 100
    rate_limit_window_seconds: int = 60

    # Redis (optional, for distributed rate limiting in production)
    redis_url: Optional[str] = Field(
        default=None,
        description="Redis connection URL; enables distributed rate limiting when set",
    )

    # Notifications
    notification_enabled: bool = True
    smtp_host: Optional[str] = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    smtp_from: Optional[str] = None
    slack_webhook_url: Optional[str] = None
    webhook_url: Optional[str] = None
    alert_notification_email_recipients: list[str] = Field(
        default_factory=list,
        description="Default email recipients for alert notifications",
    )

    # Monitoring
    metrics_enabled: bool = True


def _get_env(key: str, default: str) -> str:
    """Get environment variable with fallback, also checking .env file."""
    # First check actual environment
    value = os.getenv(key)
    if value is not None:
        return value
    # Then check .env file if it exists
    env_path = os.path.join(os.getcwd(), ".env")
    if os.path.exists(env_path):
        with open(env_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip() == key:
                        return v.strip()
    return default


def _get_env_bool(key: str, default: bool) -> bool:
    value = _get_env(key, str(default)).lower()
    return value in ("1", "true", "yes", "on")


def _get_env_int(key: str, default: int) -> int:
    try:
        return int(_get_env(key, str(default)))
    except ValueError:
        return default


def _get_env_list(key: str, default: list[str]) -> list[str]:
    value = _get_env(key, ",".join(default))
    if value == "*":
        return ["*"]
    return [x.strip() for x in value.split(",") if x.strip()]


def create_settings() -> Settings:
    """Create a new settings instance (not cached)."""
    # Support both old (DARKWEB_*) and new (without prefix) env var names
    return Settings(
        app_name=_get_env("APP_NAME", _get_env("DARKWEB_APP_NAME", "DARKWEB")),
        app_version=_get_env("APP_VERSION", _get_env("DARKWEB_APP_VERSION", "1.1.0")),
        debug=_get_env_bool("DEBUG", _get_env_bool("DARKWEB_DEBUG", False)),
        environment=_get_env(
            "ENVIRONMENT", _get_env("DARKWEB_ENVIRONMENT", "development")
        ),
        database_url=_get_env(
            "DATABASE_URL", _get_env("DARKWEB_DATABASE_URL", "sqlite:///darkweb.db")
        ),
        api_host=_get_env("API_HOST", _get_env("DARKWEB_API_HOST", "0.0.0.0")),
        api_port=_get_env_int("API_PORT", _get_env_int("DARKWEB_API_PORT", 8000)),
        api_workers=_get_env_int("API_WORKERS", _get_env_int("DARKWEB_API_WORKERS", 1)),
        scheduler_enabled=_get_env_bool(
            "SCHEDULER_ENABLED", _get_env_bool("DARKWEB_SCHEDULER_ENABLED", True)
        ),
        cisa_interval_minutes=_get_env_int(
            "CISA_INTERVAL_MINUTES", _get_env_int("DARKWEB_CISA_INTERVAL_MINUTES", 360)
        ),
        certin_interval_minutes=_get_env_int(
            "CERTIN_INTERVAL_MINUTES",
            _get_env_int("DARKWEB_CERTIN_INTERVAL_MINUTES", 360),
        ),
        nvd_interval_minutes=_get_env_int(
            "NVD_INTERVAL_MINUTES", _get_env_int("DARKWEB_NVD_INTERVAL_MINUTES", 720)
        ),
        nvd_api_key=_get_env("NVD_API_KEY", _get_env("DARKWEB_NVD_API_KEY", None))
        or None,
        api_key=_get_env("API_KEY", _get_env("DARKWEB_API_KEY", None)) or None,
        cors_origins=_get_env_list(
            "CORS_ORIGINS", _get_env_list("DARKWEB_CORS_ORIGINS", ["*"])
        ),
        log_level=_get_env("LOG_LEVEL", _get_env("DARKWEB_LOG_LEVEL", "INFO")),
        log_format=_get_env("LOG_FORMAT", _get_env("DARKWEB_LOG_FORMAT", "json")),
        rate_limit_requests=_get_env_int(
            "RATE_LIMIT_REQUESTS", _get_env_int("DARKWEB_RATE_LIMIT_REQUESTS", 100)
        ),
        rate_limit_window_seconds=_get_env_int(
            "RATE_LIMIT_WINDOW_SECONDS",
            _get_env_int("DARKWEB_RATE_LIMIT_WINDOW_SECONDS", 60),
        ),
        redis_url=_get_env("REDIS_URL", _get_env("DARKWEB_REDIS_URL", None)) or None,
        notification_enabled=_get_env_bool(
            "NOTIFICATION_ENABLED", _get_env_bool("DARKWEB_NOTIFICATION_ENABLED", True)
        ),
        smtp_host=_get_env("SMTP_HOST", _get_env("DARKWEB_SMTP_HOST", None)) or None,
        smtp_port=_get_env_int("SMTP_PORT", _get_env_int("DARKWEB_SMTP_PORT", 587)),
        smtp_username=_get_env("SMTP_USERNAME", _get_env("DARKWEB_SMTP_USERNAME", None))
        or None,
        smtp_password=_get_env("SMTP_PASSWORD", _get_env("DARKWEB_SMTP_PASSWORD", None))
        or None,
        smtp_from=_get_env("SMTP_FROM", _get_env("DARKWEB_SMTP_FROM", None)) or None,
        slack_webhook_url=_get_env(
            "SLACK_WEBHOOK_URL", _get_env("DARKWEB_SLACK_WEBHOOK_URL", None)
        )
        or None,
        webhook_url=_get_env("WEBHOOK_URL", _get_env("DARKWEB_WEBHOOK_URL", None))
        or None,
        alert_notification_email_recipients=_get_env_list(
            "ALERT_EMAIL_RECIPIENTS",
            _get_env_list("DARKWEB_ALERT_EMAIL_RECIPIENTS", []),
        ),
        metrics_enabled=_get_env_bool(
            "METRICS_ENABLED", _get_env_bool("DARKWEB_METRICS_ENABLED", True)
        ),
    )


def validate_settings(settings: Settings) -> list[str]:
    """Validate cross-field configuration consistency.

    Returns a list of human-readable configuration problems. An empty list
    means the configuration is valid. Never raises; callers decide whether
    problems are fatal (e.g. in production) or warnings (development).
    """
    problems: list[str] = []

    if settings.environment == "production":
        if settings.api_key is None:
            problems.append(
                "API_KEY must be set in production; notification and admin "
                "endpoints would otherwise be unprotected"
            )
        if settings.api_key is not None and len(settings.api_key) < 32:
            problems.append("API_KEY should be at least 32 characters in production")
        if settings.debug:
            problems.append("DEBUG must be false in production")
        if settings.cors_origins == ["*"]:
            problems.append(
                "CORS_ORIGINS must not be '*' in production; list explicit origins"
            )
        if settings.database_url.startswith("sqlite"):
            problems.append("SQLite is not recommended for production; use PostgreSQL")
        if settings.smtp_password and not settings.smtp_host:
            problems.append("SMTP_PASSWORD is set but SMTP_HOST is missing")

    # SMTP partial configuration is a problem in any environment
    smtp_fields = {
        "SMTP_HOST": settings.smtp_host,
        "SMTP_USERNAME": settings.smtp_username,
        "SMTP_PASSWORD": settings.smtp_password,
        "SMTP_FROM": settings.smtp_from,
    }
    set_fields = [name for name, value in smtp_fields.items() if value]
    if set_fields and len(set_fields) < len(smtp_fields):
        missing = sorted(set(smtp_fields) - set(set_fields))
        problems.append(
            f"SMTP partially configured: {', '.join(set_fields)} set but "
            f"{', '.join(missing)} missing; email notifications will be skipped"
        )

    if settings.smtp_host and not (1 <= settings.smtp_port <= 65535):
        problems.append(f"SMTP_PORT {settings.smtp_port} is out of range 1-65535")

    if settings.rate_limit_requests < 1:
        problems.append("RATE_LIMIT_REQUESTS must be at least 1")

    if settings.rate_limit_window_seconds < 1:
        problems.append("RATE_LIMIT_WINDOW_SECONDS must be at least 1")

    if settings.redis_url and not settings.redis_url.startswith(
        ("redis://", "rediss://", "unix://")
    ):
        problems.append("REDIS_URL must start with redis://, rediss://, or unix://")

    if settings.log_level.upper() not in (
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
    ):
        problems.append(
            f"LOG_LEVEL '{settings.log_level}' is not one of DEBUG, INFO, WARNING, ERROR, CRITICAL"
        )

    return problems


# For production, use cached settings
@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return create_settings()


# Export commonly used settings
settings = get_settings()

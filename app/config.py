"""
Application configuration loaded strictly from environment variables (.env).

Security principle:
Never hardcode database passwords, encryption keys, or JWT signing secrets
in Python source code.
"""

import base64
import binascii
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings validated by Pydantic on startup."""

    app_name: str = "SecureVault API"
    environment: str = "development"
    enable_docs: bool = True

    # Database connection URL (PostgreSQL via psycopg v3)
    database_url: str

    # Security secrets (loaded from .env; strictly validated on startup)
    aes_master_key: str
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30

    # Hardening controls
    rate_limit_per_minute: int = 30
    cors_allowed_origins: str = ""  # Comma-separated explicit origins (empty = locked down)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",  # Ignore POSTGRES_* keys used only by Docker Compose
    )

    def parsed_cors_origins(self) -> list[str]:
        """Return explicit non-empty CORS origins configured via environment."""
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]


def validate_security_config(settings: Settings) -> None:
    """Fail fast on startup if critical cryptographic secrets are weak or missing."""
    if not settings.aes_master_key or "CHANGE_ME" in settings.aes_master_key:
        raise RuntimeError("AES_MASTER_KEY is missing or still set to a placeholder.")
    try:
        key_bytes = base64.b64decode(settings.aes_master_key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError("AES_MASTER_KEY is not valid Base64.") from exc
    if len(key_bytes) != 32:
        raise RuntimeError("AES_MASTER_KEY must decode to exactly 32 bytes (256 bits).")

    if (
        not settings.jwt_secret_key
        or "CHANGE_ME" in settings.jwt_secret_key
        or len(settings.jwt_secret_key) < 32
    ):
        raise RuntimeError(
            "JWT_SECRET_KEY is missing, a placeholder, or shorter than 32 characters."
        )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance so .env is parsed once."""
    return Settings()

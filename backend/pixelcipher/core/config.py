"""Application configuration loaded from environment variables."""

from functools import lru_cache
import secrets
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_ephemeral_jwt_secret() -> str:
    """Generate an ephemeral random secret when JWT_SECRET_KEY is not provided."""
    return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Runtime settings for the PixelCipher backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PixelCipher"
    app_version: str = "2.0.0"
    app_env: str = "development"
    log_level: str = "INFO"

    # Database
    database_url: str = "postgresql+psycopg://pixelcipher:pixelcipher@localhost:5432/pixelcipher"

    # JWT Authentication
    jwt_secret_key: str = _default_ephemeral_jwt_secret()
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    # Cryptography & Upload Limits
    pbkdf2_iterations: int = 600_000
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_image_pixels: int = 25_000_000        # 25 megapixels
    default_sample_pairs: int = 5000

    # Rate Limiting
    rate_limit_auth_max: int = 20
    rate_limit_auth_window: int = 60
    rate_limit_benchmark_max: int = 10
    rate_limit_benchmark_window: int = 60
    rate_limit_upload_max: int = 60
    rate_limit_upload_window: int = 60

    # CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @field_validator("pbkdf2_iterations")
    @classmethod
    def validate_pbkdf2_iterations(cls, v: int) -> int:
        """Enforce NIST SP 800-132 / SRS minimum of 600,000 PBKDF2 iterations."""
        if v < 600_000:
            raise ValueError("PBKDF2 iterations must be at least 600,000.")
        return v

    @property
    def cors_origin_list(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

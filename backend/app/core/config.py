"""Application configuration loaded from environment variables and .env files."""

from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the Agentic Aegis backend gateway."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="AEGIS_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Agentic Aegis Security Gateway"
    app_version: str = "0.1.0-foundation"
    env: str = "development"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    database_url: str = "sqlite:///./aegis_dev.db"
    mock_corp_db_path: str = "./data/mock_corp.db"
    sandbox_root: str = "./data/sandbox_files"

    jwt_secret: str = "aegis-dev-only-jwt-secret-change-in-production-32chars"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=60, ge=5, le=1440)
    approval_ttl_seconds: int = Field(default=300, ge=30, le=86400)
    audit_retention_days: int = Field(default=30, ge=0, le=3650)

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    api_v1_prefix: str = "/api/v1"

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        if isinstance(value, list):
            return [str(origin).strip() for origin in value if str(origin).strip()]
        return ["http://localhost:5173", "http://127.0.0.1:5173"]

    @model_validator(mode="after")
    def _validate_production_safety(self) -> "Settings":
        if self.env.strip().lower() in ("production", "prod"):
            if self.debug:
                raise ValueError("Debug mode must be disabled in production.")
            if not self.cors_origins:
                raise ValueError("Explicit CORS origins must be configured in production.")
            if "*" in self.cors_origins:
                raise ValueError("Wildcard CORS origin '*' is forbidden in production.")
            if "dev-only" in self.jwt_secret or len(self.jwt_secret) < 32:
                raise ValueError("A strong AEGIS_JWT_SECRET (>=32 chars) must be set in production.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

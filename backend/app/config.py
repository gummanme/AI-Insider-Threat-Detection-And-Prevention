from functools import lru_cache
from typing import List, Union
from pydantic import AnyHttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "AI Insider Threat Detection System"
    ENV: str = "development"
    DEBUG: bool = False
    API_V1_STR: str = "/api/v1"

    # Database Settings
    # Default is a localhost postgres fallback for development
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/insider_threat"

    # Security & JWT Settings
    SECRET_KEY: str = "django-insecure-change-me-in-production-threat-detection-key"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS Settings
    # Accepts a comma-separated list of origins or a JSON list
    ALLOWED_ORIGINS: Union[List[str], str] = ["http://localhost:3000", "http://localhost:5173"]

    # Logging Settings
    LOG_LEVEL: str = "INFO"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, (list, str)):
            return v
        raise ValueError(v)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

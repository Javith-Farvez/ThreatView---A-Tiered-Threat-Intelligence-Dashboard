import os
from typing import List, Any
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "ThreatView"
    API_V1_STR: str = "/api"
    ENVIRONMENT: str = Field(default="development")

    # Threat Intelligence Feeds Configuration
    DEMO_MODE: bool = Field(default=True, description="Enable synthetic demo threat ingestion feed")
    INGESTION_INTERVAL_MINUTES: int = Field(default=60, description="Background job sync interval in minutes")
    ALIENVAULT_OTX_API_KEY: str = Field(default="", description="AlienVault OTX API Key")
    PHISHTANK_API_KEY: str = Field(default="", description="PhishTank API Key (Optional)")
    PHISHTANK_FEED_URL: str = Field(
        default="https://data.phishtank.com/data/online-valid.json",
        description="PhishTank Feed Endpoint"
    )

    # Email / SendGrid Configuration
    SENDGRID_API_KEY: str = Field(default="", description="SendGrid API Key")
    SENDGRID_FROM_EMAIL: str = Field(default="alerts@threatview.io", description="SendGrid Sender Address")

    # Security
    SECRET_KEY: str = Field(
        default="threatview_super_secret_jwt_key_2026_phase1_change_in_prod",
        description="JWT Secret Key"
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days

    # Database
    DATABASE_URL: str = Field(
        default="postgresql://threatview:threatview@localhost:5432/threatview",
        description="PostgreSQL Connection String"
    )

    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Any) -> List[str]:
        if isinstance(v, str):
            if v.strip().startswith("[") and v.strip().endswith("]"):
                try:
                    import json
                    return json.loads(v)
                except Exception:
                    pass
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return []

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )


settings = Settings()

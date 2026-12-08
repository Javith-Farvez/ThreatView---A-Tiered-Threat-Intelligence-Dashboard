import os
from pathlib import Path
from typing import List, Any
from urllib.parse import quote
from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Always resolve backend/.env relative to this file (C:\Project\ThreatView\backend\.env)
# regardless of the startup working directory.
BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_FILE_PATH = BACKEND_DIR / ".env"

DEFAULT_INSECURE_SECRET_KEYS = {
    "",
    "threatview_super_secret_jwt_key_2026_phase1_change_in_prod",
    "replace_this_with_a_secure_random_64_char_secret_in_production",
    "changeme",
    "secret",
}

_UNSAFE_USERINFO_CHARS = set("@:/?#[]!$&'()*+,;= ")


def normalize_database_url(raw_url: str) -> str:
    """
    Normalize PostgreSQL URLs to explicitly use psycopg2, safely URL-encode
    unencoded special characters in userinfo/passwords, and ensure sslmode=require
    for managed Supabase PostgreSQL endpoints.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned or cleaned.startswith("sqlite"):
        return cleaned

    if cleaned.startswith("postgres://"):
        cleaned = "postgresql+psycopg2://" + cleaned[len("postgres://"):]
    elif cleaned.startswith("postgresql://"):
        cleaned = "postgresql+psycopg2://" + cleaned[len("postgresql://"):]

    if "://" not in cleaned or not cleaned.startswith("postgresql+psycopg2://"):
        return cleaned

    scheme, rest = cleaned.split("://", 1)
    if "/" in rest:
        authority, path_and_query = rest.split("/", 1)
        path_suffix = "/" + path_and_query
    elif "?" in rest:
        authority, query_part = rest.split("?", 1)
        path_suffix = "?" + query_part
    else:
        authority = rest
        path_suffix = ""

    if "@" in authority:
        # Split on the rightmost '@' so unencoded '@' inside password still parses
        userinfo, host_port = authority.rsplit("@", 1)
        if ":" in userinfo:
            user, raw_password = userinfo.split(":", 1)
            if any(ch in user for ch in _UNSAFE_USERINFO_CHARS):
                user = quote(user, safe="")
            if any(ch in raw_password for ch in _UNSAFE_USERINFO_CHARS):
                raw_password = quote(raw_password, safe="")
            authority = f"{user}:{raw_password}@{host_port}"
        else:
            if any(ch in userinfo for ch in _UNSAFE_USERINFO_CHARS):
                userinfo = quote(userinfo, safe="")
            authority = f"{userinfo}@{host_port}"
    else:
        host_port = authority

    normalized = f"{scheme}://{authority}{path_suffix}"
    host_only = host_port.rsplit(":", 1)[0].lower()
    if (host_only.endswith(".supabase.co") or host_only.endswith(".supabase.com")) and "sslmode=" not in normalized.lower():
        sep = "&" if "?" in normalized else "?"
        normalized = f"{normalized}{sep}sslmode=require"
    return normalized


class Settings(BaseSettings):
    PROJECT_NAME: str = "ThreatView"
    API_V1_STR: str = "/api"
    ENVIRONMENT: str = Field(default="development")

    # Threat Intelligence Feeds Configuration
    INGESTION_INTERVAL_MINUTES: int = Field(default=60, description="Background job sync interval in minutes")
    ALIENVAULT_OTX_API_KEY: str = Field(
        default="",
        description="AlienVault OTX API Key",
        validation_alias=AliasChoices("ALIENVAULT_OTX_API_KEY", "OTX_API_KEY"),
    )
    PHISHTANK_API_KEY: str = Field(default="", description="PhishTank API Key (Optional)")
    PHISHTANK_FEED_URL: str = Field(
        default="https://data.phishtank.com/data/online-valid.json",
        description="PhishTank Feed Endpoint"
    )
    FEED_REQUEST_TIMEOUT_SECONDS: int = Field(default=20, description="External threat feed HTTP timeout in seconds")

    # Email / SendGrid Configuration
    SENDGRID_API_KEY: str = Field(default="", description="SendGrid API Key")
    SENDGRID_FROM_EMAIL: str = Field(default="alerts@threatview.io", description="SendGrid Sender Address")

    # Security
    SECRET_KEY: str = Field(
        default="threatview_super_secret_jwt_key_2026_phase1_change_in_prod",
        description="JWT Secret Key"
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480  # 8 hours

    # Scaling, Shared Rate Limiting & Distributed Locking
    REDIS_URL: str = Field(default="", description="Required Redis URL in production for shared rate limiting and locks")
    ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER: bool = Field(
        default=False,
        description="Explicit opt-in only when running single-worker without Redis",
    )
    TRUSTED_PROXY_IPS: str = Field(
        default="",
        description="Comma-separated trusted reverse proxy IPs allowed to supply X-Forwarded-For",
    )
    ENABLE_EMBEDDED_SCHEDULER: bool = Field(
        default=False,
        description="Keep False for API servers; run dedicated singleton `python -m app.scheduler_worker` instead",
    )

    # Database
    DATABASE_URL: str = Field(
        default="postgresql://threatview:threatview@localhost:5432/threatview",
        description="PostgreSQL Connection String"
    )

    # CORS (supports both CORS_ORIGINS and CORS_ALLOWED_ORIGINS)
    CORS_ORIGINS: List[str] = Field(
        default=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        validation_alias=AliasChoices("CORS_ORIGINS", "CORS_ALLOWED_ORIGINS"),
    )

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def sanitize_database_url(cls, v: Any) -> str:
        return normalize_database_url(str(v or ""))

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

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        if (self.ENVIRONMENT or "").strip().lower() == "production":
            key = (self.SECRET_KEY or "").strip()
            if key in DEFAULT_INSECURE_SECRET_KEYS or len(key) < 32:
                raise ValueError(
                    "CRITICAL SECURITY CONFIGURATION ERROR: Refusing to start in production "
                    "with default or weak SECRET_KEY (minimum 32 high-entropy characters required)."
                )
            if not (self.REDIS_URL or "").strip() and not self.ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER:
                raise ValueError(
                    "CRITICAL PRODUCTION CONFIGURATION ERROR: REDIS_URL must be configured in production "
                    "for shared multi-worker rate limiting and distributed locks (or explicitly opt into "
                    "ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER=true for single-worker deployments)."
                )
        return self

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE_PATH),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )


settings = Settings()

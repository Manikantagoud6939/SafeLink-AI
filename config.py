"""Configuration module for SafeLink AI.

Loads settings safely from environment variables with secure local defaults.
No external credentials are hardcoded or required to run locally.
"""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Settings:
    """Application settings resolved from environment variables."""

    APP_NAME: str = "SafeLink AI"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = (
        "AI-Powered Phishing, Scam and Cyber Threat Detection Platform"
    )

    HOST: str = os.getenv("SAFELINK_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("SAFELINK_PORT", "8000"))
    DEBUG: bool = os.getenv("SAFELINK_DEBUG", "false").lower() == "true"

    # Paths
    FRONTEND_DIR: Path = BASE_DIR / "frontend"
    STATIC_DIR: Path = BASE_DIR / "static"
    DB_PATH: Path = Path(
        os.getenv("SAFELINK_DB_PATH", str(BASE_DIR / "safelink.db"))
    )

    # Security & request limits
    MAX_REQUEST_BODY_BYTES: int = int(
        os.getenv("SAFELINK_MAX_BODY_BYTES", str(64 * 1024))  # 64 KB
    )
    MAX_EMAIL_CHARS: int = int(os.getenv("SAFELINK_MAX_EMAIL_CHARS", "20000"))
    MAX_SMS_CHARS: int = int(os.getenv("SAFELINK_MAX_SMS_CHARS", "2000"))
    MAX_URL_CHARS: int = int(os.getenv("SAFELINK_MAX_URL_CHARS", "2048"))
    MAX_SUBJECT_CHARS: int = int(os.getenv("SAFELINK_MAX_SUBJECT_CHARS", "300"))
    MAX_SENDER_CHARS: int = int(os.getenv("SAFELINK_MAX_SENDER_CHARS", "320"))

    # CORS origins for local dev
    ALLOWED_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "SAFELINK_ALLOWED_ORIGINS",
            "http://127.0.0.1:8000,http://localhost:8000",
        ).split(",")
        if origin.strip()
    ]

    # Optional future Azure AI Foundry integration (disabled by default)
    AZURE_AI_ENABLED: bool = (
        os.getenv("AZURE_AI_ENABLED", "false").lower() == "true"
    )
    AZURE_AI_ENDPOINT: str = os.getenv("AZURE_AI_ENDPOINT", "")
    AZURE_AI_DEPLOYMENT: str = os.getenv("AZURE_AI_DEPLOYMENT", "")
    # Never expose or log API keys
    AZURE_AI_API_KEY: str = os.getenv("AZURE_AI_API_KEY", "")


settings = Settings()

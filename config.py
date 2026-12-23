"""Configuration module for SafeLink.

Loads settings safely from environment variables with secure local defaults.
Supports optional HTTPS configuration, rate limiting, ML model paths,
external threat-intelligence APIs, and Microsoft integration placeholders.
"""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Settings:
    """Application settings resolved from environment variables."""

    APP_NAME: str = "SafeLink"
    APP_VERSION: str = "2.0.0"
    APP_DESCRIPTION: str = (
        "AI/ML-Powered Phishing, Scam, URL, and QR Threat Detection Platform"
    )

    HOST: str = os.getenv("SAFELINK_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT") or os.getenv("SAFELINK_PORT", "8000"))
    DEBUG: bool = os.getenv("SAFELINK_DEBUG", "false").lower() == "true"

    # Optional HTTPS TLS configuration (for production or local self-signed TLS)
    SSL_CERTFILE: str = os.getenv("SAFELINK_SSL_CERTFILE", "")
    SSL_KEYFILE: str = os.getenv("SAFELINK_SSL_KEYFILE", "")

    # Paths
    FRONTEND_DIR: Path = BASE_DIR / "frontend"
    PRESENTATION_SITE_DIR: Path = BASE_DIR / "presentation_site"
    STATIC_DIR: Path = BASE_DIR / "static"
    DATA_DIR: Path = BASE_DIR / "data"
    MODELS_DIR: Path = BASE_DIR / "models"
    ML_MODEL_PATH: Path = Path(
        os.getenv("SAFELINK_ML_MODEL_PATH", str(MODELS_DIR / "phishing_model.joblib"))
    )
    ML_EVAL_REPORT_PATH: Path = Path(
        os.getenv("SAFELINK_ML_EVAL_PATH", str(MODELS_DIR / "evaluation_report.json"))
    )
    DB_PATH: Path = Path(
        os.getenv("SAFELINK_DB_PATH", str(BASE_DIR / "safelink.db"))
    )

    # Security & request limits
    MAX_REQUEST_BODY_BYTES: int = int(
        os.getenv("SAFELINK_MAX_BODY_BYTES", str(64 * 1024))  # 64 KB for JSON requests
    )
    MAX_QR_IMAGE_BYTES: int = int(
        os.getenv("SAFELINK_MAX_QR_BYTES", str(5 * 1024 * 1024))  # 5 MB for mobile camera QR uploads
    )
    MAX_QR_IMAGE_PIXELS: int = int(
        os.getenv("SAFELINK_MAX_QR_PIXELS", str(4096 * 4096))
    )
    MAX_SCREENSHOT_BYTES: int = int(
        os.getenv("SAFELINK_MAX_SCREENSHOT_BYTES", str(5 * 1024 * 1024))  # 5 MB for OCR screenshots
    )
    MAX_TRANSCRIPT_BYTES: int = int(
        os.getenv("SAFELINK_MAX_TRANSCRIPT_BYTES", str(30 * 1024))  # 30 KB for call transcripts
    )
    MAX_TRANSCRIPT_CHARS: int = int(os.getenv("SAFELINK_MAX_TRANSCRIPT_CHARS", "30000"))
    MAX_HEADERS_CHARS: int = int(os.getenv("SAFELINK_MAX_HEADERS_CHARS", "20000"))
    MAX_EMAIL_CHARS: int = int(os.getenv("SAFELINK_MAX_EMAIL_CHARS", "20000"))
    MAX_SMS_CHARS: int = int(os.getenv("SAFELINK_MAX_SMS_CHARS", "2000"))
    MAX_URL_CHARS: int = int(os.getenv("SAFELINK_MAX_URL_CHARS", "2048"))
    MAX_SUBJECT_CHARS: int = int(os.getenv("SAFELINK_MAX_SUBJECT_CHARS", "300"))
    MAX_SENDER_CHARS: int = int(os.getenv("SAFELINK_MAX_SENDER_CHARS", "320"))

    # Rate Limiting & Reverse Proxy / Tunnel Support
    RATE_LIMIT_ENABLED: bool = (
        os.getenv("SAFELINK_RATE_LIMIT_ENABLED", "true").lower() == "true"
    )
    RATE_LIMIT_PER_MINUTE: int = int(
        os.getenv("SAFELINK_RATE_LIMIT_PER_MIN", "60")
    )
    TRUST_PROXY_HEADERS: bool = (
        os.getenv("SAFELINK_TRUST_PROXY", "false").lower() == "true"
    )
    API_AUTH_TOKEN: str = os.getenv("SAFELINK_API_TOKEN", "").strip()
    ADMIN_AUTH_TOKEN: str = os.getenv("SAFELINK_ADMIN_TOKEN", "").strip()
    PUBLIC_URL: str = os.getenv("SAFELINK_PUBLIC_URL", "").strip().rstrip("/")

    # CORS origins
    ALLOWED_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "SAFELINK_ALLOWED_ORIGINS",
            "http://127.0.0.1:8000,http://localhost:8000,https://127.0.0.1:8000,https://localhost:8000",
        ).split(",")
        if origin.strip()
    ] + ([os.getenv("SAFELINK_PUBLIC_URL", "").strip().rstrip("/")] if os.getenv("SAFELINK_PUBLIC_URL", "").strip() else [])

    # Optional External Threat Intelligence APIs (inactive unless keys provided)
    THREAT_INTEL_TIMEOUT_SEC: float = float(
        os.getenv("SAFELINK_THREAT_INTEL_TIMEOUT", "3.5")
    )
    GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")

    # Optional Browser-Safe Google Maps JS API (referrer-restricted key; never hardcode)
    GOOGLE_MAPS_API_KEY: str = os.getenv("GOOGLE_MAPS_API_KEY", "").strip()
    GOOGLE_MAPS_MAP_ID: str = (os.getenv("GOOGLE_MAPS_MAP_ID", "DEMO_MAP_ID").strip() or "DEMO_MAP_ID")

    # Optional Microsoft Ecosystem Integration (disabled by default; uses official OAuth/MSAL when enabled)
    AZURE_AI_ENABLED: bool = os.getenv("AZURE_AI_ENABLED", "false").lower() == "true"
    AZURE_AI_ENDPOINT: str = os.getenv("AZURE_AI_ENDPOINT", "")
    AZURE_AI_DEPLOYMENT: str = os.getenv("AZURE_AI_DEPLOYMENT", "")
    AZURE_AI_API_KEY: str = os.getenv("AZURE_AI_API_KEY", "")

    MS_GRAPH_TENANT_ID: str = os.getenv("MS_GRAPH_TENANT_ID", "")
    MS_GRAPH_CLIENT_ID: str = os.getenv("MS_GRAPH_CLIENT_ID", "")
    MS_DEFENDER_ENABLED: bool = os.getenv("MS_DEFENDER_ENABLED", "false").lower() == "true"


settings = Settings()

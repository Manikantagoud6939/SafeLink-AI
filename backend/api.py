"""FastAPI application factory, security middlewares, rate limiting, and REST API routes."""

from __future__ import annotations

import csv
import hmac
import io
import logging
import sys
from pathlib import Path
from typing import Literal, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi import FastAPI, File, Form, Path as ApiPath, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool, StrictStr

from backend.analyzer import ThreatAnalyzerService
from backend.api_v3 import build_v3_router
from backend.threat_map_api import build_threat_map_router
from backend.database import DatabaseManager
from backend.incident_reporter import build_incident_report
from backend.pdf_export import (
    build_incident_report_pdf,
    build_security_report_pdf,
    build_single_analysis_pdf,
)
from config import settings
from i18n.translations import translate_error_title
from integrations.microsoft_services import MicrosoftIntegrationManager
from security.rate_limiter import SlidingWindowRateLimiter
from security.validation import SafeLinkValidationError, validate_language

logger = logging.getLogger("safelink_ai")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


class EmailAnalysisRequest(BaseModel):
    content: StrictStr = Field(..., description="Email body or raw message text")
    subject: Optional[StrictStr] = Field(default="", description="Optional email subject")
    sender: Optional[StrictStr] = Field(default="", description="Optional sender header")
    language: Optional[StrictStr] = Field(default="en", description="Response language: en, hi, te")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class SmsAnalysisRequest(BaseModel):
    content: StrictStr = Field(..., description="SMS message text")
    language: Optional[StrictStr] = Field(default="en", description="Response language: en, hi, te")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class UrlAnalysisRequest(BaseModel):
    url: StrictStr = Field(..., description="Suspicious URL to inspect offline")
    language: Optional[StrictStr] = Field(default="en", description="Response language: en, hi, te")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class PrivacySettingsRequest(BaseModel):
    store_history: StrictBool = Field(..., description="Persist anonymized summaries in SQLite")


class DomainAnalysisRequest(BaseModel):
    url: StrictStr = Field(..., description="Domain or URL for offline intelligence lookup")
    language: Optional[StrictStr] = Field(default="en")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class EmailAuthRequest(BaseModel):
    raw_headers: Optional[StrictStr] = Field(default="", description="Raw RFC 5322 email headers")
    sender: Optional[StrictStr] = Field(default="")
    reply_to: Optional[StrictStr] = Field(default="")
    language: Optional[StrictStr] = Field(default="en")


class CallTranscriptRequest(BaseModel):
    transcript: StrictStr = Field(..., description="Pasted scam call transcript (NOT live audio)")
    language: Optional[StrictStr] = Field(default="en")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class UpiAnalysisRequest(BaseModel):
    text: Optional[StrictStr] = Field(default="")
    upi_id: Optional[StrictStr] = Field(default="")
    amount: Optional[StrictStr] = Field(default="")
    qr_payload: Optional[StrictStr] = Field(default="")
    language: Optional[StrictStr] = Field(default="en")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class JobLotteryRequest(BaseModel):
    content: StrictStr = Field(..., description="Job offer, task scam, or lottery message text")
    language: Optional[StrictStr] = Field(default="en")
    check_threat_intel: Optional[StrictBool] = Field(default=True)


class SingleReportPdfRequest(BaseModel):
    analysis_id: Optional[int] = Field(default=None)
    analysis_type: StrictStr = Field(default="url")
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_level: Optional[StrictStr] = Field(default="")
    severity_tier: Optional[StrictStr] = Field(default="")
    prediction: Optional[StrictStr] = Field(default="")
    detection_method: Optional[StrictStr] = Field(default="hybrid_ml_nlp_rules")
    analysis_source: Optional[StrictStr] = Field(default="local_offline")
    summary: Optional[StrictStr] = Field(default="")
    confidence_info: Optional[dict] = Field(default=None)
    reasons: list[dict] = Field(default_factory=list)
    suspicious_keywords: list[str] = Field(default_factory=list)
    defanged_urls: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    include_raw: StrictBool = Field(default=False)
    raw_content: Optional[StrictStr] = Field(default="")


class IncidentGenerateRequest(BaseModel):
    analysis_id: Optional[int] = Field(default=None)
    analysis_type: StrictStr = Field(default="url")
    risk_score: int = Field(default=0, ge=0, le=100)
    severity_tier: StrictStr = Field(default="Suspicious")
    summary: StrictStr = Field(default="")
    reasons: list[dict] = Field(default_factory=list)
    defanged_urls: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    user_notes: Optional[StrictStr] = Field(default="")
    detection_method: Optional[StrictStr] = Field(default="hybrid_ml_nlp_rules")
    reporter_context: Optional[StrictStr] = Field(default="Individual / Self-Service")


class FeedbackSubmitRequest(BaseModel):
    analysis_id: Optional[int] = Field(default=None)
    analysis_type: Literal[
        "email",
        "sms",
        "url",
        "qr",
        "domain",
        "email_auth",
        "screenshot",
        "call",
        "upi",
        "job_lottery",
    ]
    predicted_label: Optional[StrictStr] = Field(default="")
    user_label: Literal["phishing", "legitimate"]
    privacy_consent: StrictBool = Field(default=True)
    note: Optional[StrictStr] = Field(default="")


class FeedbackReviewRequest(BaseModel):
    status: Literal["approved", "rejected"]
    reviewer_note: Optional[StrictStr] = Field(default="")


def _extract_request_lang(request: Request) -> str:
    q_lang = request.query_params.get("lang")
    header_lang = request.headers.get("accept-language")
    return validate_language(q_lang or header_lang or "en")


def _extract_client_ip(request: Request, trust_proxy: bool) -> str:
    """Resolve client IP safely. Only honors forwarded headers when trust_proxy=True."""
    direct_ip = request.client.host if request.client else "unknown"
    if trust_proxy and direct_ip in ("127.0.0.1", "::1", "testclient"):
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
    return direct_ip


def create_app(
    db_path: str | None = None,
    rate_limit_per_min: int | None = None,
    rate_limit_enabled: bool | None = None,
    trust_proxy_headers: bool | None = None,
) -> FastAPI:
    """Create and configure the SafeLink FastAPI application."""
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=settings.APP_DESCRIPTION,
        docs_url="/api/docs",
        redoc_url=None,
    )

    db = DatabaseManager(db_path=db_path) if db_path else DatabaseManager()
    service = ThreatAnalyzerService(db=db)
    rl_enabled = settings.RATE_LIMIT_ENABLED if rate_limit_enabled is None else rate_limit_enabled
    rl_limit = settings.RATE_LIMIT_PER_MINUTE if rate_limit_per_min is None else rate_limit_per_min
    proxy_trust = settings.TRUST_PROXY_HEADERS if trust_proxy_headers is None else trust_proxy_headers
    rate_limiter = SlidingWindowRateLimiter(max_requests=rl_limit, window_seconds=60)

    app.state.db = db
    app.state.service = service
    app.state.rate_limiter = rate_limiter
    app.state.rate_limit_enabled = rl_enabled
    app.state.trust_proxy_headers = proxy_trust

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_origin_regex=(
            r"^https?://(127\.0\.0\.1|localhost|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|"
            r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|[^.]+\.trycloudflare\.com)(:\d+)?$"
        ),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type", "Accept-Language", "X-API-Key", "X-Admin-Token", "Authorization"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        lang = _extract_request_lang(request)

        # Optional Bearer / X-API-Key authentication guard when SAFELINK_API_TOKEN is configured
        configured_token = settings.API_AUTH_TOKEN
        if configured_token and path.startswith("/api/") and path != "/api/health":
            header_key = request.headers.get("x-api-key", "").strip()
            auth_header = request.headers.get("authorization", "").strip()
            bearer_key = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
            supplied_token = header_key or bearer_key
            if not supplied_token or not hmac.compare_digest(supplied_token, configured_token):
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "Unauthorized",
                        "detail": "Valid X-API-Key or Bearer token required.",
                        "status_code": 401,
                    },
                )

        # Rate limit analysis endpoints
        if app.state.rate_limit_enabled and path.startswith("/api/analyze/"):
            client_ip = _extract_client_ip(request, app.state.trust_proxy_headers)
            allowed, remaining, retry_after = app.state.rate_limiter.allow_request(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "error": translate_error_title("Rate Limit Exceeded", lang),
                        "detail": f"Rate limit exceeded ({app.state.rate_limiter.max_requests}/min). Retry in {retry_after}s.",
                        "status_code": 429,
                    },
                )
        else:
            remaining = None

        # Request size limits (5 MB + overhead for image uploads, 30 KB + overhead for transcript uploads, 64 KB for JSON)
        if request.method in ("POST", "PUT", "PATCH"):
            is_image_upload = path in ("/api/analyze/qr", "/api/analyze/screenshot")
            is_transcript_upload = path == "/api/analyze/transcript-file"
            is_multipart_upload = is_image_upload or is_transcript_upload
            if is_image_upload:
                max_bytes = settings.MAX_QR_IMAGE_BYTES + 32 * 1024
            elif is_transcript_upload:
                max_bytes = settings.MAX_TRANSCRIPT_BYTES + 16 * 1024
            else:
                max_bytes = settings.MAX_REQUEST_BODY_BYTES
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        return JSONResponse(
                            status_code=413,
                            content={
                                "error": translate_error_title("Payload Too Large", lang),
                                "detail": f"Request body exceeds {max_bytes} byte limit.",
                                "status_code": 413,
                            },
                        )
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": translate_error_title("Validation Error", lang),
                            "detail": "Malformed Content-Length header.",
                            "status_code": 400,
                        },
                    )

            if not is_multipart_upload:
                body = await request.body()
                if len(body) > max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": translate_error_title("Payload Too Large", lang),
                            "detail": f"Request body exceeds {max_bytes} byte limit.",
                            "status_code": 413,
                        },
                    )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(self)"
        if settings.GOOGLE_MAPS_API_KEY:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' https://maps.googleapis.com https://maps.gstatic.com; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data: blob: https://maps.googleapis.com https://maps.gstatic.com https://*.googleapis.com https://*.gstatic.com; "
                "connect-src 'self' https://maps.googleapis.com https://maps.gstatic.com; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "frame-ancestors 'none';"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "img-src 'self' data: blob: https://*.basemaps.cartocdn.com https://tile.openstreetmap.org; "
                "connect-src 'self'; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "frame-ancestors 'none';"
            )
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if remaining is not None:
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif path == "/" or path.startswith("/frontend/") or path.startswith("/presentation"):
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(SafeLinkValidationError)
    async def handle_validation_error(request: Request, exc: SafeLinkValidationError):
        lang = _extract_request_lang(request)
        return JSONResponse(
            status_code=400,
            content={
                "error": translate_error_title("Validation Error", lang),
                "detail": str(exc),
                "status_code": 400,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_fastapi_validation_error(request: Request, exc: RequestValidationError):
        lang = _extract_request_lang(request)
        first_err = exc.errors()[0] if exc.errors() else {}
        field_loc = " -> ".join(str(x) for x in first_err.get("loc", []))
        msg = first_err.get("msg", "Invalid request payload.")
        return JSONResponse(
            status_code=422,
            content={
                "error": translate_error_title("Validation Error", lang),
                "detail": f"{field_loc}: {msg}" if field_loc else msg,
                "status_code": 422,
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception):
        lang = _extract_request_lang(request)
        logger.error("Unhandled internal error while processing request.")
        return JSONResponse(
            status_code=500,
            content={
                "error": translate_error_title("Internal Server Error", lang),
                "detail": "An unexpected error occurred while processing the request.",
                "status_code": 500,
            },
        )

    if settings.FRONTEND_DIR.exists():
        app.mount("/frontend", StaticFiles(directory=str(settings.FRONTEND_DIR)), name="frontend")
    if settings.PRESENTATION_SITE_DIR.exists():
        app.mount(
            "/presentation-assets",
            StaticFiles(directory=str(settings.PRESENTATION_SITE_DIR)),
            name="presentation_assets",
        )
    if settings.STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(settings.STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(settings.FRONTEND_DIR / "index.html")

    @app.get("/presentation", include_in_schema=False)
    @app.get("/presentation/", include_in_schema=False)
    async def serve_presentation():
        return FileResponse(settings.PRESENTATION_SITE_DIR / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def serve_favicon():
        return FileResponse(settings.STATIC_DIR / "safelink-logo.svg", media_type="image/svg+xml")

    @app.get("/api/health")
    async def health_check():
        from datetime import datetime, timezone

        checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        db_ok = False
        db_error = ""
        try:
            db_ok = bool(app.state.db.check_connection())
        except Exception as exc:
            db_error = type(exc).__name__

        engine_status = app.state.service.engine.get_engine_status()
        ai_ok = engine_status.get("ai_engine_status") in ("Ready", "Rule-Based")
        overall_ok = db_ok and ai_ok
        system_status = "Online" if overall_ok else "Degraded"

        return {
            "status": "healthy" if overall_ok else "degraded",
            "system_status": system_status,
            "checked_at": checked_at,
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "database_connected": db_ok,
            "database_error": db_error or None,
            "rate_limit_enabled": app.state.rate_limit_enabled,
            "rate_limit_per_minute": app.state.rate_limiter.max_requests,
            "services": {
                "api": "Online",
                "database": "Online" if db_ok else "Unavailable",
                "ml_classifier": engine_status.get("ai_engine_status", "Unavailable"),
                "ocr_engine": "Ready" if engine_status.get("ocr_available") else "Unavailable",
                "threat_intelligence": engine_status.get("threat_intel_status", "Offline Lexical Mode"),
                "live_threat_feeds": "Connected" if engine_status.get("live_threat_feeds_connected") else "Not Synced",
            },
            **engine_status,
        }

    @app.post("/api/analyze/email")
    async def analyze_email_endpoint(payload: EmailAnalysisRequest):
        return app.state.service.analyze_email(
            content=payload.content,
            subject=payload.subject or "",
            sender=payload.sender or "",
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/sms")
    async def analyze_sms_endpoint(payload: SmsAnalysisRequest):
        return app.state.service.analyze_sms(
            content=payload.content,
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/url")
    async def analyze_url_endpoint(payload: UrlAnalysisRequest):
        return app.state.service.analyze_url(
            url=payload.url,
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/qr")
    async def analyze_qr_endpoint(
        file: UploadFile = File(...),
        language: str = Form(default="en"),
        check_threat_intel: bool = Form(default=True),
    ):
        # Read up to MAX_QR_IMAGE_BYTES + 1 byte to reject oversized uploads cleanly
        raw_bytes = await file.read(settings.MAX_QR_IMAGE_BYTES + 1)
        if len(raw_bytes) > settings.MAX_QR_IMAGE_BYTES:
            raise SafeLinkValidationError(
                f"QR image exceeds maximum allowed size of {settings.MAX_QR_IMAGE_BYTES // (1024 * 1024)} MB."
            )
        return app.state.service.analyze_qr(
            image_bytes=raw_bytes,
            filename=file.filename,
            language=language,
            check_threat_intel=check_threat_intel,
        )

    @app.post("/api/analyze/domain")
    async def analyze_domain_endpoint(payload: DomainAnalysisRequest):
        return app.state.service.analyze_domain(
            url=payload.url,
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/email-auth")
    async def analyze_email_auth_endpoint(payload: EmailAuthRequest):
        return app.state.service.analyze_email_auth(
            raw_headers=payload.raw_headers or "",
            sender=payload.sender or "",
            reply_to=payload.reply_to or "",
            language=payload.language or "en",
        )

    @app.post("/api/analyze/screenshot")
    async def analyze_screenshot_endpoint(
        file: UploadFile = File(...),
        language: str = Form(default="en"),
        check_threat_intel: bool = Form(default=True),
    ):
        raw_bytes = await file.read(settings.MAX_SCREENSHOT_BYTES + 1)
        if len(raw_bytes) > settings.MAX_SCREENSHOT_BYTES:
            raise SafeLinkValidationError(
                f"Screenshot exceeds maximum allowed size of {settings.MAX_SCREENSHOT_BYTES // (1024 * 1024)} MB."
            )
        return app.state.service.analyze_screenshot(
            image_bytes=raw_bytes,
            filename=file.filename,
            language=language,
            check_threat_intel=check_threat_intel,
        )

    @app.post("/api/analyze/call-transcript")
    async def analyze_call_transcript_endpoint(payload: CallTranscriptRequest):
        return app.state.service.analyze_call_transcript(
            transcript=payload.transcript,
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/transcript-file")
    async def analyze_transcript_file_endpoint(
        file: UploadFile = File(...),
        language: str = Form(default="en"),
        check_threat_intel: bool = Form(default=True),
    ):
        fname = (file.filename or "").lower()
        if fname and not fname.endswith(".txt"):
            raise SafeLinkValidationError("Only plain-text (.txt) transcript uploads are permitted.")
        raw_bytes = await file.read(settings.MAX_TRANSCRIPT_BYTES + 1)
        if len(raw_bytes) > settings.MAX_TRANSCRIPT_BYTES:
            raise SafeLinkValidationError(
                f"Transcript file exceeds maximum allowed size of {settings.MAX_TRANSCRIPT_BYTES // 1024} KB."
            )
        if b"\x00" in raw_bytes:
            raise SafeLinkValidationError("Binary or null-byte content is not allowed in transcript uploads.")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SafeLinkValidationError("Transcript file must be UTF-8 plain text.") from exc
        return app.state.service.analyze_call_transcript(
            transcript=text,
            language=language,
            check_threat_intel=check_threat_intel,
        )

    @app.post("/api/analyze/upi")
    async def analyze_upi_endpoint(payload: UpiAnalysisRequest):
        return app.state.service.analyze_upi(
            text=payload.text or "",
            upi_id=payload.upi_id or "",
            amount=payload.amount or "",
            qr_payload=payload.qr_payload or "",
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.post("/api/analyze/job-lottery")
    async def analyze_job_lottery_endpoint(payload: JobLotteryRequest):
        return app.state.service.analyze_job_lottery(
            content=payload.content,
            language=payload.language or "en",
            check_threat_intel=bool(payload.check_threat_intel),
        )

    @app.get("/api/dashboard")
    async def get_dashboard(days: Optional[int] = Query(default=None, ge=1, le=365)):
        stats = app.state.db.get_dashboard_stats(days=days)
        stats["engine_status"] = app.state.service.engine.get_engine_status()
        return stats

    @app.get("/api/history")
    async def get_history(
        limit: int = Query(default=50, ge=1, le=200),
        analysis_type: Optional[
            Literal[
                "email",
                "sms",
                "url",
                "qr",
                "domain",
                "email_auth",
                "screenshot",
                "call",
                "upi",
                "job_lottery",
            ]
        ] = Query(default=None),
        risk_level: Optional[Literal["Low Risk", "Medium Risk", "High Risk"]] = Query(default=None),
        search: Optional[str] = Query(default=None, max_length=120),
        days: Optional[int] = Query(default=None, ge=1, le=365),
    ):
        items = app.state.db.get_history(
            limit=limit, analysis_type=analysis_type, risk_level=risk_level, search=search, days=days
        )
        return {
            "count": len(items),
            "raw_content_stored": False,
            "items": items,
        }

    @app.delete("/api/history/{record_id}")
    async def delete_history_item(
        record_id: int = ApiPath(..., ge=1, le=9_223_372_036_854_775_807),
    ):
        deleted = app.state.db.delete_history_item(record_id)
        if not deleted:
            return JSONResponse(
                status_code=404,
                content={
                    "error": "Not Found",
                    "detail": f"History record #{record_id} not found.",
                    "status_code": 404,
                },
            )
        return {"deleted": True, "id": record_id}

    @app.delete("/api/history")
    async def clear_all_history():
        deleted_count = app.state.db.clear_history()
        return {"cleared": True, "deleted_count": deleted_count}

    @app.get("/api/model/evaluation")
    async def get_model_evaluation():
        clf = app.state.service.engine.ml_classifier
        return {
            "ml_model_loaded": clf.is_loaded,
            "fallback_active": not clf.is_loaded,
            "report": clf.get_evaluation_report(),
        }

    @app.get("/api/integrations/status")
    async def get_integrations_status():
        return {
            "microsoft": MicrosoftIntegrationManager.get_status(),
            "threat_intelligence": app.state.service.engine.threat_intel.get_configuration_status(),
        }

    @app.get("/api/privacy/settings")
    async def get_privacy_settings():
        return {
            "store_history": app.state.db.get_store_history_enabled(),
            "raw_content_stored": False,
            "max_qr_image_bytes": settings.MAX_QR_IMAGE_BYTES,
            "max_json_body_bytes": settings.MAX_REQUEST_BODY_BYTES,
            "rate_limit_enabled": app.state.rate_limit_enabled,
            "rate_limit_per_minute": app.state.rate_limiter.max_requests,
            "api_auth_enabled": bool(settings.API_AUTH_TOKEN),
        }

    @app.post("/api/privacy/settings")
    async def update_privacy_settings(payload: PrivacySettingsRequest):
        updated = app.state.db.set_store_history_enabled(payload.store_history)
        return {"store_history": updated, "raw_content_stored": False}

    @app.get("/api/reports/summary")
    async def get_security_report_summary(days: Optional[int] = Query(default=None, ge=1, le=365)):
        stats = app.state.db.get_dashboard_stats(days=days)
        eval_report = app.state.service.engine.ml_classifier.get_evaluation_report()
        integrations = MicrosoftIntegrationManager.get_status()
        return {
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "telemetry": stats,
            "model_evaluation": eval_report,
            "microsoft_integrations": integrations,
        }

    @app.get("/api/reports/pdf")
    async def download_security_report_pdf(days: Optional[int] = Query(default=None, ge=1, le=365)):
        stats = app.state.db.get_dashboard_stats(days=days)
        eval_report = app.state.service.engine.ml_classifier.get_evaluation_report()
        integrations = MicrosoftIntegrationManager.get_status()
        payload = {
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "telemetry": stats,
            "model_evaluation": eval_report,
            "microsoft_integrations": integrations,
        }
        pdf_bytes = build_security_report_pdf(payload)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="safelink-security-report.pdf"'
            },
        )

    @app.post("/api/reports/analysis-pdf")
    async def download_single_analysis_pdf(payload: SingleReportPdfRequest):
        pdf_bytes = build_single_analysis_pdf(payload.model_dump(), include_raw=payload.include_raw)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="safelink-analysis-report.pdf"'
            },
        )

    @app.post("/api/incidents/generate")
    async def generate_incident_endpoint(payload: IncidentGenerateRequest):
        incident = build_incident_report(
            analysis_type=payload.analysis_type,
            risk_score=payload.risk_score,
            severity_tier=payload.severity_tier,
            summary=payload.summary,
            reasons=payload.reasons,
            defanged_urls=payload.defanged_urls,
            recommendations=payload.recommendations,
            user_notes=payload.user_notes or "",
            analysis_id=payload.analysis_id,
            detection_method=payload.detection_method or "hybrid_ml_nlp_rules",
            reporter_context=payload.reporter_context or "Individual / Self-Service",
        )
        if app.state.db.get_store_history_enabled():
            app.state.db.save_incident_summary(incident)
        return incident

    @app.post("/api/incidents/pdf")
    async def download_incident_pdf_endpoint(payload: IncidentGenerateRequest):
        incident = build_incident_report(
            analysis_type=payload.analysis_type,
            risk_score=payload.risk_score,
            severity_tier=payload.severity_tier,
            summary=payload.summary,
            reasons=payload.reasons,
            defanged_urls=payload.defanged_urls,
            recommendations=payload.recommendations,
            user_notes=payload.user_notes or "",
            analysis_id=payload.analysis_id,
            detection_method=payload.detection_method or "hybrid_ml_nlp_rules",
            reporter_context=payload.reporter_context or "Individual / Self-Service",
        )
        pdf_bytes = build_incident_report_pdf(incident)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{incident["incident_id"]}.pdf"'
            },
        )

    @app.get("/api/incidents")
    async def list_incidents_endpoint(limit: int = Query(default=50, ge=1, le=200)):
        items = app.state.db.list_incidents(limit=limit)
        return {"count": len(items), "auto_submitted_to_authorities": False, "items": items}

    @app.post("/api/feedback")
    async def submit_feedback_endpoint(payload: FeedbackSubmitRequest):
        saved = app.state.db.save_feedback(
            analysis_type=payload.analysis_type,
            user_label=payload.user_label,
            predicted_label=payload.predicted_label or "",
            analysis_id=payload.analysis_id,
            note=payload.note or "",
            privacy_consent=payload.privacy_consent,
        )
        return {
            **saved,
            "message": "Feedback recorded for manual admin review. No automatic model retraining occurs.",
        }

    def _require_admin(request: Request) -> JSONResponse | None:
        token = settings.ADMIN_AUTH_TOKEN
        if not token:
            return None
        supplied = request.headers.get("x-admin-token", "").strip()
        if not supplied:
            auth = request.headers.get("authorization", "").strip()
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        if not supplied or not hmac.compare_digest(supplied, token):
            return JSONResponse(
                status_code=401,
                content={
                    "error": "Admin Authentication Required",
                    "detail": "Provide a valid X-Admin-Token header matching SAFELINK_ADMIN_TOKEN.",
                    "admin_auth_required": True,
                    "status_code": 401,
                },
            )
        return None

    @app.get("/api/admin/overview")
    async def admin_overview_endpoint(request: Request):
        denied = _require_admin(request)
        if denied is not None:
            return denied
        overview = app.state.db.get_admin_overview()
        clf = app.state.service.engine.ml_classifier
        eval_report = clf.get_evaluation_report()
        return {
            **overview,
            "admin_auth_required": bool(settings.ADMIN_AUTH_TOKEN),
            "admin_access_mode": "token_protected" if settings.ADMIN_AUTH_TOKEN else "local_demo_open",
            "model_version": eval_report.get("model_name", "Calibrated Logistic Regression"),
            "ml_model_loaded": clf.is_loaded,
            "test_metrics": eval_report.get("test_metrics", {}),
            "services": {
                **app.state.service.engine.get_engine_status(),
                "threat_intelligence": app.state.service.engine.threat_intel.get_configuration_status(),
                "microsoft": MicrosoftIntegrationManager.get_status(),
            },
        }

    @app.get("/api/admin/feedback")
    async def admin_list_feedback_endpoint(
        request: Request,
        status: Optional[Literal["pending", "approved", "rejected"]] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
    ):
        denied = _require_admin(request)
        if denied is not None:
            return denied
        items = app.state.db.list_feedback(status=status, limit=limit)
        return {
            "count": len(items),
            "admin_auth_required": bool(settings.ADMIN_AUTH_TOKEN),
            "auto_retrain_enabled": False,
            "items": items,
        }

    @app.post("/api/admin/feedback/{feedback_id}/review")
    async def admin_review_feedback_endpoint(
        request: Request,
        payload: FeedbackReviewRequest,
        feedback_id: int = ApiPath(..., ge=1, le=9_223_372_036_854_775_807),
    ):
        denied = _require_admin(request)
        if denied is not None:
            return denied
        updated = app.state.db.review_feedback(
            feedback_id=feedback_id,
            status=payload.status,
            reviewer_note=payload.reviewer_note or "",
        )
        if updated is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": "Not Found",
                    "detail": f"Feedback item #{feedback_id} not found.",
                    "status_code": 404,
                },
            )
        return updated

    def _csv_safe(val: object) -> str:
        s = "" if val is None else str(val)
        return ("'" + s) if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s

    @app.get("/api/admin/feedback/export")
    async def admin_export_verified_feedback(
        request: Request,
        export_format: Literal["json", "csv"] = Query(default="json", alias="format"),
    ):
        denied = _require_admin(request)
        if denied is not None:
            return denied
        rows = app.state.db.export_verified_feedback()
        if export_format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "id",
                    "analysis_id",
                    "analysis_type",
                    "predicted_label",
                    "user_label",
                    "redacted_note",
                    "reviewer_note",
                    "created_at",
                    "reviewed_at",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        _csv_safe(r.get(col))
                        for col in (
                            "id",
                            "analysis_id",
                            "analysis_type",
                            "predicted_label",
                            "user_label",
                            "redacted_note",
                            "reviewer_note",
                            "created_at",
                            "reviewed_at",
                        )
                    ]
                )
            return Response(
                content=buf.getvalue().encode("utf-8"),
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="safelink-verified-feedback.csv"'
                },
            )
        return {
            "count": len(rows),
            "status_filter": "approved_only",
            "auto_retrain_enabled": False,
            "raw_private_messages_included": False,
            "items": rows,
        }

    app.include_router(build_v3_router())
    app.include_router(build_threat_map_router())

    return app


app = create_app()

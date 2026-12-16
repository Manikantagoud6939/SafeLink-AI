"""FastAPI application factory, security middlewares, rate limiting, and REST API routes."""

from __future__ import annotations

import logging
from typing import Literal, Optional

from fastapi import FastAPI, File, Form, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool, StrictStr

from backend.analyzer import ThreatAnalyzerService
from backend.database import DatabaseManager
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


def _extract_request_lang(request: Request) -> str:
    q_lang = request.query_params.get("lang")
    header_lang = request.headers.get("accept-language")
    return validate_language(q_lang or header_lang or "en")


def create_app(
    db_path: str | None = None,
    rate_limit_per_min: int | None = None,
    rate_limit_enabled: bool | None = None,
) -> FastAPI:
    """Create and configure the SafeLink AI FastAPI application."""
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
    rate_limiter = SlidingWindowRateLimiter(max_requests=rl_limit, window_seconds=60)

    app.state.db = db
    app.state.service = service
    app.state.rate_limiter = rate_limiter
    app.state.rate_limit_enabled = rl_enabled

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type", "Accept-Language"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        lang = _extract_request_lang(request)

        # Rate limit analysis endpoints
        if app.state.rate_limit_enabled and path.startswith("/api/analyze/"):
            client_ip = request.client.host if request.client else "unknown"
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

        # Request size limits (2 MB + multipart overhead for QR image uploads, 64 KB for JSON)
        if request.method in ("POST", "PUT", "PATCH"):
            is_qr_upload = path == "/api/analyze/qr"
            max_bytes = (
                settings.MAX_QR_IMAGE_BYTES + 32 * 1024
                if is_qr_upload
                else settings.MAX_REQUEST_BODY_BYTES
            )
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

            if not is_qr_upload:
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
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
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
    if settings.STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(settings.STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(settings.FRONTEND_DIR / "index.html")

    @app.get("/api/health")
    async def health_check():
        db_ok = app.state.db.check_connection()
        engine_status = app.state.service.engine.get_engine_status()
        return {
            "status": "healthy" if db_ok else "degraded",
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "database_connected": db_ok,
            "rate_limit_enabled": app.state.rate_limit_enabled,
            "rate_limit_per_minute": app.state.rate_limiter.max_requests,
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

    @app.get("/api/dashboard")
    async def get_dashboard():
        stats = app.state.db.get_dashboard_stats()
        stats["engine_status"] = app.state.service.engine.get_engine_status()
        return stats

    @app.get("/api/history")
    async def get_history(
        limit: int = Query(default=50, ge=1, le=200),
        analysis_type: Optional[Literal["email", "sms", "url", "qr"]] = Query(default=None),
        risk_level: Optional[Literal["Low Risk", "Medium Risk", "High Risk"]] = Query(default=None),
    ):
        items = app.state.db.get_history(
            limit=limit, analysis_type=analysis_type, risk_level=risk_level
        )
        return {
            "count": len(items),
            "raw_content_stored": False,
            "items": items,
        }

    @app.delete("/api/history/{record_id}")
    async def delete_history_item(record_id: int):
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
        }

    @app.post("/api/privacy/settings")
    async def update_privacy_settings(payload: PrivacySettingsRequest):
        updated = app.state.db.set_store_history_enabled(payload.store_history)
        return {"store_history": updated, "raw_content_stored": False}

    @app.get("/api/reports/summary")
    async def get_security_report_summary():
        stats = app.state.db.get_dashboard_stats()
        eval_report = app.state.service.engine.ml_classifier.get_evaluation_report()
        integrations = MicrosoftIntegrationManager.get_status()
        return {
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "telemetry": stats,
            "model_evaluation": eval_report,
            "microsoft_integrations": integrations,
        }

    return app


app = create_app()

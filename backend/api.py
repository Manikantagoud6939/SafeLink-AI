"""FastAPI application factory, security middlewares, and REST API routes."""

from __future__ import annotations

import logging
from typing import Literal, Optional

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictStr

from backend.analyzer import ThreatAnalyzerService
from backend.database import DatabaseManager
from config import settings
from security.validation import SafeLinkValidationError

# Configure safe logger (never log submitted message/URL contents)
logger = logging.getLogger("safelink_ai")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


class EmailAnalysisRequest(BaseModel):
    content: StrictStr = Field(..., description="Email body or raw message text")
    subject: Optional[StrictStr] = Field(default="", description="Optional email subject")
    sender: Optional[StrictStr] = Field(default="", description="Optional sender header")


class SmsAnalysisRequest(BaseModel):
    content: StrictStr = Field(..., description="SMS message text")


class UrlAnalysisRequest(BaseModel):
    url: StrictStr = Field(..., description="Suspicious URL to inspect offline")


def create_app(db_path: str | None = None) -> FastAPI:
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
    app.state.db = db
    app.state.service = service

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.middleware("http")
    async def enforce_request_size_and_security_headers(request: Request, call_next):
        # Enforce HTTP request size limit even before body deserialization
        if request.method in ("POST", "PUT", "PATCH"):
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > settings.MAX_REQUEST_BODY_BYTES:
                        return JSONResponse(
                            status_code=413,
                            content={
                                "error": "Payload Too Large",
                                "detail": f"Request body exceeds {settings.MAX_REQUEST_BODY_BYTES} byte limit.",
                                "status_code": 413,
                            },
                        )
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "Invalid Content-Length",
                            "detail": "Malformed Content-Length header.",
                            "status_code": 400,
                        },
                    )

            body = await request.body()
            if len(body) > settings.MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": "Payload Too Large",
                        "detail": f"Request body exceeds {settings.MAX_REQUEST_BODY_BYTES} byte limit.",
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
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(SafeLinkValidationError)
    async def handle_validation_error(_request: Request, exc: SafeLinkValidationError):
        return JSONResponse(
            status_code=400,
            content={
                "error": "Validation Error",
                "detail": str(exc),
                "status_code": 400,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_fastapi_validation_error(_request: Request, exc: RequestValidationError):
        first_err = exc.errors()[0] if exc.errors() else {}
        field_loc = " -> ".join(str(x) for x in first_err.get("loc", []))
        msg = first_err.get("msg", "Invalid request payload.")
        return JSONResponse(
            status_code=422,
            content={
                "error": "Invalid Request Schema",
                "detail": f"{field_loc}: {msg}" if field_loc else msg,
                "status_code": 422,
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, _exc: Exception):
        logger.error("Unhandled internal error while processing request.")
        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal Server Error",
                "detail": "An unexpected error occurred while processing the request.",
                "status_code": 500,
            },
        )

    # Mount static & frontend directories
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
            **engine_status,
        }

    @app.post("/api/analyze/email")
    async def analyze_email_endpoint(payload: EmailAnalysisRequest):
        return app.state.service.analyze_email(
            content=payload.content,
            subject=payload.subject or "",
            sender=payload.sender or "",
        )

    @app.post("/api/analyze/sms")
    async def analyze_sms_endpoint(payload: SmsAnalysisRequest):
        return app.state.service.analyze_sms(content=payload.content)

    @app.post("/api/analyze/url")
    async def analyze_url_endpoint(payload: UrlAnalysisRequest):
        return app.state.service.analyze_url(url=payload.url)

    @app.get("/api/dashboard")
    async def get_dashboard():
        stats = app.state.db.get_dashboard_stats()
        stats["engine_status"] = app.state.service.engine.get_engine_status()
        return stats

    @app.get("/api/history")
    async def get_history(
        limit: int = Query(default=50, ge=1, le=200),
        analysis_type: Optional[Literal["email", "sms", "url"]] = Query(default=None),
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

    return app


app = create_app()

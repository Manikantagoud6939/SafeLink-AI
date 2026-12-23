"""SafeLink AI 3.0 — Enterprise SOC API Router.

Extends the existing FastAPI application cleanly with:
- Real SOC activity heatmap (`/api/dashboard/heatmap`)
- Single-investigation Threat Relationship Graph (`/api/analyze/graph`)
- Configurable Brand Protection (`/api/brands`, `/api/analyze/brand-protection`)
- Explainable AI Studio (`/api/xai/inspect`)
- Real stored Scan Comparison (`/api/history/compare`)
- Privacy-safe Digital Evidence Locker (`/api/evidence`)
- Real live Integration Health Matrix (`/api/integrations/health`)
- Smart Alert Center system alerts (`/api/alerts/system`)
- Root-scoped PWA routes (`/manifest.webmanifest`, `/sw.js`)
"""

from __future__ import annotations

import hmac
import secrets
from typing import Literal, Optional

from fastapi import APIRouter, Path as ApiPath, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, StrictStr

from ai.brand_protection import analyze_brand_impersonation, get_brand_catalog
from ai.screenshot_analyzer import get_ocr_capabilities
from ai.threat_graph import build_threat_graph
from config import settings
from integrations.microsoft_services import MicrosoftIntegrationManager
from security.validation import SafeLinkValidationError, validate_language, validate_url_input


class BrandProtectionRequest(BaseModel):
    target: StrictStr = Field(..., description="Domain or URL to evaluate against brand catalog")
    custom_brands: list[StrictStr] = Field(default_factory=list)


class ThreatGraphRequest(BaseModel):
    analysis_type: Literal["email", "sms", "url", "domain", "call", "upi", "job_lottery"] = "email"
    content: StrictStr = Field(..., description="Text or URL to analyze for single-investigation graph")
    sender: Optional[StrictStr] = Field(default="")
    subject: Optional[StrictStr] = Field(default="")
    language: Optional[StrictStr] = Field(default="en")


class XaiInspectRequest(BaseModel):
    channel: Literal["email", "sms", "url", "call", "upi", "job_lottery"] = "email"
    content: StrictStr = Field(..., description="Message or URL to explain via real ML + rules")
    subject: Optional[StrictStr] = Field(default="")
    sender: Optional[StrictStr] = Field(default="")
    language: Optional[StrictStr] = Field(default="en")


class EvidenceCreateRequest(BaseModel):
    analysis_id: Optional[int] = Field(default=None)
    channel: StrictStr = Field(default="url")
    risk_score: int = Field(default=0, ge=0, le=100)
    severity_tier: StrictStr = Field(default="Suspicious")
    summary: StrictStr = Field(default="")
    selected_evidence: list[dict] = Field(default_factory=list)
    tags: list[StrictStr] = Field(default_factory=list)


def _check_optional_admin(request: Request) -> JSONResponse | None:
    """Enforce X-Admin-Token / Bearer when SAFELINK_ADMIN_TOKEN is configured."""
    token = settings.ADMIN_AUTH_TOKEN
    if not token:
        return None
    header_tok = request.headers.get("x-admin-token", "").strip()
    auth = request.headers.get("authorization", "").strip()
    bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    supplied = header_tok or bearer
    if not supplied or not hmac.compare_digest(supplied, token):
        return JSONResponse(
            status_code=401,
            content={"error": "Unauthorized", "detail": "Valid X-Admin-Token required.", "status_code": 401},
        )
    return None


def _derive_category_recommendations(categories: list[str], risk_level: str) -> list[str]:
    recs: list[str] = []
    lower_cats = {str(c).lower() for c in categories}
    if any("credential" in c or "otp" in c for c in lower_cats):
        recs.append("Never share OTPs, passwords, or verification codes with anyone.")
    if any("upi" in c or "payment" in c for c in lower_cats):
        recs.append("Never enter your UPI PIN to receive refunds or cashback; PIN always debits money.")
    if any("domain" in c or "brand" in c or "spoof" in c or "url" in c for c in lower_cats):
        recs.append("Avoid clicking the link; open the official website directly from a trusted bookmark.")
    if any("header" in c or "auth" in c for c in lower_cats):
        recs.append("Verify the sender out-of-band using an official directory or known phone number.")
    if risk_level == "High Risk":
        recs.append("Report suspicious messages to your IT security team or official cybercrime portal (1930 / cybercrime.gov.in in India).")
    if not recs:
        recs.append("Continue exercising caution and verify unexpected requests independently.")
    return recs


def build_v3_router() -> APIRouter:
    """Create the SafeLink AI 3.0 FastAPI APIRouter."""
    router = APIRouter()

    # ------------------------------------------------------------------
    # PWA Root-Scoped Manifest & Service Worker
    # ------------------------------------------------------------------
    @router.get("/manifest.webmanifest", include_in_schema=False)
    async def serve_manifest():
        return FileResponse(
            settings.STATIC_DIR / "manifest.webmanifest",
            media_type="application/manifest+json",
            headers={"Cache-Control": "no-cache"},
        )

    @router.get("/sw.js", include_in_schema=False)
    async def serve_service_worker():
        return FileResponse(
            settings.STATIC_DIR / "sw.js",
            media_type="application/javascript",
            headers={
                "Service-Worker-Allowed": "/",
                "Cache-Control": "no-cache, no-store, must-revalidate",
            },
        )

    # ------------------------------------------------------------------
    # Part 1: SOC Heatmap (Real SQLite counts only)
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/heatmap")
    async def get_dashboard_heatmap(request: Request, days: int = Query(default=7, ge=1, le=30)):
        return request.app.state.db.get_heatmap_matrix(days=days)

    # ------------------------------------------------------------------
    # Part 2: Threat Relationship Graph (Single investigation only)
    # ------------------------------------------------------------------
    @router.post("/api/analyze/graph")
    async def analyze_threat_graph(request: Request, payload: ThreatGraphRequest):
        lang = validate_language(payload.language or "en")
        engine = request.app.state.service.engine
        if payload.analysis_type in ("url", "domain"):
            clean_target = validate_url_input(payload.content, max_length=settings.MAX_URL_CHARS)
            result = engine.run_analysis(
                analysis_type=payload.analysis_type,
                content=clean_target,
                language=lang,
                check_threat_intel=False,
            )
            graph = build_threat_graph(result, sender="")
        else:
            raw_content = (payload.content or "").strip()
            if not raw_content:
                raise SafeLinkValidationError("Provide text or a URL to build an investigation graph.")
            result = engine.run_analysis(
                analysis_type=payload.analysis_type,
                content=raw_content[: settings.MAX_EMAIL_CHARS],
                subject=(payload.subject or "")[: settings.MAX_SUBJECT_CHARS],
                sender=(payload.sender or "")[: settings.MAX_SENDER_CHARS],
                language=lang,
                check_threat_intel=False,
            )
            graph = build_threat_graph(result, sender=payload.sender or "")
        return {"graph": graph, "scan_summary": {
            "analysis_type": result.get("analysis_type"),
            "risk_score": result.get("risk_score"),
            "risk_level": result.get("risk_level"),
            "severity_tier": result.get("severity_tier"),
            "summary": result.get("summary"),
        }}

    # ------------------------------------------------------------------
    # Part 3: Brand Protection (Configurable Catalog + Similarity)
    # ------------------------------------------------------------------
    @router.get("/api/brands")
    async def list_brands():
        catalog = get_brand_catalog()
        return {"count": len(catalog), "brands": catalog}

    @router.post("/api/analyze/brand-protection")
    async def brand_protection_endpoint(payload: BrandProtectionRequest):
        return analyze_brand_impersonation(payload.target, custom_brands=payload.custom_brands)

    # ------------------------------------------------------------------
    # Part 6: Smart Alert Center (Real DB + Health Warnings)
    # ------------------------------------------------------------------
    @router.get("/api/alerts/system")
    async def get_system_alerts(request: Request):
        app_state = request.app.state
        alerts: list[dict] = []
        clf = app_state.service.engine.ml_classifier
        if not clf.is_loaded:
            alerts.append({
                "id": "sys-ml-unavailable",
                "type": "model",
                "severity": "high",
                "title": "ML Model Unavailable",
                "detail": clf.load_error or "Running heuristic fallback mode.",
            })
        try:
            db_ok = app_state.db.check_connection()
        except Exception:
            db_ok = False
        if not db_ok:
            alerts.append({
                "id": "sys-db-error",
                "type": "system",
                "severity": "critical",
                "title": "SQLite Database Error",
                "detail": "Health check failed on configured database path.",
            })
        ti_status = app_state.service.engine.threat_intel.get_configuration_status()
        if not ti_status.get("any_configured"):
            alerts.append({
                "id": "sys-ti-offline",
                "type": "api",
                "severity": "info",
                "title": "External URL Reputation Not Configured",
                "detail": "SafeLink is operating in offline lexical mode (no external TI API keys set).",
            })
        ocr_caps = get_ocr_capabilities()
        if not ocr_caps.get("available"):
            alerts.append({
                "id": "sys-ocr-offline",
                "type": "api",
                "severity": "medium",
                "title": "Local OCR Engine Unavailable",
                "detail": "Screenshot OCR cannot extract text on this host until Tesseract or Windows OCR is available.",
            })
        if db_ok:
            recent_high = app_state.db.get_history(limit=5, risk_level="High Risk")
            for row in recent_high:
                alerts.append({
                    "id": f"scan-high-{row['id']}",
                    "type": "high_risk_scan",
                    "severity": "high",
                    "title": f"High-Risk {row['analysis_type'].upper()} Scan #{row['id']} ({row['risk_score']}/100)",
                    "detail": row.get("summary", ""),
                    "timestamp": row.get("created_at"),
                })
        return {"count": len(alerts), "external_delivery_enabled": False, "alerts": alerts}

    # ------------------------------------------------------------------
    # Part 7: Digital Evidence Locker (Zero raw private content)
    # ------------------------------------------------------------------
    @router.get("/api/evidence")
    async def list_evidence(request: Request, search: Optional[str] = Query(default=None, max_length=100)):
        denied = _check_optional_admin(request)
        if denied is not None:
            return denied
        items = request.app.state.db.list_evidence_items(limit=100, search=search)
        return {"count": len(items), "raw_private_messages_stored": False, "items": items}

    @router.post("/api/evidence")
    async def create_evidence(request: Request, payload: EvidenceCreateRequest):
        denied = _check_optional_admin(request)
        if denied is not None:
            return denied
        ev_ref = f"EV-{secrets.token_hex(4).upper()}"
        created = request.app.state.db.save_evidence_item(
            evidence_ref=ev_ref,
            channel=payload.channel,
            risk_score=payload.risk_score,
            severity_tier=payload.severity_tier,
            summary=payload.summary,
            selected_evidence=payload.selected_evidence,
            tags=payload.tags,
            analysis_id=payload.analysis_id,
        )
        return created

    @router.delete("/api/evidence/{evidence_id}")
    async def delete_evidence(
        request: Request,
        evidence_id: int = ApiPath(..., ge=1, le=9_223_372_036_854_775_807),
    ):
        denied = _check_optional_admin(request)
        if denied is not None:
            return denied
        ok = request.app.state.db.delete_evidence_item(evidence_id)
        if not ok:
            return JSONResponse(
                status_code=404,
                content={"error": "Not Found", "detail": f"Evidence item #{evidence_id} not found.", "status_code": 404},
            )
        return {"deleted": True, "id": evidence_id}

    # ------------------------------------------------------------------
    # Part 8: Scan Comparison (Real stored SQLite records only)
    # ------------------------------------------------------------------
    @router.get("/api/history/compare")
    async def compare_scans(
        request: Request,
        a: int = Query(..., ge=1, le=9_223_372_036_854_775_807),
        b: int = Query(..., ge=1, le=9_223_372_036_854_775_807),
    ):
        db = request.app.state.db
        scan_a = db.get_scan_by_id(a)
        scan_b = db.get_scan_by_id(b)
        if not scan_a or not scan_b:
            missing = a if not scan_a else b
            return JSONResponse(
                status_code=404,
                content={"error": "Not Found", "detail": f"Scan #{missing} was not found in history.", "status_code": 404},
            )
        cats_a = set(scan_a.get("categories") or [])
        cats_b = set(scan_b.get("categories") or [])
        recs_a = _derive_category_recommendations(list(cats_a), scan_a["risk_level"])
        recs_b = _derive_category_recommendations(list(cats_b), scan_b["risk_level"])
        return {
            "scan_a": scan_a,
            "scan_b": scan_b,
            "risk_score_delta": int(scan_b["risk_score"]) - int(scan_a["risk_score"]),
            "channel_same": scan_a["analysis_type"] == scan_b["analysis_type"],
            "shared_categories": sorted(cats_a & cats_b),
            "new_in_b": sorted(cats_b - cats_a),
            "missing_in_b": sorted(cats_a - cats_b),
            "recommendations_a": recs_a,
            "recommendations_b": recs_b,
            "new_recommendations_in_b": [r for r in recs_b if r not in recs_a],
            "note": "Comparison uses strictly stored anonymized SQLite summaries (raw private messages are never saved).",
        }

    # ------------------------------------------------------------------
    # Part 9: Integration Control Center (Real live health checks)
    # ------------------------------------------------------------------
    @router.get("/api/integrations/health")
    async def get_integrations_health(request: Request):
        app_state = request.app.state
        engine = app_state.service.engine
        clf = engine.ml_classifier
        ti = engine.threat_intel.get_configuration_status()
        ms = MicrosoftIntegrationManager.get_status()
        ocr = get_ocr_capabilities()

        try:
            db_ok = app_state.db.check_connection()
            db_status, db_detail = ("Connected", "SQLite SELECT 1 check passed.") if db_ok else ("Error", "Database check returned false.")
        except Exception as exc:
            db_status, db_detail = ("Error", f"Database error: {type(exc).__name__}")

        try:
            import cv2  # noqa: F401
            qr_status = "Connected"
            qr_detail = f"OpenCV {cv2.__version__} QRCodeDetector ready (in-memory offline decoding)."
        except Exception as exc:
            qr_status, qr_detail = ("Error", f"OpenCV unavailable: {type(exc).__name__}")

        ml_eval = clf.get_evaluation_report()
        ml_status = "Connected" if clf.is_loaded else "Error"
        ml_detail = (
            f"Loaded {ml_eval.get('model_name', 'Calibrated Logistic Regression')}."
            if clf.is_loaded
            else (clf.load_error or "Model artifact unavailable; heuristic fallback active.")
        )

        ocr_status = "Connected" if ocr.get("available") else "Not configured"
        ocr_detail = (
            f"Local OCR ready via {ocr.get('active_engine')}."
            if ocr.get("available")
            else "No local OCR engine detected (install Tesseract + pytesseract on Linux or enable Windows.Media.Ocr)."
        )

        ti_status = "Connected" if ti.get("any_configured") else "Not configured"
        ti_providers = []
        if ti.get("google_safe_browsing_configured"):
            ti_providers.append("Google Safe Browsing")
        if ti.get("virustotal_configured"):
            ti_providers.append("VirusTotal")
        ti_detail = (
            f"Configured key(s): {', '.join(ti_providers)} (key validity verified at scan time)."
            if ti_providers
            else "No external URL reputation keys set; using offline lexical engine."
        )
        # Do not claim Connected without a live external probe!
        if ti_providers:
            ti_status = "Experimental"

        ms_status = "Experimental" if ms.get("any_active") else "Not configured"
        ms_detail = (
            "Microsoft service flag enabled; OAuth/MSAL tenant consent required for live calls."
            if ms.get("any_active")
            else "Planned optional integrations (Entra ID, Graph, Outlook, Defender, Azure AI) — credentials not configured."
        )

        services = [
            {"id": "backend_api", "name": "Backend REST API (FastAPI)", "status": "Connected", "category": "Core", "detail": f"SafeLink v{settings.APP_VERSION} responding on /api/integrations/health."},
            {"id": "ml_model", "name": "Machine Learning Phishing Model", "status": ml_status, "category": "AI / ML", "detail": ml_detail},
            {"id": "database", "name": "SQLite Telemetry Database", "status": db_status, "category": "Storage", "detail": db_detail},
            {"id": "qr_decoder", "name": "OpenCV QR Code Decoder", "status": qr_status, "category": "Scanner", "detail": qr_detail},
            {"id": "ocr_engine", "name": "Local Screenshot OCR Engine", "status": ocr_status, "category": "Scanner", "detail": ocr_detail},
            {"id": "threat_intel", "name": "URL Reputation Providers", "status": ti_status, "category": "External Intel", "detail": ti_detail},
            {"id": "microsoft_services", "name": "Microsoft Ecosystem (Graph / Defender / Azure)", "status": ms_status, "category": "Enterprise", "detail": ms_detail},
        ]
        return {
            "services": services,
            "honesty_note": "Statuses reflect live local health checks only. External services are never marked Connected without verified connectivity.",
        }

    # ------------------------------------------------------------------
    # Part 10: Explainable AI Studio (True ML contributions vs rules)
    # ------------------------------------------------------------------
    @router.post("/api/xai/inspect")
    async def xai_inspect(request: Request, payload: XaiInspectRequest):
        lang = validate_language(payload.language or "en")
        engine = request.app.state.service.engine
        raw = (payload.content or "").strip()
        if not raw:
            raise SafeLinkValidationError("Provide text or a URL to inspect in Explainable AI Studio.")

        channel = payload.channel
        if channel == "url":
            raw = validate_url_input(raw, max_length=settings.MAX_URL_CHARS)

        full_result = engine.run_analysis(
            analysis_type=channel,
            content=raw[: settings.MAX_EMAIL_CHARS],
            subject=(payload.subject or "")[: settings.MAX_SUBJECT_CHARS],
            sender=(payload.sender or "")[: settings.MAX_SENDER_CHARS],
            language=lang,
            check_threat_intel=False,
        )
        # Call real ML model directly to expose exact coef * x linear contributions separately from heuristic rules
        ml_input = f"{payload.subject or ''} {raw}".strip() if channel == "email" else raw
        ml_out = engine.ml_classifier.predict(ml_input, channel=channel)

        rule_findings = [
            {
                "category": r.get("category", "Signal"),
                "title": r.get("title", "Indicator"),
                "severity": r.get("severity", "medium"),
                "score_impact": int(r.get("score_impact", 0) or 0),
                "source_type": "heuristic_rule",
            }
            for r in (full_result.get("reasons") or [])
        ]

        return {
            "analysis_type": channel,
            "risk_score": full_result.get("risk_score"),
            "risk_level": full_result.get("risk_level"),
            "severity_tier": full_result.get("severity_tier"),
            "ml_prediction": {
                "ml_available": ml_out.get("ml_available", False),
                "fallback_active": ml_out.get("fallback_active", False),
                "prediction": ml_out.get("prediction"),
                "phishing_probability": ml_out.get("phishing_probability"),
                "calibrated_confidence_pct": ml_out.get("confidence"),
                "true_feature_contributions": ml_out.get("top_features", []),
                "contribution_note": (
                    "Computed directly from the calibrated linear model (feature_value × logistic_coefficient). "
                    "Positive values push toward Phishing; negative values push toward Legitimate."
                ),
            },
            "rule_based_findings": rule_findings,
            "rule_note": "Rule-based heuristic score impacts are separate from ML feature weights and are NEVER presented as ML feature importance.",
            "suspicious_keywords": full_result.get("suspicious_keywords", []),
            "url_characteristics": full_result.get("urls_analyzed", []),
            "uncertainty_and_limitations": [
                "Model trained on a compact 156-sample training split (English-heavy) — rare phrasing or novel attacks may be misclassified.",
                "Calibrated probability measures statistical model confidence, NOT guaranteed safety.",
                "Offline inspection cannot verify live TLS certificates, WHOIS domain age, or page runtime behavior.",
            ],
        }

    return router

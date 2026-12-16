"""Analysis orchestration service connecting validation, ML/AI detection, QR, and SQLite."""

from __future__ import annotations

from datetime import datetime, timezone

from ai.ai_detector import ThreatIntelligenceService
from backend.database import DatabaseManager
from config import settings
from security.validation import (
    compute_fingerprint,
    mask_url_for_storage,
    sanitize_text,
    validate_language,
    validate_url_input,
)


class ThreatAnalyzerService:
    """Validates inputs, delegates ML+heuristic scoring, and logs anonymized summaries."""

    def __init__(
        self,
        db: DatabaseManager | None = None,
        engine: ThreatIntelligenceService | None = None,
    ) -> None:
        self.db = db or DatabaseManager()
        self.engine = engine or ThreatIntelligenceService()

    def analyze_email(
        self,
        content: str,
        subject: str = "",
        sender: str = "",
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean_content = sanitize_text(
            content, "Email content", max_length=settings.MAX_EMAIL_CHARS, required=True
        )
        clean_subject = sanitize_text(
            subject, "Email subject", max_length=settings.MAX_SUBJECT_CHARS, required=False
        )
        clean_sender = sanitize_text(
            sender, "Sender address", max_length=settings.MAX_SENDER_CHARS, required=False
        )
        lang = validate_language(language)

        result = self.engine.run_analysis(
            analysis_type="email",
            content=clean_content,
            subject=clean_subject,
            sender=clean_sender,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        fingerprint = compute_fingerprint(f"{clean_sender}\n{clean_subject}\n{clean_content}")
        return self._persist_and_enrich(result, fingerprint)

    def analyze_sms(
        self,
        content: str,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean_sms = sanitize_text(
            content, "SMS content", max_length=settings.MAX_SMS_CHARS, required=True
        )
        lang = validate_language(language)
        result = self.engine.run_analysis(
            analysis_type="sms",
            content=clean_sms,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        fingerprint = compute_fingerprint(clean_sms)
        return self._persist_and_enrich(result, fingerprint)

    def analyze_url(
        self,
        url: str,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean_url = validate_url_input(url, max_length=settings.MAX_URL_CHARS)
        lang = validate_language(language)
        result = self.engine.run_analysis(
            analysis_type="url",
            content=clean_url,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        masked_ref = mask_url_for_storage(clean_url)
        fingerprint = compute_fingerprint(masked_ref)
        return self._persist_and_enrich(result, fingerprint)

    def analyze_qr(
        self,
        image_bytes: bytes,
        filename: str | None = None,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)
        result = self.engine.run_qr_analysis(
            image_bytes=image_bytes,
            filename=filename,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        dest = result.get("qr_details", {}).get("defanged_destination", "")
        fingerprint = compute_fingerprint(f"qr:{dest}")
        return self._persist_and_enrich(result, fingerprint)

    def _persist_and_enrich(self, result: dict, fingerprint: str) -> dict:
        if self.db.get_store_history_enabled():
            categories = list(
                dict.fromkeys(r.get("category", "Signal") for r in result.get("reasons", []))
            )
            saved = self.db.save_analysis_summary(
                analysis_type=result["analysis_type"],
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                prediction=result.get("prediction", "Legitimate"),
                summary=result["summary"],
                indicator_count=len(result.get("reasons", [])),
                categories=categories,
                urls_count=len(result.get("urls_analyzed", [])),
                engine_mode=result["engine_mode"],
                content_fingerprint=fingerprint,
            )
            result["analysis_id"] = saved["id"]
            result["analyzed_at"] = saved["created_at"]
            result["stored_in_history"] = True
        else:
            result["analysis_id"] = None
            result["analyzed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            result["stored_in_history"] = False

        result["stored_raw_content"] = False
        return result

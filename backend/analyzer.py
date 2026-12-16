"""Analysis orchestration service connecting validation, AI detection, and SQLite."""

from __future__ import annotations

from ai.ai_detector import ThreatIntelligenceService
from backend.database import DatabaseManager
from config import settings
from security.validation import (
    compute_fingerprint,
    mask_url_for_storage,
    sanitize_text,
    validate_url_input,
)


class ThreatAnalyzerService:
    """Validates inputs, delegates threat scoring, and logs anonymized summaries."""

    def __init__(
        self,
        db: DatabaseManager | None = None,
        engine: ThreatIntelligenceService | None = None,
    ) -> None:
        self.db = db or DatabaseManager()
        self.engine = engine or ThreatIntelligenceService()

    def analyze_email(
        self, content: str, subject: str = "", sender: str = ""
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

        result = self.engine.run_analysis(
            analysis_type="email",
            content=clean_content,
            subject=clean_subject,
            sender=clean_sender,
        )
        fingerprint = compute_fingerprint(f"{clean_sender}\n{clean_subject}\n{clean_content}")
        return self._persist_and_enrich(result, fingerprint)

    def analyze_sms(self, content: str) -> dict:
        clean_sms = sanitize_text(
            content, "SMS content", max_length=settings.MAX_SMS_CHARS, required=True
        )
        result = self.engine.run_analysis(analysis_type="sms", content=clean_sms)
        fingerprint = compute_fingerprint(clean_sms)
        return self._persist_and_enrich(result, fingerprint)

    def analyze_url(self, url: str) -> dict:
        clean_url = validate_url_input(url, max_length=settings.MAX_URL_CHARS)
        result = self.engine.run_analysis(analysis_type="url", content=clean_url)
        # Mask query parameters even in the non-reversible fingerprint reference
        masked_ref = mask_url_for_storage(clean_url)
        fingerprint = compute_fingerprint(masked_ref)
        return self._persist_and_enrich(result, fingerprint)

    def _persist_and_enrich(self, result: dict, fingerprint: str) -> dict:
        categories = list(
            dict.fromkeys(r.get("category", "Signal") for r in result.get("reasons", []))
        )
        saved = self.db.save_analysis_summary(
            analysis_type=result["analysis_type"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            summary=result["summary"],
            indicator_count=len(result.get("reasons", [])),
            categories=categories,
            urls_count=len(result.get("urls_analyzed", [])),
            engine_mode=result["engine_mode"],
            content_fingerprint=fingerprint,
        )
        result["analysis_id"] = saved["id"]
        result["analyzed_at"] = saved["created_at"]
        result["stored_raw_content"] = False
        return result

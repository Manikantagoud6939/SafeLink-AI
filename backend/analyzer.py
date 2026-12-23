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

    def analyze_domain(
        self,
        url: str,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean_url = validate_url_input(url, max_length=settings.MAX_URL_CHARS)
        lang = validate_language(language)
        result = self.engine.run_analysis(
            analysis_type="domain",
            content=clean_url,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        masked_ref = mask_url_for_storage(clean_url)
        return self._persist_and_enrich(result, compute_fingerprint(f"dom:{masked_ref}"))

    def analyze_email_auth(
        self,
        raw_headers: str = "",
        sender: str = "",
        reply_to: str = "",
        language: str = "en",
    ) -> dict:
        clean_headers = sanitize_text(
            raw_headers, "Email headers", max_length=settings.MAX_HEADERS_CHARS, required=False
        )
        clean_sender = sanitize_text(
            sender, "Sender address", max_length=settings.MAX_SENDER_CHARS, required=False
        )
        clean_reply = sanitize_text(
            reply_to, "Reply-To address", max_length=settings.MAX_SENDER_CHARS, required=False
        )
        lang = validate_language(language)
        result = self.engine.run_email_auth_analysis(
            raw_headers=clean_headers,
            sender=clean_sender,
            reply_to=clean_reply,
            language=lang,
        )
        return self._persist_and_enrich(result, compute_fingerprint(f"hdr:{clean_sender}:{len(clean_headers)}"))

    def analyze_screenshot(
        self,
        image_bytes: bytes,
        filename: str | None = None,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)
        result = self.engine.run_screenshot_analysis(
            image_bytes=image_bytes,
            filename=filename,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        extracted = result.get("ocr_details", {}).get("extracted_text", "")
        return self._persist_and_enrich(result, compute_fingerprint(f"ocr:{extracted}"))

    def analyze_call_transcript(
        self,
        transcript: str,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean = sanitize_text(
            transcript, "Call transcript", max_length=settings.MAX_TRANSCRIPT_CHARS, required=True
        )
        lang = validate_language(language)
        result = self.engine.run_analysis(
            analysis_type="call",
            content=clean,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        return self._persist_and_enrich(result, compute_fingerprint(f"call:{clean}"))

    def analyze_upi(
        self,
        text: str = "",
        upi_id: str = "",
        amount: str = "",
        qr_payload: str = "",
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean_text = sanitize_text(text, "Payment message", max_length=settings.MAX_SMS_CHARS, required=False)
        clean_upi = sanitize_text(upi_id, "UPI ID", max_length=160, required=False)
        clean_amt = sanitize_text(amount, "Amount", max_length=32, required=False)
        clean_qr = sanitize_text(qr_payload, "UPI QR payload", max_length=1024, required=False)
        if not any([clean_text, clean_upi, clean_qr]):
            from security.validation import SafeLinkValidationError

            raise SafeLinkValidationError("Provide a payment message, UPI ID, or UPI QR payload to analyze.")
        lang = validate_language(language)
        result = self.engine.run_upi_analysis(
            text=clean_text,
            upi_id=clean_upi,
            amount=clean_amt,
            qr_payload=clean_qr,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        fp_src = f"upi:{clean_text}|{clean_upi}|{clean_qr}"
        return self._persist_and_enrich(result, compute_fingerprint(fp_src))

    def analyze_job_lottery(
        self,
        content: str,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        clean = sanitize_text(
            content, "Offer or prize message", max_length=settings.MAX_EMAIL_CHARS, required=True
        )
        lang = validate_language(language)
        result = self.engine.run_analysis(
            analysis_type="job_lottery",
            content=clean,
            language=lang,
            check_threat_intel=check_threat_intel,
        )
        return self._persist_and_enrich(result, compute_fingerprint(f"job:{clean}"))

    def _persist_and_enrich(self, result: dict, fingerprint: str) -> dict:
        if self.db.get_store_history_enabled():
            categories = list(
                dict.fromkeys(r.get("category", "Signal") for r in result.get("reasons", []))
            )
            saved = self.db.save_analysis_summary(
                analysis_type=result["analysis_type"],
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                severity_tier=result.get("severity_tier", ""),
                prediction=result.get("prediction", "Legitimate"),
                summary=result["summary"],
                indicator_count=len(result.get("reasons", [])),
                categories=categories,
                urls_count=len(result.get("urls_analyzed", [])),
                engine_mode=result["engine_mode"],
                content_fingerprint=fingerprint,
                analysis_source=result.get("analysis_source", "local_offline"),
            )
            result["analysis_id"] = saved["id"]
            result["scan_id"] = f"SL-{saved['id']}"
            result["analyzed_at"] = saved["created_at"]
            result["scan_timestamp"] = saved["created_at"]
            result["stored_in_history"] = True
        else:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            short_hash = fingerprint.split(":", 1)[-1].split(" ", 1)[0][:8].upper()
            result["analysis_id"] = None
            result["scan_id"] = f"SL-MEM-{short_hash}"
            result["analyzed_at"] = ts
            result["scan_timestamp"] = ts
            result["stored_in_history"] = False

        result["stored_raw_content"] = False
        result["privacy_note"] = "Raw message content and images are not stored in SQLite."
        return result

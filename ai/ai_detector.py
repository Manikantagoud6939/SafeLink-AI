"""Unified Threat Intelligence Engine combining ML, NLP, heuristics, domain intel, email auth, QR, OCR, and scam modules."""

from __future__ import annotations

from ai.domain_intelligence import analyze_domain_intelligence
from ai.email_auth import analyze_email_headers
from ai.phishing_detector import (
    detect_email_phishing,
    detect_sms_scam,
    extract_keyword_highlights,
)
from ai.qr_analyzer import decode_qr_from_bytes
from ai.scam_modules import (
    analyze_call_transcript,
    analyze_job_lottery,
    analyze_upi_payment,
    parse_upi_uri,
)
from ai.screenshot_analyzer import extract_text_from_screenshot, get_ocr_capabilities
from ai.threat_intel import ThreatIntelligenceClient
from ai.url_analyzer import analyze_url, extract_urls
from i18n.translations import (
    build_localized_summary,
    translate_category,
    translate_disclaimer,
    translate_prediction,
    translate_qr_warning,
    translate_recommendation,
    translate_risk_level,
    translate_severity_tier,
)
from integrations.microsoft_services import MicrosoftIntegrationManager
from ml.ml_classifier import PhishingMLClassifier
from security.validation import validate_language

_TOPIC_CANONICAL_MAP = {
    "domain spoofing": "brand_spoofing",
    "brand impersonation": "brand_spoofing",
    "domain intelligence": "domain_intel",
    "otp / credential theft": "credential_theft",
    "credential request": "credential_theft",
    "upi / payment fraud": "upi_payment_fraud",
    "header mismatch": "header_mismatch",
    "email authentication": "email_auth",
    "call impersonation": "call_impersonation",
    "job / lottery scam": "job_lottery",
}


def deduplicate_reasons(reasons: list[dict]) -> tuple[list[dict], int]:
    """Deduplicate overlapping signals so the same warning sign isn't double-counted.

    Returns `(deduped_reasons, removed_impact)` keeping the highest-impact reason per
    canonical topic key / normalized title.
    """
    seen_titles: dict[str, dict] = {}
    deduped: list[dict] = []
    removed_impact = 0

    for item in reasons:
        cat = str(item.get("category", "Signal")).strip().lower()
        title = str(item.get("title", "")).strip().lower()
        canonical_key = item.get("topic_key") or f"{_TOPIC_CANONICAL_MAP.get(cat, cat)}::{title}"
        impact = int(item.get("score_impact", 0) or 0)

        if canonical_key in seen_titles:
            existing = seen_titles[canonical_key]
            existing_impact = int(existing.get("score_impact", 0) or 0)
            if impact > existing_impact:
                removed_impact += existing_impact
                idx = deduped.index(existing)
                deduped[idx] = item
                seen_titles[canonical_key] = item
            else:
                removed_impact += impact
        else:
            seen_titles[canonical_key] = item
            deduped.append(item)

    return deduped, removed_impact


CLASSIFICATION_THRESHOLDS = {
    "VERIFIED SAFE": {"min": 0, "max": 30, "requires_trusted_or_complete_check": True},
    "UNVERIFIED": {"min": 0, "max": 30, "reason": "Insufficient intelligence or unverified domain/headers"},
    "SUSPICIOUS": {"min": 31, "max": 60},
    "HIGH RISK": {"min": 61, "max": 84},
    "CRITICAL": {"min": 85, "max": 100},
}


def map_canonical_classification(
    score: int,
    severity_tier: str,
) -> str:
    """Return canonical 5-tier classification guaranteed consistent with score and tier."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 85:
        return "CRITICAL"
    if clamped >= 61:
        return "HIGH RISK"
    if clamped >= 31:
        return "SUSPICIOUS"
    if severity_tier == "Unverified":
        return "UNVERIFIED"
    return "VERIFIED SAFE"


def build_primary_recommended_action(classification: str) -> str:
    """Return one concise, classification-aligned recommended action."""
    if classification == "CRITICAL":
        return "Do NOT interact, click links, or share OTPs/PINs. Isolate affected accounts/devices and report immediately."
    if classification == "HIGH RISK":
        return "Avoid clicking links, downloading attachments, or replying. Verify through an official channel instead."
    if classification == "SUSPICIOUS":
        return "Pause and verify the sender, domain, or payment details independently before taking any action."
    if classification == "UNVERIFIED":
        return "External reputation or authentication data is unavailable. Treat as unverified and confirm independently."
    return "No known suspicious indicators found, but no automated system guarantees absolute safety. Stay vigilant."


def classify_risk_score(score: int) -> str:
    """Classify numeric 0-100 score per spec: 0-30 Low, 31-60 Medium, 61-100 High."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 61:
        return "High Risk"
    if clamped >= 31:
        return "Medium Risk"
    return "Low Risk"


def classify_severity_tier(
    score: int,
    analysis_type: str = "",
    urls_analyzed: list[dict] | None = None,
) -> str:
    """Map 0-100 score to commercial severity tier; never unconditionally claim Safe for unknown URLs."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 85:
        return "Critical Risk"
    if clamped >= 61:
        return "High Risk"
    if clamped >= 31:
        return "Suspicious"
    if analysis_type in ("url", "domain", "qr") and urls_analyzed:
        if all(u.get("is_trusted_domain") for u in urls_analyzed):
            return "Safe"
        return "Unverified"
    if analysis_type in ("email_auth", "upi") and clamped == 0:
        return "Unverified"
    return "Safe"


def build_recommendations(
    analysis_type: str,
    risk_level: str,
    reasons: list[dict],
    urls_analyzed: list[dict],
) -> list[str]:
    """Generate tailored protective actions based on channel and triggered indicators."""
    recs: list[str] = []
    categories = {r.get("category", "") for r in reasons}

    if risk_level == "High Risk":
        recs.append("Do not click any links, download attachments, or reply to this message.")
    elif risk_level == "Medium Risk":
        recs.append("Treat this content with caution until verified through an independent official channel.")
    else:
        recs.append("Few or no risk indicators were found, but always stay alert for unexpected requests.")

    if analysis_type == "qr":
        recs.append("Do not scan or open unknown QR destinations in your browser; inspect the decoded URL first.")

    if analysis_type == "email_auth" or "Email Authentication" in categories or "Header Mismatch" in categories:
        recs.append("Verify email sender headers (SPF, DKIM, DMARC) in your mail client before trusting urgent requests.")

    if analysis_type == "upi" or "UPI / Payment Fraud" in categories:
        recs.append("Never enter your UPI PIN or share an OTP to receive money or a refund.")

    if analysis_type == "call" or "Call Impersonation" in categories:
        recs.append("Hang up immediately and call the official bank, police, or agency number independently.")

    if analysis_type == "job_lottery" or "Job / Lottery Scam" in categories:
        recs.append("Never pay registration, training, security-deposit, or lottery-release fees upfront.")

    if "OTP / Credential Theft" in categories or "Credential Request" in categories or "KYC / Banking Fraud" in categories:
        recs.append("Never share OTPs, passwords, PINs, or MFA approval prompts with anyone.")

    if "Brand Impersonation" in categories or "Sender Anomaly" in categories or "Header Mismatch" in categories:
        recs.append("Verify the sender independently using an official directory, phone number, or Microsoft Teams.")

    if urls_analyzed or analysis_type in ("url", "domain", "qr"):
        has_shortener = any(u.get("is_shortened") for u in urls_analyzed)
        if has_shortener:
            recs.append("Avoid blindly opening shortened URLs from unsolicited messages.")
        recs.append("Navigate directly by typing the official website address in your browser.")

    if "Financial / BEC Scam" in categories or "Payment / Delivery Smishing" in categories:
        recs.append("Confirm any invoice, wire transfer, gift card, or delivery fee request out-of-band before paying.")

    if risk_level in ("High Risk", "Medium Risk"):
        recs.append("Report suspicious messages to your IT security team or Microsoft Defender Report Phishing.")
        if analysis_type in ("upi", "call", "job_lottery", "sms", "screenshot"):
            recs.append("Report suspected cyber fraud on cybercrime.gov.in or helpline 1930 (India) or your local IT team.")

    return list(dict.fromkeys(recs))


class ThreatIntelligenceService:
    """Orchestrates ML classification, NLP/rules, domain intel, email auth, QR, OCR, and scam engines."""

    def __init__(
        self,
        ml_classifier: PhishingMLClassifier | None = None,
        threat_intel: ThreatIntelligenceClient | None = None,
    ) -> None:
        self.ml_classifier = ml_classifier or PhishingMLClassifier()
        self.threat_intel = threat_intel or ThreatIntelligenceClient()

    def get_engine_status(self) -> dict:
        intel_cfg = self.threat_intel.get_configuration_status()
        ms_status = MicrosoftIntegrationManager.get_status()
        ml_loaded = self.ml_classifier.is_loaded
        ocr_caps = get_ocr_capabilities()
        eval_report = self.ml_classifier.get_evaluation_report() if ml_loaded else {}
        model_name = (
            str(eval_report.get("model_name", "Calibrated Logistic Regression"))
            if ml_loaded
            else "Rule-Based Heuristic Engine"
        )
        model_version = (
            str(eval_report.get("trained_at_utc", "local"))
            if ml_loaded
            else "rules-v2"
        )
        intel_configured = (
            intel_cfg["google_safe_browsing_configured"] or intel_cfg["virustotal_configured"]
        )
        try:
            from backend.live_threat_feeds import live_threat_feeds

            feeds_live = bool(
                live_threat_feeds.get_cached()
                and live_threat_feeds.get_cached().get("live_feed_connected")
            )
        except Exception:
            feeds_live = False

        if ml_loaded:
            ai_status = "Ready"
        elif self.ml_classifier.load_error:
            ai_status = "Rule-Based"
        else:
            ai_status = "Rule-Based"

        intel_status = "Connected" if (intel_configured or feeds_live) else "Offline Lexical Mode"
        return {
            "engine_mode": "hybrid_ml_heuristic" if ml_loaded else "heuristic_fallback",
            "engine_label": (
                "Hybrid ML (Calibrated Logistic Regression) + Heuristic Engine"
                if ml_loaded
                else "Heuristic Fallback Engine (ML Model Unavailable)"
            ),
            "ai_engine_status": ai_status,
            "model_name": model_name,
            "model_version": model_version,
            "threat_intel_status": intel_status,
            "live_threat_feeds_connected": feeds_live,
            "is_ml_model": ml_loaded,
            "ml_model_loaded": ml_loaded,
            "fallback_active": not ml_loaded,
            "ocr_available": ocr_caps["available"],
            "ocr_engine": ocr_caps["active_engine"],
            "threat_intel_configured": intel_configured,
            "azure_ai_configured": any(
                s["id"] == "microsoft_azure" and s["configured"] for s in ms_status["services"]
            ),
            "azure_ai_active": False,
        }

    def run_analysis(
        self,
        analysis_type: str,
        content: str,
        subject: str = "",
        sender: str = "",
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)

        attachment_indicators: list[str] = []
        sender_mismatch = False
        detected_input_language = None
        extra_fields: dict = {}

        if analysis_type == "email":
            raw = detect_email_phishing(content, subject=subject, sender=sender)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            attachment_indicators = raw.get("attachment_indicators", [])
            sender_mismatch = bool(raw.get("sender_mismatch", False))
            detected_input_language = raw.get("detected_input_language")
            ml_text = "\n".join(p for p in [sender, subject, content] if p)
            candidate_urls = extract_urls(content)
            ml_channel = "email"
        elif analysis_type == "sms":
            raw = detect_sms_scam(content)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            detected_input_language = raw.get("detected_input_language")
            ml_text = content
            candidate_urls = extract_urls(content)
            ml_channel = "sms"
        elif analysis_type == "url":
            url_report = analyze_url(content)
            rule_score = url_report["risk_score"]
            reasons = list(url_report["signals"])
            urls_analyzed = [url_report]
            highlights = extract_keyword_highlights(content, urls_analyzed)
            ml_text = content
            candidate_urls = [content if "://" in content else f"http://{content}"]
            ml_channel = "url"
        elif analysis_type == "domain":
            dom_report = analyze_domain_intelligence(content)
            rule_score = dom_report["risk_score"]
            reasons = list(dom_report["signals"])
            urls_analyzed = [dom_report]
            highlights = extract_keyword_highlights(content, urls_analyzed)
            ml_text = content
            candidate_urls = [content if "://" in content else f"http://{content}"]
            ml_channel = "url"
            extra_fields["domain_intel"] = dom_report["domain_intel"]
        elif analysis_type == "call":
            raw = analyze_call_transcript(content)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            detected_input_language = raw.get("detected_input_language")
            ml_text = content
            candidate_urls = extract_urls(content)
            ml_channel = "sms"
            extra_fields["live_call_detection"] = False
            extra_fields["module_disclaimer"] = raw["disclaimer_extra"]
        elif analysis_type == "job_lottery":
            raw = analyze_job_lottery(content)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            detected_input_language = raw.get("detected_input_language")
            ml_text = content
            candidate_urls = extract_urls(content)
            ml_channel = "sms"
        else:
            raise ValueError(f"Unsupported analysis type: {analysis_type}")

        result = self._finalize_assessment(
            analysis_type=analysis_type,
            ml_channel=ml_channel,
            ml_text=ml_text,
            rule_score=rule_score,
            reasons=reasons,
            urls_analyzed=urls_analyzed,
            highlights=highlights,
            candidate_urls=candidate_urls,
            lang=lang,
            check_threat_intel=check_threat_intel,
            attachment_indicators=attachment_indicators,
            sender_mismatch=sender_mismatch,
            detected_input_language=detected_input_language,
        )
        result.update(extra_fields)
        return result

    def run_email_auth_analysis(
        self,
        raw_headers: str = "",
        sender: str = "",
        reply_to: str = "",
        language: str = "en",
    ) -> dict:
        lang = validate_language(language)
        auth_res = analyze_email_headers(
            raw_headers=raw_headers,
            sender_override=sender,
            reply_to_override=reply_to,
        )
        result = self._finalize_assessment(
            analysis_type="email_auth",
            ml_channel="email",
            ml_text=raw_headers or sender,
            rule_score=auth_res["risk_score"],
            reasons=list(auth_res["signals"]),
            urls_analyzed=[],
            highlights={"highlighted_keywords": [], "highlighted_urls": []},
            candidate_urls=[],
            lang=lang,
            check_threat_intel=False,
            use_ml=False,
            sender_mismatch=auth_res["sender_mismatch"],
        )
        result["email_auth_details"] = auth_res
        return result

    def run_upi_analysis(
        self,
        text: str = "",
        upi_id: str = "",
        amount: str = "",
        qr_payload: str = "",
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)
        raw = analyze_upi_payment(text=text, upi_id=upi_id, amount=amount, qr_payload=qr_payload)
        combined = " ".join(p for p in [text, upi_id, qr_payload] if p)
        result = self._finalize_assessment(
            analysis_type="upi",
            ml_channel="sms",
            ml_text=combined,
            rule_score=raw["risk_score"],
            reasons=list(raw["reasons"]),
            urls_analyzed=list(raw["urls_analyzed"]),
            highlights=raw["highlights"],
            candidate_urls=extract_urls(combined),
            lang=lang,
            check_threat_intel=check_threat_intel,
            use_ml=bool(text.strip()),
            detected_input_language=raw.get("detected_input_language"),
        )
        result["upi_details"] = raw["upi_details"]
        result["payment_initiated"] = False
        result["module_disclaimer"] = raw["disclaimer_extra"]
        return result

    def run_qr_analysis(
        self,
        image_bytes: bytes,
        filename: str | None = None,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)
        qr_decoded = decode_qr_from_bytes(image_bytes, filename=filename)
        payload = qr_decoded["raw_payload"]
        extracted_urls = qr_decoded["extracted_urls"]

        urls_analyzed = [analyze_domain_intelligence(u) for u in extracted_urls]
        reasons: list[dict] = []
        rule_score = 0
        upi_meta = None

        if urls_analyzed:
            worst_url = max(urls_analyzed, key=lambda u: u["risk_score"])
            rule_score = worst_url["risk_score"]
            reasons.extend(worst_url["signals"])
            ml_channel = "url"
            ml_text = extracted_urls[0]
        elif qr_decoded["payload_type"] == "upi_payment":
            upi_raw = analyze_upi_payment(qr_payload=payload)
            upi_meta = upi_raw["upi_details"] or parse_upi_uri(payload)
            rule_score = max(35, upi_raw["risk_score"])
            reasons.append(
                {
                    "category": "QR Code Destination",
                    "title": "UPI Payment Request QR Detected",
                    "description": "QR encodes a UPI payment URI; verify payee name and amount before approving any money transfer.",
                    "severity": "medium",
                    "score_impact": 35,
                }
            )
            reasons.extend(upi_raw["reasons"])
            ml_channel = "sms"
            ml_text = payload
        else:
            sms_raw = detect_sms_scam(payload)
            rule_score = sms_raw["risk_score"]
            reasons.extend(sms_raw["reasons"])
            ml_channel = "sms"
            ml_text = payload

        highlights = extract_keyword_highlights(payload, urls_analyzed)
        result = self._finalize_assessment(
            analysis_type="qr",
            ml_channel=ml_channel,
            ml_text=ml_text,
            rule_score=rule_score,
            reasons=reasons,
            urls_analyzed=urls_analyzed,
            highlights=highlights,
            candidate_urls=extracted_urls,
            lang=lang,
            check_threat_intel=check_threat_intel,
        )
        result["qr_details"] = {
            "payload_type": qr_decoded["payload_type"],
            "defanged_destination": qr_decoded["defanged_destination"],
            "image_dimensions": qr_decoded["image_dimensions"],
            "upi_details": upi_meta,
            "auto_opened": False,
            "payment_initiated": False,
            "safety_warning": translate_qr_warning(lang),
        }
        return result

    def run_screenshot_analysis(
        self,
        image_bytes: bytes,
        filename: str | None = None,
        language: str = "en",
        check_threat_intel: bool = True,
    ) -> dict:
        lang = validate_language(language)
        ocr = extract_text_from_screenshot(image_bytes, filename=filename)
        text = ocr["extracted_text"]
        embedded_qr = ocr.get("embedded_qr_payload", "")

        # Combine email/SMS, UPI, and job/lottery heuristics for screenshots (plus embedded QR if present)
        combined_text = "\n".join(p for p in [text, embedded_qr] if p)
        sms_raw = detect_sms_scam(combined_text)
        email_raw = detect_email_phishing(combined_text)
        upi_raw = analyze_upi_payment(
            text=text,
            qr_payload=embedded_qr if embedded_qr.lower().startswith("upi://") else "",
        )
        job_raw = analyze_job_lottery(combined_text)

        merged_reasons = (
            list(email_raw["reasons"])
            + list(sms_raw["reasons"])
            + list(upi_raw["reasons"])
            + list(job_raw["reasons"])
        )
        if embedded_qr:
            merged_reasons.append(
                {
                    "category": "QR Code Destination",
                    "title": "Embedded QR Code Detected Inside Screenshot",
                    "description": (
                        f"Screenshot contains a readable QR payload ({ocr.get('embedded_qr_defanged', '')}). "
                        "Do not scan or open embedded destinations without verifying."
                    ),
                    "severity": "medium",
                    "score_impact": 20,
                }
            )
        # Keep unique URL reports
        url_map: dict[str, dict] = {}
        for u in sms_raw["urls_analyzed"] + email_raw["urls_analyzed"] + upi_raw["urls_analyzed"]:
            key = u.get("defanged_url") or u.get("url") or str(id(u))
            if key not in url_map:
                url_map[key] = u
        urls_analyzed = list(url_map.values())

        best_rule_score = max(
            sms_raw["risk_score"],
            email_raw["risk_score"],
            upi_raw["risk_score"],
            job_raw["risk_score"],
            20 if embedded_qr else 0,
        )
        highlights = extract_keyword_highlights(combined_text, urls_analyzed)
        result = self._finalize_assessment(
            analysis_type="screenshot",
            ml_channel="sms",
            ml_text=combined_text,
            rule_score=best_rule_score,
            reasons=merged_reasons,
            urls_analyzed=urls_analyzed,
            highlights=highlights,
            candidate_urls=extract_urls(combined_text),
            lang=lang,
            check_threat_intel=check_threat_intel,
            detected_input_language=sms_raw.get("detected_input_language"),
        )
        result["ocr_details"] = {
            "ocr_engine": ocr["ocr_engine"],
            "char_count": ocr["char_count"],
            "image_dimensions": ocr["image_dimensions"],
            "extracted_text": text,
            "embedded_qr_detected": bool(embedded_qr),
            "embedded_qr_defanged": ocr.get("embedded_qr_defanged", ""),
            "stored_image": False,
        }
        if upi_raw.get("upi_details"):
            result["upi_details"] = upi_raw["upi_details"]
        return result

    def _finalize_assessment(
        self,
        analysis_type: str,
        ml_channel: str,
        ml_text: str,
        rule_score: int,
        reasons: list[dict],
        urls_analyzed: list[dict],
        highlights: dict,
        candidate_urls: list[str],
        lang: str,
        check_threat_intel: bool,
        use_ml: bool = True,
        attachment_indicators: list[str] | None = None,
        sender_mismatch: bool = False,
        detected_input_language: str | None = None,
    ) -> dict:
        deduped_reasons, removed_impact = deduplicate_reasons(reasons)
        adjusted_rule_score = max(0, min(100, int(rule_score) - min(removed_impact, max(0, int(rule_score) - 25))))
        if not deduped_reasons:
            adjusted_rule_score = 0

        if use_ml:
            ml_res = self.ml_classifier.predict(ml_text, channel=ml_channel)
        else:
            ml_res = {
                "ml_available": False,
                "fallback_active": False,
                "prediction": "Header Audit",
                "phishing_probability": None,
                "confidence": None,
                "top_features": [],
            }

        intel_res = self.threat_intel.check_urls(candidate_urls, allow_external=check_threat_intel)

        # Combine ML probability and deduplicated rule score transparently
        if use_ml and ml_res["ml_available"] and ml_res["phishing_probability"] is not None:
            ml_prob_score = round(ml_res["phishing_probability"] * 100.0)
            kw_total = sum(k["count"] for k in highlights.get("highlighted_keywords", []))
            if kw_total <= 1 and adjusted_rule_score <= 25 and not any(u["risk_score"] >= 31 for u in urls_analyzed):
                combined_score = min(30, round(0.65 * adjusted_rule_score + 0.35 * ml_prob_score))
            elif adjusted_rule_score >= 61:
                combined_score = max(adjusted_rule_score, round(0.65 * adjusted_rule_score + 0.35 * ml_prob_score))
            elif ml_res["phishing_probability"] >= 0.78 and adjusted_rule_score >= 15:
                combined_score = max(adjusted_rule_score, round(0.5 * adjusted_rule_score + 0.5 * ml_prob_score))
            elif analysis_type in ("call", "upi", "job_lottery") and adjusted_rule_score >= 30:
                combined_score = max(adjusted_rule_score, round(0.75 * adjusted_rule_score + 0.25 * ml_prob_score))
            else:
                combined_score = round(0.55 * adjusted_rule_score + 0.45 * ml_prob_score)

            top_feats = [f["feature"] for f in ml_res.get("top_features", [])[:3]]
            feat_note = f" Top signals: {', '.join(top_feats)}." if top_feats else ""
            ml_sev = (
                "high"
                if ml_res["phishing_probability"] >= 0.7
                else ("medium" if ml_res["phishing_probability"] >= 0.45 else "low")
            )
            deduped_reasons.insert(
                0,
                {
                    "category": "ML Classifier",
                    "title": f"ML Prediction: {ml_res['prediction']} ({ml_res['confidence']}% confidence)",
                    "description": (
                        f"Calibrated ML model estimated {round(ml_res['phishing_probability'] * 100, 1)}% phishing probability.{feat_note}"
                    ),
                    "severity": ml_sev,
                    "score_impact": round(ml_prob_score * 0.45),
                },
            )
            prediction = ml_res["prediction"]
            model_confidence = ml_res["confidence"]
            confidence_info = {
                "value": model_confidence,
                "unit": "percent",
                "calibrated": True,
                "type": "ml_calibrated_probability",
                "uncertainty_note": (
                    "Calibrated classifier confidence reflects probability for its predicted label "
                    "on English-heavy training data; treat novel or non-English phrasing cautiously."
                ),
            }
            detection_method = (
                "hybrid_ml_rules_live_ti"
                if intel_res.get("status") == "checked"
                else "hybrid_ml_nlp_rules"
            )
        else:
            combined_score = adjusted_rule_score
            if analysis_type == "email_auth":
                prediction = "Header Audit"
            else:
                prediction = (
                    "Phishing / Scam"
                    if combined_score >= 61
                    else ("Heuristic Fallback" if combined_score >= 31 else "Legitimate")
                )
            model_confidence = None
            confidence_info = {
                "value": None,
                "unit": "percent",
                "calibrated": False,
                "type": "rule_parser_only" if not use_ml else "heuristic_fallback_no_ml",
                "uncertainty_note": (
                    "No probabilistic confidence value is reported for deterministic header parsing or "
                    "rule-based fallback assessments."
                ),
            }
            detection_method = (
                "rfc5322_header_parser"
                if analysis_type == "email_auth"
                else ("rules_nlp_live_ti" if intel_res.get("status") == "checked" else "rules_nlp_offline")
            )

        # External Threat Intelligence boost if API keys configured and hit returned
        if intel_res.get("malicious_hits", 0) > 0:
            combined_score = max(combined_score, 85)
            for hit in intel_res["findings"]:
                deduped_reasons.append(
                    {
                        "category": "Threat Intelligence API",
                        "title": f"{hit['provider']} Match",
                        "description": f"Flagged by external feed: {hit['threat_type']}.",
                        "severity": "high",
                        "score_impact": 40,
                    }
                )

        analysis_source = "live_api" if intel_res.get("status") == "checked" else "local_offline"

        final_score = max(0, min(100, int(combined_score)))
        risk_level = classify_risk_score(final_score)
        severity_tier = classify_severity_tier(
            final_score,
            analysis_type=analysis_type,
            urls_analyzed=urls_analyzed,
        )
        raw_recs = build_recommendations(analysis_type, risk_level, deduped_reasons, urls_analyzed)

        localized_reasons = []
        for r in deduped_reasons:
            r_copy = dict(r)
            r_copy["category_label"] = translate_category(r.get("category", "Signal"), lang)
            localized_reasons.append(r_copy)

        localized_recs = [translate_recommendation(rec, lang) for rec in raw_recs]
        status_info = self.get_engine_status()
        canonical_classification = map_canonical_classification(final_score, severity_tier)
        primary_action = build_primary_recommended_action(canonical_classification)

        detection_mode_label = (
            "hybrid"
            if (use_ml and ml_res["ml_available"])
            else "rule-based"
        )
        limitations = [
            "No automated detection system can guarantee absolute safety or catch all zero-day phishing attacks.",
        ]
        if intel_res.get("status") != "checked":
            limitations.append(
                "External URL reputation APIs (Google Safe Browsing / VirusTotal) were not queried; offline lexical checks only."
            )
        if not ml_res["ml_available"]:
            limitations.append("Calibrated ML model was unavailable or skipped; deterministic rule-based checks only.")
        else:
            limitations.append(
                "ML benchmark uses a compact 208-sample synthetic/curated dataset (156 train / 52 test); evaluate on larger real-world feeds before production use."
            )
        if analysis_type in ("email_auth", "upi") and final_score == 0:
            limitations.append("Missing authentication headers or payment context are treated as UNVERIFIED, not safe.")

        suspicious_indicators = {
            "keywords": [k.get("keyword", "") for k in highlights.get("highlighted_keywords", [])],
            "urls": [u.get("defanged_url", "") for u in urls_analyzed if u.get("risk_score", 0) >= 31 or u.get("flags")],
        }

        return {
            "analysis_type": analysis_type,
            "scanner_type": analysis_type,
            "language": lang,
            "risk_score": final_score,
            "risk_level": risk_level,
            "risk_level_label": translate_risk_level(risk_level, lang),
            "severity_tier": severity_tier,
            "severity_tier_label": translate_severity_tier(severity_tier, lang),
            "risk_classification": canonical_classification,
            "classification_thresholds": CLASSIFICATION_THRESHOLDS,
            "prediction": prediction,
            "prediction_label": translate_prediction(prediction, lang),
            "model_confidence": model_confidence,
            "confidence_info": confidence_info,
            "detection_method": detection_method,
            "detection_mode_label": detection_mode_label,
            "analysis_source": analysis_source,
            "deduplicated_overlap_count": 1 if removed_impact > 0 else 0,
            "ml_phishing_probability": ml_res.get("phishing_probability"),
            "ml_available": ml_res["ml_available"],
            "fallback_active": ml_res["fallback_active"],
            "ml_top_features": ml_res.get("top_features", []),
            "summary": build_localized_summary(analysis_type, risk_level, prediction, len(localized_reasons), lang),
            "reasons": localized_reasons,
            "detection_reasons": localized_reasons,
            "evidence": localized_reasons,
            "suspicious_indicators": suspicious_indicators,
            "recommended_action": primary_action,
            "recommendations": localized_recs,
            "analysis_limitations": limitations,
            "urls_analyzed": urls_analyzed,
            "highlights": highlights,
            "attachment_indicators": attachment_indicators or [],
            "sender_mismatch": sender_mismatch,
            "detected_input_language": detected_input_language,
            "url_unverified": canonical_classification == "UNVERIFIED",
            "threat_intel": intel_res,
            "engine_mode": status_info["engine_mode"],
            "engine_label": status_info["engine_label"],
            "is_ml_model": status_info["is_ml_model"],
            "disclaimer": translate_disclaimer(lang),
        }

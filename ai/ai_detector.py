"""Unified Threat Intelligence Engine combining ML classification, heuristics, URL, QR, and i18n."""

from __future__ import annotations

from ai.phishing_detector import (
    detect_email_phishing,
    detect_sms_scam,
    extract_keyword_highlights,
)
from ai.qr_analyzer import decode_qr_from_bytes
from ai.threat_intel import ThreatIntelligenceClient
from ai.url_analyzer import analyze_url, extract_urls
from i18n.translations import (
    build_localized_summary,
    translate_category,
    translate_disclaimer,
    translate_prediction,
    translate_recommendation,
    translate_risk_level,
)
from integrations.microsoft_services import MicrosoftIntegrationManager
from ml.ml_classifier import PhishingMLClassifier
from security.validation import validate_language


def classify_risk_score(score: int) -> str:
    """Classify numeric 0-100 score per spec: 0-30 Low, 31-60 Medium, 61-100 High."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 61:
        return "High Risk"
    if clamped >= 31:
        return "Medium Risk"
    return "Low Risk"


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

    if "OTP / Credential Theft" in categories or "Credential Request" in categories or "KYC / Banking Fraud" in categories:
        recs.append("Never share OTPs, passwords, PINs, or MFA approval prompts with anyone.")

    if "Brand Impersonation" in categories or "Sender Anomaly" in categories or "Header Mismatch" in categories:
        recs.append("Verify the sender independently using an official directory, phone number, or Microsoft Teams.")

    if urls_analyzed or analysis_type in ("url", "qr"):
        has_shortener = any(u.get("is_shortened") for u in urls_analyzed)
        if has_shortener:
            recs.append("Avoid blindly opening shortened URLs from unsolicited messages.")
        recs.append("Navigate directly by typing the official website address in your browser.")

    if "Financial / BEC Scam" in categories or "Payment / Delivery Smishing" in categories:
        recs.append("Confirm any invoice, wire transfer, gift card, or delivery fee request out-of-band before paying.")

    if risk_level in ("High Risk", "Medium Risk"):
        recs.append("Report suspicious messages to your IT security team or Microsoft Defender Report Phishing.")

    return list(dict.fromkeys(recs))


class ThreatIntelligenceService:
    """Orchestrates ML classification, rule-based detection, URL/QR inspection, and threat intel."""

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
        return {
            "engine_mode": "hybrid_ml_heuristic" if ml_loaded else "heuristic_fallback",
            "engine_label": (
                "Hybrid ML (Calibrated Logistic Regression) + Heuristic Engine"
                if ml_loaded
                else "Heuristic Fallback Engine (ML Model Unavailable)"
            ),
            "is_ml_model": ml_loaded,
            "ml_model_loaded": ml_loaded,
            "fallback_active": not ml_loaded,
            "threat_intel_configured": (
                intel_cfg["google_safe_browsing_configured"] or intel_cfg["virustotal_configured"]
            ),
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

        if analysis_type == "email":
            raw = detect_email_phishing(content, subject=subject, sender=sender)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            ml_text = "\n".join(p for p in [sender, subject, content] if p)
            candidate_urls = extract_urls(content)
        elif analysis_type == "sms":
            raw = detect_sms_scam(content)
            rule_score = raw["risk_score"]
            reasons = list(raw["reasons"])
            urls_analyzed = list(raw["urls_analyzed"])
            highlights = raw["highlights"]
            ml_text = content
            candidate_urls = extract_urls(content)
        elif analysis_type == "url":
            url_report = analyze_url(content)
            rule_score = url_report["risk_score"]
            reasons = list(url_report["signals"])
            urls_analyzed = [url_report]
            highlights = extract_keyword_highlights(content, urls_analyzed)
            ml_text = content
            candidate_urls = [content if "://" in content else f"http://{content}"]
        else:
            raise ValueError(f"Unsupported analysis type: {analysis_type}")

        return self._finalize_assessment(
            analysis_type=analysis_type,
            ml_channel=analysis_type,
            ml_text=ml_text,
            rule_score=rule_score,
            reasons=reasons,
            urls_analyzed=urls_analyzed,
            highlights=highlights,
            candidate_urls=candidate_urls,
            lang=lang,
            check_threat_intel=check_threat_intel,
        )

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

        urls_analyzed = [analyze_url(u) for u in extracted_urls]
        reasons: list[dict] = []
        rule_score = 0

        if urls_analyzed:
            worst_url = max(urls_analyzed, key=lambda u: u["risk_score"])
            rule_score = worst_url["risk_score"]
            reasons.extend(worst_url["signals"])
            ml_channel = "url"
            ml_text = extracted_urls[0]
        elif qr_decoded["payload_type"] == "upi_payment":
            rule_score = 45
            reasons.append(
                {
                    "category": "QR Code Destination",
                    "title": "UPI Payment Request QR Detected",
                    "description": "QR encodes a payment request; verify merchant identity before approving any money transfer.",
                    "severity": "medium",
                    "score_impact": 45,
                }
            )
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
            "auto_opened": False,
            "safety_warning": (
                "Do NOT open this QR destination automatically. Inspect the defanged domain above first."
            ),
        }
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
    ) -> dict:
        ml_res = self.ml_classifier.predict(ml_text, channel=ml_channel)
        intel_res = self.threat_intel.check_urls(candidate_urls, allow_external=check_threat_intel)

        # Combine ML probability and rule score transparently
        if ml_res["ml_available"] and ml_res["phishing_probability"] is not None:
            ml_prob_score = round(ml_res["phishing_probability"] * 100.0)
            # Single-keyword guard: if rules capped at <= 25 with <= 1 keyword and no bad URL, prevent single word over-triggering
            kw_total = sum(k["count"] for k in highlights.get("highlighted_keywords", []))
            if kw_total <= 1 and rule_score <= 25 and not any(u["risk_score"] >= 31 for u in urls_analyzed):
                combined_score = min(30, round(0.65 * rule_score + 0.35 * ml_prob_score))
            elif rule_score >= 61:
                combined_score = max(rule_score, round(0.65 * rule_score + 0.35 * ml_prob_score))
            elif ml_res["phishing_probability"] >= 0.78 and rule_score >= 15:
                combined_score = max(rule_score, round(0.5 * rule_score + 0.5 * ml_prob_score))
            else:
                combined_score = round(0.55 * rule_score + 0.45 * ml_prob_score)

            top_feats = [f["feature"] for f in ml_res.get("top_features", [])[:3]]
            feat_note = f" Top signals: {', '.join(top_feats)}." if top_feats else ""
            ml_sev = (
                "high"
                if ml_res["phishing_probability"] >= 0.7
                else ("medium" if ml_res["phishing_probability"] >= 0.45 else "low")
            )
            reasons.insert(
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
        else:
            combined_score = rule_score
            prediction = "Phishing / Scam" if combined_score >= 61 else ("Heuristic Fallback" if combined_score >= 31 else "Legitimate")
            model_confidence = None

        # External Threat Intelligence boost if API keys configured and hit returned
        if intel_res.get("malicious_hits", 0) > 0:
            combined_score = max(combined_score, 85)
            for hit in intel_res["findings"]:
                reasons.append(
                    {
                        "category": "Threat Intelligence API",
                        "title": f"{hit['provider']} Match",
                        "description": f"Flagged by external feed: {hit['threat_type']}.",
                        "severity": "high",
                        "score_impact": 40,
                    }
                )

        final_score = max(0, min(100, int(combined_score)))
        risk_level = classify_risk_score(final_score)
        raw_recs = build_recommendations(analysis_type, risk_level, reasons, urls_analyzed)

        localized_reasons = []
        for r in reasons:
            r_copy = dict(r)
            r_copy["category_label"] = translate_category(r.get("category", "Signal"), lang)
            localized_reasons.append(r_copy)

        localized_recs = [translate_recommendation(rec, lang) for rec in raw_recs]
        status_info = self.get_engine_status()

        return {
            "analysis_type": analysis_type,
            "language": lang,
            "risk_score": final_score,
            "risk_level": risk_level,
            "risk_level_label": translate_risk_level(risk_level, lang),
            "prediction": prediction,
            "prediction_label": translate_prediction(prediction, lang),
            "model_confidence": model_confidence,
            "ml_phishing_probability": ml_res.get("phishing_probability"),
            "ml_available": ml_res["ml_available"],
            "fallback_active": ml_res["fallback_active"],
            "ml_top_features": ml_res.get("top_features", []),
            "summary": build_localized_summary(analysis_type, risk_level, prediction, len(reasons), lang),
            "reasons": localized_reasons,
            "recommendations": localized_recs,
            "urls_analyzed": urls_analyzed,
            "highlights": highlights,
            "threat_intel": intel_res,
            "engine_mode": status_info["engine_mode"],
            "engine_label": status_info["engine_label"],
            "is_ml_model": status_info["is_ml_model"],
            "disclaimer": translate_disclaimer(lang),
        }

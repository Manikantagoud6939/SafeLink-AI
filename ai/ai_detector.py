"""Modular AI Threat Intelligence Engine for SafeLink AI.

Architecture:
- LocalHeuristicEngine (Default): Explainable rule-based heuristics and weighted
  pattern analysis across text, sender metadata, and static URL features.
  Explicitly NOT a trained machine-learning model.
- AzureAIFoundryAdapter (Future Extension): Disabled by default unless explicitly
  enabled and configured via environment variables.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ai.phishing_detector import detect_email_phishing, detect_sms_scam
from ai.url_analyzer import analyze_url
from config import settings

PROTOTYPE_DISCLAIMER = (
    "Prototype estimate generated via local rule-based heuristics and weighted pattern analysis "
    "(not a trained machine-learning model or guaranteed security assessment)."
)


def classify_risk_score(score: int) -> str:
    """Classify numeric 0-100 score into Low, Medium, or High Risk."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 60:
        return "High Risk"
    if clamped >= 30:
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

    if "OTP / Credential Theft" in categories or "Credential Request" in categories:
        recs.append("Never share OTPs, passwords, PINs, or MFA approval prompts with anyone.")

    if "Brand Impersonation" in categories or "Sender Anomaly" in categories or "Header Mismatch" in categories:
        recs.append("Verify the sender independently using an official directory, phone number, or Microsoft Teams.")

    if urls_analyzed or analysis_type == "url":
        has_shortener = any(u.get("is_shortened") for u in urls_analyzed)
        if has_shortener:
            recs.append("Avoid blindly opening shortened URLs from unsolicited messages.")
        recs.append("Navigate directly by typing the official website address in your browser.")

    if "Financial / BEC Scam" in categories or "Payment / Delivery Smishing" in categories:
        recs.append("Confirm any invoice, wire transfer, gift card, or delivery fee request out-of-band before paying.")

    if risk_level in ("High Risk", "Medium Risk"):
        recs.append("Report suspicious messages to your IT security team or Microsoft Defender Report Phishing.")

    # Deduplicate preserving order
    return list(dict.fromkeys(recs))


def build_non_sensitive_summary(
    analysis_type: str,
    risk_level: str,
    reasons: list[dict],
    urls_analyzed: list[dict],
) -> str:
    """Create a privacy-safe summary containing zero raw private message content."""
    channel_name = analysis_type.upper()
    if not reasons:
        if urls_analyzed:
            domain = urls_analyzed[0].get("domain", "domain")
            return f"{channel_name} classified as {risk_level}; no heuristic threat signals found ({domain})."
        return f"{channel_name} classified as {risk_level}; no suspicious indicators detected."

    categories = list(dict.fromkeys(r.get("category", "Signal") for r in reasons))
    cat_preview = ", ".join(categories[:3])
    return (
        f"{channel_name} classified as {risk_level} with {len(reasons)} indicator(s): {cat_preview}."
    )


class BaseThreatEngine(ABC):
    """Abstract interface for SafeLink AI threat analysis providers."""

    engine_mode: str
    engine_label: str

    @abstractmethod
    def analyze(
        self,
        analysis_type: str,
        content: str,
        subject: str = "",
        sender: str = "",
    ) -> dict:
        """Analyze email, sms, or url input and return a structured assessment."""


class LocalHeuristicEngine(BaseThreatEngine):
    """Deterministic local heuristic and weighted pattern threat detection engine."""

    engine_mode = "local_heuristic"
    engine_label = "Local Heuristic & Pattern Engine (Rule-Based)"

    def analyze(
        self,
        analysis_type: str,
        content: str,
        subject: str = "",
        sender: str = "",
    ) -> dict:
        if analysis_type == "email":
            raw_result = detect_email_phishing(content, subject=subject, sender=sender)
            reasons = raw_result["reasons"]
            urls_analyzed = raw_result["urls_analyzed"]
            score = raw_result["risk_score"]
        elif analysis_type == "sms":
            raw_result = detect_sms_scam(content)
            reasons = raw_result["reasons"]
            urls_analyzed = raw_result["urls_analyzed"]
            score = raw_result["risk_score"]
        elif analysis_type == "url":
            url_report = analyze_url(content)
            score = url_report["risk_score"]
            reasons = url_report["signals"]
            urls_analyzed = [url_report]
        else:
            raise ValueError(f"Unsupported analysis type: {analysis_type}")

        risk_level = classify_risk_score(score)
        recommendations = build_recommendations(analysis_type, risk_level, reasons, urls_analyzed)
        summary = build_non_sensitive_summary(analysis_type, risk_level, reasons, urls_analyzed)

        return {
            "analysis_type": analysis_type,
            "risk_score": score,
            "risk_level": risk_level,
            "summary": summary,
            "reasons": reasons,
            "recommendations": recommendations,
            "urls_analyzed": urls_analyzed,
            "engine_mode": self.engine_mode,
            "engine_label": self.engine_label,
            "is_ml_model": False,
            "disclaimer": PROTOTYPE_DISCLAIMER,
        }


class AzureAIFoundryAdapter(BaseThreatEngine):
    """Placeholder adapter for future Azure AI Foundry semantic enrichment.

    Disabled by default. Never stores or exposes API keys, and never transmits
    user data externally unless AZURE_AI_ENABLED=true and valid settings exist.
    """

    engine_mode = "azure_ai_foundry"
    engine_label = "Azure AI Foundry Adapter (Optional Future Extension)"

    @staticmethod
    def is_configured() -> bool:
        return bool(
            settings.AZURE_AI_ENABLED
            and settings.AZURE_AI_ENDPOINT.strip()
            and settings.AZURE_AI_API_KEY.strip()
            and settings.AZURE_AI_DEPLOYMENT.strip()
        )

    def analyze(
        self,
        analysis_type: str,
        content: str,
        subject: str = "",
        sender: str = "",
    ) -> dict:
        # Always operate safely locally unless explicit future cloud call is implemented and enabled
        fallback = LocalHeuristicEngine()
        result = fallback.analyze(analysis_type, content, subject=subject, sender=sender)
        result["azure_ai_active"] = False
        return result


class ThreatIntelligenceService:
    """Routes analysis requests through the configured threat detection engine."""

    def __init__(self) -> None:
        self.local_engine = LocalHeuristicEngine()
        self.azure_adapter = AzureAIFoundryAdapter()

    def get_engine_status(self) -> dict:
        azure_ready = self.azure_adapter.is_configured()
        return {
            "engine_mode": self.local_engine.engine_mode,
            "engine_label": self.local_engine.engine_label,
            "is_ml_model": False,
            "azure_ai_configured": azure_ready,
            "azure_ai_active": False,
        }

    def run_analysis(
        self,
        analysis_type: str,
        content: str,
        subject: str = "",
        sender: str = "",
    ) -> dict:
        return self.local_engine.analyze(
            analysis_type=analysis_type,
            content=content,
            subject=subject,
            sender=sender,
        )

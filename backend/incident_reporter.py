"""Structured security incident report builder for SafeLink.

Safety Guarantee:
SafeLink generates a structured report and safe official reporting guidance ONLY.
It NEVER automatically contacts banks, police, cybercrime portals, or third parties.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from security.redaction import redact_sensitive_text


def build_incident_report(
    analysis_type: str,
    risk_score: int,
    severity_tier: str,
    summary: str,
    reasons: list[dict] | None = None,
    defanged_urls: list[str] | None = None,
    recommendations: list[str] | None = None,
    user_notes: str = "",
    analysis_id: int | None = None,
    detection_method: str = "hybrid_ml_nlp_rules",
    reporter_context: str = "Individual / Self-Service",
) -> dict:
    """Create a structured, non-automated cybersecurity incident report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    incident_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

    safe_notes = redact_sensitive_text(user_notes, max_length=1500)
    safe_indicators = []
    for r in (reasons or [])[:15]:
        safe_indicators.append(
            {
                "category": str(r.get("category", "Signal")),
                "title": redact_sensitive_text(str(r.get("title", "")), max_length=160),
                "severity": str(r.get("severity", "low")),
            }
        )

    safe_urls = [redact_sensitive_text(str(u), max_length=240) for u in (defanged_urls or [])[:15]]

    containment_steps = [
        "Do NOT click any links, scan embedded QR codes, or open attachments from the suspicious source.",
        "If an OTP, UPI PIN, or password was shared, immediately change passwords and notify your bank using its official number.",
        "Enable MFA / Passkeys on affected Microsoft 365, email, and financial accounts.",
        "Preserve screenshots and full email headers safely as evidence without forwarding active links.",
    ]

    official_channels = [
        {
            "name": "National Cyber Crime Reporting Portal (India)",
            "contact": "https://cybercrime.gov.in  |  Helpline: 1930",
            "when": "Financial fraud, UPI scams, fake police/digital-arrest calls, or phishing losses.",
        },
        {
            "name": "Your Bank / Card Issuer Official Fraud Desk",
            "contact": "Use the number printed on the back of your card or inside your official banking app.",
            "when": "Unauthorized debit, OTP/PIN disclosure, or suspicious collect request approved.",
        },
        {
            "name": "Organization IT / Microsoft 365 Security Team",
            "contact": "Use Outlook 'Report Phishing' or your internal SOC ticketing portal.",
            "when": "Work email phishing, impersonated executive/HR request, or suspicious SharePoint link.",
        },
    ]

    return {
        "incident_id": incident_id,
        "generated_at": now,
        "analysis_id": analysis_id,
        "channel": analysis_type,
        "risk_score": max(0, min(100, int(risk_score))),
        "severity_tier": severity_tier,
        "detection_method": detection_method,
        "reporter_context": reporter_context,
        "summary": redact_sensitive_text(summary, max_length=400),
        "indicators": safe_indicators,
        "defanged_urls": safe_urls,
        "recommendations": list(dict.fromkeys(recommendations or []))[:10],
        "containment_steps": containment_steps,
        "official_reporting_guidance": official_channels,
        "redacted_notes": safe_notes,
        "auto_submitted_to_authorities": False,
        "notice": (
            "SafeLink NEVER automatically contacts banks, police, or external agencies. "
            "Review and submit this report yourself through verified official channels if needed."
        ),
    }

"""Heuristic phishing, SMS scam, and suspicious keyword highlighting rules.

Combines explainable email/SMS threat indicators with exact character-span
keyword/URL highlighting and a single-keyword false-positive safeguard.
"""

from __future__ import annotations

import re
from ai.url_analyzer import (
    SUSPICIOUS_TLDS,
    TRUSTED_DOMAINS,
    analyze_url,
    extract_urls,
    get_registered_domain,
)

# Urgency & Coercion Phrases
_URGENCY_PATTERNS = [
    r"\burgent(?:ly)?\b",
    r"\bimmediately\b",
    r"\baction\s+required\b",
    r"\bfinal\s+(?:warning|notice|reminder)\b",
    r"\bwithin\s+\d+\s+(?:hour|hours|minute|minutes|min)\b",
    r"\bexpires?\s+(?:today|soon|in\s+\d+)\b",
    r"\baccount\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|locked|terminated|disabled|closed|deactivated|blocked)\b",
    r"\bfailure\s+to\s+comply\b",
    r"\bunusual\s+sign[- ]in\b",
    r"\bunauthorized\s+(?:login|access|activity)\b",
    r"\bprevent\s+(?:closure|suspension|lock)\b",
    r"\bतत्काल\b",
    r"\bఅత్యవసర\b",
]

# Credential & Sensitive Data Harvesting
_CREDENTIAL_PATTERNS = [
    r"\bverify\s+your\s+(?:password|account|identity|credentials|email)\b",
    r"\bconfirm\s+your\s+(?:password|credentials|pin|account|identity)\b",
    r"\breset\s+your\s+password\b",
    r"\bupdate\s+your\s+(?:password|payment|billing|card|bank)\b",
    r"\benter\s+your\s+(?:password|pin|otp|passcode|ssn|credit\s+card)\b",
    r"\blogin\s+(?:here|now|to\s+verify)\b",
    r"\bunlock\s+(?:your\s+)?account\b",
    r"\bre-?authenticate\b",
    r"\bmfa\s+(?:code|reset|verification)\b",
    r"\bmailbox\s+(?:quota|full|blocked|lock|deactivation)\b",
]

# Financial / BEC / Gift Card Lures
_BEC_SCAM_PATTERNS = [
    r"\bwire\s+transfer\b",
    r"\bplease\s+wire\b",
    r"\bgift\s+cards?\b",
    r"\bapple\s+(?:gift|card)\b",
    r"\bgoogle\s+play\s+card\b",
    r"\bupdated\s+bank\s+(?:account|details)\b",
    r"\bnew\s+vendor\s+bank\b",
    r"\bkeep\s+this\s+confidential\b",
    r"\bin\s+a\s+(?:board\s+)?meeting\s+and\s+cannot\s+take\s+calls\b",
    r"\burgent\s+invoice\b",
    r"\boverdue\s+(?:invoice|payment|balance)\b",
    r"\bprocess\s+(?:the\s+)?payment\s+today\b",
]

# Generic / Phishing Lure Style
_GENERIC_LURE_PATTERNS = [
    r"\bdear\s+(?:user|customer|member|valued\s+client|account\s+holder)\b",
    r"\bkindly\s+(?:click|verify|confirm|update)\b",
    r"\bclick\s+(?:here|the\s+link\s+below)\s+to\s+(?:verify|confirm|claim|unlock)\b",
]

# Brand Impersonation Keywords in Message Text
_BRAND_MENTION_RE = re.compile(
    r"\b(microsoft(?:\s+365)?|office\s*365|outlook|onedrive|sharepoint|entra|azure|"
    r"paypal|amazon|apple|netflix|bank|irs|usps|fedex|dhl|sbi|hdfc|icici|paytm)\b",
    re.IGNORECASE,
)

# SMS-specific Fraudulent Patterns
_SMS_OTP_THEFT_PATTERNS = [
    r"\breply\s+with\s+(?:your\s+)?(?:6-digit\s+|verification\s+|security\s+)?(?:otp|code|pin)\b",
    r"\bshare\s+(?:your\s+)?(?:otp|verification\s+code|pin|passcode)\b",
    r"\bsend\s+(?:us\s+|back\s+)?(?:the\s+)?(?:otp|verification\s+code|pin)\b",
    r"\bconfirm\s+(?:your\s+)?(?:otp|pin|passcode|debit\s+card\s+pin)\b",
    r"\benter\s+(?:your\s+)?(?:otp|pin|verification\s+code|passcode)\s+(?:at|here|below)\b",
    r"\bओटीपी\s+(?:साझा|दर्ज)\b",
    r"\bOTP\s+షేర్\b",
]

# Protective legitimate OTP disclaimer (reduces false positives on real bank OTP alerts)
_PROTECTIVE_OTP_RE = re.compile(
    r"\b(?:do\s+not|never|don't)\s+share\s+(?:this|your)?\s*(?:otp|code|pin)\b",
    re.IGNORECASE,
)

_SMS_OFFER_PRIZE_PATTERNS = [
    r"\b(?:won|winner|selected\s+for)\s+(?:a\s+)?(?:free|cash|prize|lottery|iphone|gift|reward|voucher)\b",
    r"\bclaim\s+your\s+(?:prize|reward|refund|rebate|gift|bonus|cash)\b",
    r"\bclaim\s+(?:now|cash\s+prize)\b",
    r"\btax\s+refund\b",
    r"\bunclaimed\s+(?:funds|prize|package|refund)\b",
    r"\bfree\s+(?:gift|reward|bonus|reward\s+points)\b",
]

_SMS_PAYMENT_DELIVERY_PATTERNS = [
    r"\bunpaid\s+(?:toll|fee|customs|postage|balance)\b",
    r"\b(?:package|parcel)\s+delivery\s+(?:failed|suspended|on\s+hold)\b",
    r"\b(?:customs|redelivery|shipping)\s+fee\b",
    r"\baddress\s+(?:incomplete|missing|invalid)\b",
    r"\bpay\s+(?:now|immediately|within)\b",
    r"\baccount\s+(?:is\s+)?(?:temporarily\s+)?(?:locked|blocked)\b",
    r"\bprevent\s+(?:closure|suspension)\b",
]

_SMS_KYC_BANKING_PATTERNS = [
    r"\bkyc\s+(?:update|warning|expired|pending|verification)\b",
    r"\b(?:update|complete)\s+(?:pan|aadhaar|kyc)\b",
    r"\bbank\s+verification\b",
    r"\baccount\s+(?:blocked|suspended|deactivated)\b",
    r"\breactivate\s+(?:your\s+)?(?:account|banking|card)\b",
    r"केवाईसी",
    r"కేవైసీ",
]

_FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "hotmail.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "mail.com",
    "yandex.com",
    "gmx.com",
}

_EMAIL_ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

# Suspicious keywords for UI highlighting (Requirement 5)
_HIGHLIGHT_KEYWORD_SPECS: list[tuple[str, str, str]] = [
    (r"\bURGENT\b", "URGENT", "Urgency"),
    (r"\bVERIFY\s+ACCOUNT\b", "VERIFY ACCOUNT", "Credential Request"),
    (r"\bCLICK\s+HERE\b", "CLICK HERE", "Call to Action"),
    (r"\bWIN\s+PRIZE\b|\bWON\s+A\b|\bWINNER\b", "WIN PRIZE", "Fake Offer"),
    (r"\bOTP\b|ओटीपी|ఓటీపీ", "OTP", "Credential / OTP"),
    (r"\bPASSWORD\b|\bPASSCODE\b", "PASSWORD", "Credential / Password"),
    (r"\bACCOUNT\s+BLOCKED\b|\bACCOUNT\s+SUSPENDED\b|\bACCOUNT\s+LOCKED\b", "ACCOUNT BLOCKED", "Account Threat"),
    (r"\bKYC\s+UPDATE\b|\bKYC\b|केवाईसी|కేవైసీ", "KYC UPDATE", "KYC Fraud"),
    (r"\bCLAIM\s+NOW\b", "CLAIM NOW", "Fake Offer"),
    (r"\bBANK\s+VERIFICATION\b", "BANK VERIFICATION", "Banking Scam"),
    (r"\bWIRE\s+TRANSFER\b|\bGIFT\s+CARDS?\b", "FINANCIAL LURE", "Financial Fraud"),
    (r"\bIMMEDIATELY\b|\bACTION\s+REQUIRED\b|\bFINAL\s+WARNING\b", "IMMEDIATE PRESSURE", "Urgency"),
]

_URL_SPAN_RE = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)(?:\[\.\]|[^\s<>\"'\[\]])+",
    re.IGNORECASE,
)


def extract_keyword_highlights(text: str, url_analyses: list[dict] | None = None) -> dict:
    """Locate suspicious keyword and URL character spans for safe UI highlighting."""
    if not text:
        return {"highlighted_keywords": [], "highlighted_urls": []}

    # Locate URL spans first so keywords inside URLs do not produce overlapping highlights
    url_map = {u.get("defanged_url"): u for u in (url_analyses or [])}
    url_spans: list[dict] = []
    for match in _URL_SPAN_RE.finditer(text):
        raw = match.group(0).rstrip(".,;:!?\"')")
        actual_end = match.start() + len(raw)
        normalized = re.sub(r"^hxxps://", "https://", raw, flags=re.IGNORECASE)
        normalized = re.sub(r"^hxxp://", "http://", normalized, flags=re.IGNORECASE).replace("[.]", ".")
        if normalized.lower().startswith("www."):
            normalized = "http://" + normalized
        analysis = analyze_url(normalized)
        matched_report = url_map.get(analysis["defanged_url"], analysis)
        url_spans.append(
            {
                "start": match.start(),
                "end": actual_end,
                "defanged_url": matched_report["defanged_url"],
                "risk_score": matched_report["risk_score"],
                "risk_level": matched_report["risk_level"],
                "flags": matched_report.get("flags", []),
            }
        )

    def _overlaps_url(start: int, end: int) -> bool:
        return any(start < u["end"] and end > u["start"] for u in url_spans)

    keyword_spans: list[dict] = []
    keyword_summary: dict[str, dict] = {}

    for pattern, label, category in _HIGHLIGHT_KEYWORD_SPECS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            start, end = match.start(), match.end()
            if _overlaps_url(start, end):
                continue
            matched_text = match.group(0)
            keyword_spans.append(
                {
                    "start": start,
                    "end": end,
                    "text": matched_text,
                    "label": label,
                    "category": category,
                }
            )
            if label not in keyword_summary:
                keyword_summary[label] = {
                    "keyword": label,
                    "category": category,
                    "count": 0,
                    "examples": [],
                }
            keyword_summary[label]["count"] += 1
            if matched_text not in keyword_summary[label]["examples"]:
                keyword_summary[label]["examples"].append(matched_text)

    # Sort and deduplicate overlapping keyword spans (keep longest)
    keyword_spans.sort(key=lambda s: (s["start"], -(s["end"] - s["start"])))
    non_overlapping_kw: list[dict] = []
    last_end = -1
    for span in keyword_spans:
        if span["start"] >= last_end:
            non_overlapping_kw.append(span)
            last_end = span["end"]

    return {
        "highlighted_keywords": list(keyword_summary.values()),
        "keyword_spans": non_overlapping_kw,
        "highlighted_urls": url_spans,
    }


def _count_pattern_hits(patterns: list[str], text: str) -> list[str]:
    hits: list[str] = []
    for pat in patterns:
        match = re.search(pat, text, re.IGNORECASE)
        if match:
            hits.append(match.group(0).strip())
    return hits


def _extract_inline_headers(content: str, explicit_sender: str, explicit_subject: str) -> tuple[str, str, str]:
    sender = explicit_sender
    subject = explicit_subject
    reply_to = ""

    for line in content.splitlines()[:15]:
        lower = line.lower()
        if not sender and lower.startswith("from:"):
            sender = line.split(":", 1)[1].strip()
        elif lower.startswith("reply-to:"):
            reply_to = line.split(":", 1)[1].strip()
        elif not subject and lower.startswith("subject:"):
            subject = line.split(":", 1)[1].strip()

    return sender, subject, reply_to


_ATTACHMENT_RISK_RE = re.compile(
    r"\b[A-Za-z0-9._-]{2,64}\.(?:exe|scr|bat|cmd|ps1|vbs|js|iso|img|lnk|hta|html?|docm|xlsm|pptm|zip|rar|7z)\b",
    re.IGNORECASE,
)


def detect_input_language(text: str) -> str:
    """Identify the primary script/language family written in the submitted message."""
    if not text:
        return "Unknown"
    has_hi = any("\u0900" <= ch <= "\u097f" for ch in text)
    has_te = any("\u0c00" <= ch <= "\u0c7f" for ch in text)
    has_en = any(("a" <= ch <= "z") or ("A" <= ch <= "Z") for ch in text)
    scripts = [
        lbl
        for flag, lbl in (
            (has_hi, "Hindi (Devanagari)"),
            (has_te, "Telugu"),
            (has_en, "English / Latin"),
        )
        if flag
    ]
    if len(scripts) > 1:
        return "Mixed (" + " + ".join(scripts) + ")"
    return scripts[0] if scripts else "Numeric / Symbols"


def _extract_domain_from_email(text: str) -> str:
    match = _EMAIL_ADDRESS_RE.search(text or "")
    return match.group(1).lower() if match else ""


def detect_email_phishing(content: str, subject: str = "", sender: str = "") -> dict:
    """Analyze email content, optional headers, and embedded URLs for phishing indicators."""
    resolved_sender, resolved_subject, reply_to = _extract_inline_headers(
        content, sender, subject
    )
    combined_text = "\n".join(p for p in [resolved_subject, content] if p)

    score = 0
    reasons: list[dict] = []

    def add_reason(category: str, title: str, description: str, severity: str, points: int) -> None:
        nonlocal score
        score += points
        reasons.append(
            {
                "category": category,
                "title": title,
                "description": description,
                "severity": severity,
                "score_impact": points,
            }
        )

    # 1. Sender & Brand Impersonation Checks
    sender_domain = _extract_domain_from_email(resolved_sender)
    reply_to_domain = _extract_domain_from_email(reply_to)
    header_brand_mentions = _BRAND_MENTION_RE.findall(f"{resolved_sender} {resolved_subject}")
    body_brand_mentions = _BRAND_MENTION_RE.findall(content[:600])
    unique_header_brands = sorted({b.strip() for b in header_brand_mentions})
    unique_brands = sorted({b.strip() for b in (header_brand_mentions + body_brand_mentions)})

    sender_flagged = False
    if sender_domain:
        reg_sender_domain = get_registered_domain(sender_domain)
        sender_tld = sender_domain.rsplit(".", 1)[-1] if "." in sender_domain else ""

        if sender_tld in SUSPICIOUS_TLDS:
            sender_flagged = True
            add_reason(
                "Sender Anomaly",
                f"Suspicious sender domain (.{sender_tld})",
                f"Sender domain '{sender_domain}' uses a high-abuse top-level domain (.{sender_tld}).",
                "high",
                26,
            )

        if unique_brands and reg_sender_domain not in TRUSTED_DOMAINS:
            if reg_sender_domain in _FREE_WEBMAIL_DOMAINS and unique_header_brands:
                sender_flagged = True
                add_reason(
                    "Brand Impersonation",
                    "Official brand claimed from free webmail address",
                    f"Message header references {unique_header_brands[0]} but originates from free webmail domain '{reg_sender_domain}'.",
                    "high",
                    28,
                )
            elif any(
                key in sender_domain
                for key in ("micros0ft", "microsft", "rnicrosoft", "0utlook", "verify", "security-alert", "support")
            ):
                sender_flagged = True
                add_reason(
                    "Brand Impersonation",
                    "Lookalike or deceptive sender domain",
                    f"Sender domain '{sender_domain}' appears crafted to impersonate official support.",
                    "high",
                    32,
                )

    if sender_domain and reply_to_domain and get_registered_domain(sender_domain) != get_registered_domain(reply_to_domain):
        sender_flagged = True
        add_reason(
            "Header Mismatch",
            "From and Reply-To domains do not match",
            f"Replies are routed to '{reply_to_domain}' instead of sender domain '{sender_domain}'.",
            "medium",
            22,
        )

    # 2. Urgency & Coercion
    urgency_hits = _count_pattern_hits(_URGENCY_PATTERNS, combined_text)
    if urgency_hits:
        pts = 14 if len(urgency_hits) == 1 else min(28, 14 + (len(urgency_hits) - 1) * 7)
        sev = "high" if len(urgency_hits) >= 2 else "medium"
        add_reason(
            "Urgency & Pressure",
            "Urgent or threatening language detected",
            f"Detected pressure cues ({', '.join(urgency_hits[:3])}) designed to rush a decision.",
            sev,
            pts,
        )

    # 3. Credential Harvesting Requests
    cred_hits = _count_pattern_hits(_CREDENTIAL_PATTERNS, combined_text)
    if cred_hits:
        pts = min(35, 24 + (len(cred_hits) - 1) * 6)
        add_reason(
            "Credential Request",
            "Suspicious credential or account verification request",
            f"Requests sensitive authentication actions ({', '.join(cred_hits[:3])}).",
            "high",
            pts,
        )

    # 4. BEC / Wire / Gift Card Scams
    bec_hits = _count_pattern_hits(_BEC_SCAM_PATTERNS, combined_text)
    if bec_hits:
        pts = min(40, 26 + (len(bec_hits) - 1) * 8)
        add_reason(
            "Financial / BEC Scam",
            "Business Email Compromise or payment fraud indicators",
            f"Detected high-risk financial request cues ({', '.join(bec_hits[:3])}).",
            "high",
            pts,
        )

    # 5. Generic Greeting / Phishing Style
    generic_hits = _count_pattern_hits(_GENERIC_LURE_PATTERNS, combined_text)
    if generic_hits:
        add_reason(
            "Social Engineering",
            "Generic greeting or click-bait call to action",
            f"Uses impersonal phishing phrasing ({', '.join(generic_hits[:2])}).",
            "low",
            8,
        )

    # 6. Embedded URL Inspection (Offline)
    urls = extract_urls(content)
    url_results = [analyze_url(u) for u in urls]
    max_url_score = 0
    if url_results:
        max_url = max(url_results, key=lambda item: item["risk_score"])
        max_url_score = max_url["risk_score"]

        if max_url_score >= 31:
            sev = "high" if max_url_score >= 61 else "medium"
            contrib = min(38, round(max_url_score * 0.5))
            add_reason(
                "Embedded URL Risk",
                f"Suspicious embedded link ({max_url['domain']})",
                f"Embedded URL scored {max_url_score}/100: {'; '.join(max_url['flags'][:3])}.",
                sev,
                contrib,
            )
        elif all(u["is_trusted_domain"] and u["uses_https"] for u in url_results) and not cred_hits and not bec_hits:
            if score > 0 and score <= 24:
                score = max(0, score - 6)

    # 7. Suspicious Attachment Filename / Macro / HTML Smuggling Cues
    attachment_hits = sorted(
        {m.group(0) for m in _ATTACHMENT_RISK_RE.finditer(combined_text)}
    )[:5]
    if attachment_hits:
        add_reason(
            "Attachment Risk",
            "Suspicious attachment extension referenced",
            f"Message references potentially risky attachment file types ({', '.join(attachment_hits)}); verify before opening.",
            "high",
            24,
        )

    # 8. Co-occurrence Risk Amplifier
    if urgency_hits and (cred_hits or max_url_score >= 45):
        add_reason(
            "Compound Threat Pattern",
            "Urgency combined with credential or risky link lure",
            "The combination of time pressure and verification/link prompts strongly matches phishing campaigns.",
            "high",
            14,
        )

    # Single-keyword safeguard: never classify purely on 1 isolated keyword without URL/sender/BEC/attachment context
    highlights = extract_keyword_highlights(combined_text, url_results)
    kw_count = sum(item["count"] for item in highlights["highlighted_keywords"])
    if (
        kw_count <= 1
        and not sender_flagged
        and not bec_hits
        and not attachment_hits
        and max_url_score < 31
        and score > 25
    ):
        score = 25

    final_score = max(0, min(100, score))
    return {
        "risk_score": final_score,
        "reasons": reasons,
        "urls_analyzed": url_results,
        "highlights": highlights,
        "attachment_indicators": attachment_hits,
        "sender_mismatch": sender_flagged,
        "detected_input_language": detect_input_language(combined_text),
    }


def detect_sms_scam(content: str) -> dict:
    """Analyze an SMS message for smishing, OTP theft, KYC scams, fake offers, and URLs."""
    score = 0
    reasons: list[dict] = []

    def add_reason(category: str, title: str, description: str, severity: str, points: int) -> None:
        nonlocal score
        score += points
        reasons.append(
            {
                "category": category,
                "title": title,
                "description": description,
                "severity": severity,
                "score_impact": points,
            }
        )

    has_protective_otp_notice = bool(_PROTECTIVE_OTP_RE.search(content))

    # 1. OTP / PIN / Password Theft
    otp_hits = _count_pattern_hits(_SMS_OTP_THEFT_PATTERNS, content)
    if otp_hits and not has_protective_otp_notice:
        add_reason(
            "OTP / Credential Theft",
            "Suspicious request to share OTP, PIN, or code",
            f"SMS asks you to share or enter sensitive codes ({', '.join(otp_hits[:2])}). Legitimate banks never ask for your OTP.",
            "high",
            36,
        )
    elif re.search(r"\b(?:otp|passcode|pin)\b", content, re.IGNORECASE) and not has_protective_otp_notice:
        if re.search(r"\b(?:verify|confirm|blocked|locked|click|http)\b", content, re.IGNORECASE):
            add_reason(
                "OTP / Credential Theft",
                "Sensitive OTP/PIN verification lure",
                "References OTP or PIN alongside account verification or lock language.",
                "medium",
                22,
            )

    # 2. KYC / Banking Fraud Indicators
    kyc_hits = _count_pattern_hits(_SMS_KYC_BANKING_PATTERNS, content)
    if kyc_hits:
        add_reason(
            "KYC / Banking Fraud",
            "Banking or KYC account-block threat",
            f"Detected KYC/banking threat language ({', '.join(kyc_hits[:3])}).",
            "high",
            28,
        )

    # 3. Fake Offers / Prizes / Tax Refunds
    offer_hits = _count_pattern_hits(_SMS_OFFER_PRIZE_PATTERNS, content)
    if offer_hits:
        add_reason(
            "Fake Offer / Prize",
            "Unsolicited prize, reward, or refund lure",
            f"Detected scam offer phrasing ({', '.join(offer_hits[:2])}).",
            "high",
            30,
        )

    # 4. Fraudulent Delivery / Toll / Payment Requests
    payment_hits = _count_pattern_hits(_SMS_PAYMENT_DELIVERY_PATTERNS, content)
    if payment_hits:
        pts = min(36, 24 + (len(payment_hits) - 1) * 6)
        add_reason(
            "Payment / Delivery Smishing",
            "Fake delivery fee, toll, or account-lock alert",
            f"Contains classic smishing triggers ({', '.join(payment_hits[:3])}).",
            "high",
            pts,
        )

    # 5. Urgency Cues
    urgency_hits = _count_pattern_hits(_URGENCY_PATTERNS, content)
    if urgency_hits:
        add_reason(
            "Urgency & Pressure",
            "Artificial time pressure in SMS",
            f"Detected urgency wording ({', '.join(urgency_hits[:2])}).",
            "medium",
            16,
        )

    # 6. Embedded URLs in SMS
    urls = extract_urls(content)
    url_results = [analyze_url(u) for u in urls]
    max_url_score = 0
    if url_results:
        max_url = max(url_results, key=lambda item: item["risk_score"])
        max_url_score = max_url["risk_score"]
        if max_url_score >= 25:
            sev = "high" if max_url_score >= 61 else "medium"
            pts = min(38, round(max_url_score * 0.6))
            add_reason(
                "Suspicious SMS Link",
                f"Risky or shortened link in SMS ({max_url['domain']})",
                f"Link scored {max_url_score}/100: {'; '.join(max_url['flags'][:3])}.",
                sev,
                pts,
            )

    # Single-keyword safeguard: prevent single isolated keyword without URL/compound cues from exceeding Low Risk
    highlights = extract_keyword_highlights(content, url_results)
    kw_count = sum(item["count"] for item in highlights["highlighted_keywords"])
    if (
        kw_count <= 1
        and len(reasons) <= 1
        and not otp_hits
        and max_url_score < 31
        and score > 25
    ):
        score = 25

    final_score = max(0, min(100, score))
    return {
        "risk_score": final_score,
        "reasons": reasons,
        "urls_analyzed": url_results,
        "highlights": highlights,
        "detected_input_language": detect_input_language(content),
    }

"""Sensitive-data redaction utilities for SafeLink logging, feedback, and reports."""

from __future__ import annotations

import re

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s\-()]{8,16}\d)(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
OTP_PIN_RE = re.compile(
    r"(?i)\b(otp|one[\s-]?time[\s-]?password|upi\s*pin|pin|passcode|cvv|verification\s*code)\b"
    r"([^\d\n]{0,20})(\d{3,8})\b"
)
UPI_VPA_RE = re.compile(r"\b([a-zA-Z0-9._-]{2,})@([a-zA-Z]{2,20})\b")

# Known common non-email UPI handle suffixes so we don't accidentally hide domains
_UPI_SUFFIXES = {
    "ybl",
    "oksbi",
    "okhdfcbank",
    "okicici",
    "okaxis",
    "paytm",
    "ibl",
    "axl",
    "upi",
    "apl",
    "fbl",
    "sbi",
    "icici",
    "hdfcbank",
    "kotak",
    "barodampay",
    "mahb",
    "unionbank",
    "idfcbank",
    "indus",
}


def redact_sensitive_text(text: str, max_length: int | None = None) -> str:
    """Mask likely PII/secrets (emails, UPI VPAs, OTP/PIN values, card numbers, phone numbers).

    Designed for safe feedback notes, logs, and default-redacted summaries.
    """
    if not text:
        return ""
    masked = str(text)

    # 1. Redact OTP / PIN / CVV digits immediately following trigger words
    def _mask_secret_num(match: re.Match[str]) -> str:
        label, sep, digits = match.group(1), match.group(2), match.group(3)
        return f"{label}{sep}{'*' * len(digits)}"

    masked = OTP_PIN_RE.sub(_mask_secret_num, masked)

    # 2. Redact card-like 13-19 digit sequences
    masked = CARD_RE.sub("[REDACTED-CARD]", masked)

    # 3. Redact email addresses (preserve domain for debugging context)
    masked = EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", masked)

    # 4. Redact UPI VPAs (preserve handle suffix)
    def _mask_upi(match: re.Match[str]) -> str:
        user, handle = match.group(1), match.group(2)
        if handle.lower() in _UPI_SUFFIXES:
            return f"{user[0]}***@{handle}"
        return match.group(0)

    masked = UPI_VPA_RE.sub(_mask_upi, masked)

    # 5. Redact phone-like numbers
    def _mask_phone(match: re.Match[str]) -> str:
        digits_only = re.sub(r"\D", "", match.group(0))
        if 10 <= len(digits_only) <= 13:
            return f"[REDACTED-PHONE-{digits_only[-2:]}]"
        return match.group(0)

    masked = PHONE_RE.sub(_mask_phone, masked)

    if max_length is not None and len(masked) > max_length:
        return masked[:max_length].rstrip() + "..."
    return masked

"""Email header & sender authentication parser (SPF / DKIM / DMARC).

Security & Honesty Guarantee:
Parses raw RFC 5322 email headers strictly offline using Python's stdlib
`email.parser.HeaderParser`. NEVER claims SPF/DKIM/DMARC authentication was
verified when headers are absent or lack authentication results.
"""

from __future__ import annotations

import re
from email.parser import HeaderParser
from email.utils import parseaddr


def _extract_domain(address: str) -> str:
    _, email_addr = parseaddr(address or "")
    email_addr = email_addr.strip().lower()
    if "@" not in email_addr:
        return ""
    return email_addr.split("@", 1)[1].strip("> ")


def _parse_auth_result(values: list[str], mechanism: str) -> dict:
    """Extract SPF/DKIM/DMARC verdict from Authentication-Results header(s)."""
    pattern = re.compile(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b", re.IGNORECASE)
    for raw in values:
        match = pattern.search(raw)
        if match:
            verdict = match.group(1).lower()
            return {"status": verdict, "evidence": raw.strip()[:260], "verified_from_header": True}
    return {"status": "missing", "evidence": "", "verified_from_header": False}


def _parse_received_spf(values: list[str]) -> dict:
    for raw in values:
        m = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", raw, flags=re.IGNORECASE)
        if m:
            return {"status": m.group(1).lower(), "evidence": raw.strip()[:260], "verified_from_header": True}
    return {"status": "missing", "evidence": "", "verified_from_header": False}


def analyze_email_headers(
    raw_headers: str = "",
    sender_override: str = "",
    reply_to_override: str = "",
) -> dict:
    """Analyze RFC 5322 headers for sender mismatch and SPF/DKIM/DMARC indicators."""
    cleaned_headers = (raw_headers or "").strip()

    if not cleaned_headers and not sender_override and not reply_to_override:
        return {
            "headers_provided": False,
            "authentication_verified": False,
            "overall_status": "unavailable",
            "risk_score": 0,
            "from_address": "",
            "from_domain": "",
            "reply_to_address": "",
            "reply_to_domain": "",
            "return_path_address": "",
            "return_path_domain": "",
            "sender_mismatch": False,
            "received_hops": 0,
            "spf": {"status": "missing", "evidence": "", "verified_from_header": False},
            "dkim": {"status": "missing", "evidence": "", "verified_from_header": False},
            "dmarc": {"status": "missing", "evidence": "", "verified_from_header": False},
            "signals": [
                {
                    "category": "Email Authentication",
                    "title": "Headers Not Provided — Authentication Unverified",
                    "description": (
                        "No raw email headers were supplied. SafeLink cannot verify SPF, DKIM, or DMARC "
                        "without mail-server authentication headers."
                    ),
                    "severity": "low",
                    "score_impact": 0,
                }
            ],
            "note": (
                "Header verification is offline-only and cannot contact DNS or mail servers. "
                "Authentication results are read strictly from supplied mail-server headers."
            ),
        }

    parser = HeaderParser()
    parsed = parser.parsestr(cleaned_headers) if cleaned_headers else parser.parsestr("")

    from_hdr = parsed.get("From", "") or sender_override
    reply_to_hdr = parsed.get("Reply-To", "") or reply_to_override
    return_path_hdr = parsed.get("Return-Path", "")
    auth_results_list = parsed.get_all("Authentication-Results", []) or []
    received_spf_list = parsed.get_all("Received-SPF", []) or []
    dkim_sig_list = parsed.get_all("DKIM-Signature", []) or []
    received_hops = len(parsed.get_all("Received", []) or [])

    from_name, from_email = parseaddr(from_hdr)
    _, reply_email = parseaddr(reply_to_hdr)
    _, return_email = parseaddr(return_path_hdr)

    from_domain = _extract_domain(from_hdr)
    reply_domain = _extract_domain(reply_to_hdr)
    return_domain = _extract_domain(return_path_hdr)

    spf = _parse_auth_result(auth_results_list, "spf")
    if spf["status"] == "missing" and received_spf_list:
        spf = _parse_received_spf(received_spf_list)

    dkim = _parse_auth_result(auth_results_list, "dkim")
    dmarc = _parse_auth_result(auth_results_list, "dmarc")

    signals: list[dict] = []
    score = 0
    sender_mismatch = False

    # Check Reply-To mismatch
    if from_domain and reply_domain and from_domain != reply_domain:
        sender_mismatch = True
        score += 28
        signals.append(
            {
                "category": "Header Mismatch",
                "title": f"Reply-To Domain Mismatch ({from_domain} vs {reply_domain})",
                "description": (
                    f"Replies are redirected to '{reply_domain}' instead of the sender domain '{from_domain}'."
                ),
                "severity": "high",
                "score_impact": 28,
            }
        )

    # Check Return-Path mismatch (exclude common bounce subdomains like bounce.example.com)
    if from_domain and return_domain and return_domain != from_domain and not return_domain.endswith("." + from_domain):
        sender_mismatch = True
        score += 20
        signals.append(
            {
                "category": "Header Mismatch",
                "title": f"Return-Path Mismatch ({from_domain} vs {return_domain})",
                "description": (
                    f"Envelope bounce address '{return_domain}' differs from header From domain '{from_domain}'."
                ),
                "severity": "medium",
                "score_impact": 20,
            }
        )

    # Check Display-Name spoofing (e.g. "Microsoft Security <random@gmail.com>")
    display_lower = (from_name or "").lower()
    if "@" in display_lower and from_email and from_email.lower() not in display_lower:
        sender_mismatch = True
        score += 26
        signals.append(
            {
                "category": "Sender Anomaly",
                "title": "Display Name Contains Different Email Address",
                "description": "The sender display name embeds an email address that does not match the actual From address.",
                "severity": "high",
                "score_impact": 26,
            }
        )

    # Check SPF / DKIM / DMARC
    any_verified = False
    for label, res, fail_impact, soft_impact in (
        ("SPF", spf, 24, 14),
        ("DKIM", dkim, 24, 12),
        ("DMARC", dmarc, 28, 16),
    ):
        st = res["status"]
        if st in ("pass", "fail", "softfail", "neutral", "none", "permerror", "temperror"):
            any_verified = True
        if st in ("fail", "permerror"):
            score += fail_impact
            signals.append(
                {
                    "category": "Email Authentication",
                    "title": f"{label} Check FAILED ({st})",
                    "description": f"Supplied authentication header indicates {label}={st}, suggesting possible sender spoofing.",
                    "severity": "high",
                    "score_impact": fail_impact,
                }
            )
        elif st in ("softfail", "none", "neutral"):
            score += soft_impact
            signals.append(
                {
                    "category": "Email Authentication",
                    "title": f"{label} Check Weak/Unverified ({st})",
                    "description": f"Supplied header reports {label}={st}; sender authorization is not strongly confirmed.",
                    "severity": "medium",
                    "score_impact": soft_impact,
                }
            )
        elif st == "missing":
            signals.append(
                {
                    "category": "Email Authentication",
                    "title": f"{label} Header Missing (Not Verified)",
                    "description": f"No {label} verdict was found in the provided headers. Cannot claim {label} passed.",
                    "severity": "low",
                    "score_impact": 0,
                }
            )

    if dkim["status"] == "missing" and dkim_sig_list:
        signals.append(
            {
                "category": "Email Authentication",
                "title": "DKIM-Signature Present (Signature Not Cryptographically Verified Offline)",
                "description": (
                    "A DKIM-Signature header exists, but without Authentication-Results or live DNS keys "
                    "SafeLink cannot verify the cryptographic signature offline."
                ),
                "severity": "low",
                "score_impact": 0,
            }
        )

    if not any_verified:
        overall_status = "unverified"
    elif any(x["status"] in ("fail", "permerror") for x in (spf, dkim, dmarc)):
        overall_status = "failed"
    elif sender_mismatch or any(x["status"] in ("softfail", "none", "neutral") for x in (spf, dkim, dmarc)):
        overall_status = "warning"
    else:
        overall_status = "passed_from_headers"

    return {
        "headers_provided": bool(cleaned_headers),
        "authentication_verified": any_verified,
        "overall_status": overall_status,
        "risk_score": min(100, score),
        "from_address": from_email,
        "from_domain": from_domain,
        "reply_to_address": reply_email,
        "reply_to_domain": reply_domain,
        "return_path_address": return_email,
        "return_path_domain": return_domain,
        "sender_mismatch": sender_mismatch,
        "received_hops": received_hops,
        "has_dkim_signature": bool(dkim_sig_list),
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "signals": signals,
        "note": (
            "Parsed strictly offline from pasted headers. Authentication verdicts reflect what the "
            "receiving mail server recorded in Authentication-Results / Received-SPF headers; "
            "missing headers are NEVER treated as passing."
        ),
    }

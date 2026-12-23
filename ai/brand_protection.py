"""Configurable Brand Impersonation & Lookalike Domain Protection Module for SafeLink AI 3.0.

Security Guarantee:
- 100% offline lexical & Unicode analysis — NEVER performs DNS lookups or fetches URLs.
- Always states clearly that lexical similarity alone does NOT prove fraud.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ai.url_analyzer import (
    TRUSTED_DOMAINS,
    _levenshtein,
    _normalize_homoglyphs,
    get_registered_domain,
)
from security.validation import SafeLinkValidationError, defang_url

# Configurable brand reference catalog (official domains & recognizable names).
BRAND_CATALOG: list[dict] = [
    {"id": "microsoft", "name": "Microsoft / M365", "category": "Cloud & Productivity", "tokens": ["microsoft", "microsoftonline", "office365", "outlook", "onedrive", "sharepoint", "azure"], "official_domains": ["microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com", "onedrive.com", "sharepoint.com", "azure.com"]},
    {"id": "google", "name": "Google / Gmail", "category": "Cloud & Email", "tokens": ["google", "gmail", "gdrive"], "official_domains": ["google.com", "gmail.com", "youtube.com"]},
    {"id": "apple", "name": "Apple / iCloud", "category": "Technology", "tokens": ["apple", "icloud"], "official_domains": ["apple.com", "icloud.com"]},
    {"id": "amazon", "name": "Amazon", "category": "E-Commerce", "tokens": ["amazon"], "official_domains": ["amazon.com", "amazon.in"]},
    {"id": "paypal", "name": "PayPal", "category": "Payments", "tokens": ["paypal"], "official_domains": ["paypal.com"]},
    {"id": "sbi", "name": "State Bank of India (SBI)", "category": "Banking (India)", "tokens": ["onlinesbi", "sbicard", "sbi"], "official_domains": ["sbi.co.in", "onlinesbi.sbi", "sbicard.com"]},
    {"id": "hdfc", "name": "HDFC Bank", "category": "Banking (India)", "tokens": ["hdfcbank", "hdfc"], "official_domains": ["hdfcbank.com"]},
    {"id": "icici", "name": "ICICI Bank", "category": "Banking (India)", "tokens": ["icicibank", "icici"], "official_domains": ["icicibank.com"]},
    {"id": "axis", "name": "Axis Bank", "category": "Banking (India)", "tokens": ["axisbank"], "official_domains": ["axisbank.com"]},
    {"id": "paytm", "name": "Paytm", "category": "UPI & Payments", "tokens": ["paytm"], "official_domains": ["paytm.com"]},
    {"id": "phonepe", "name": "PhonePe", "category": "UPI & Payments", "tokens": ["phonepe"], "official_domains": ["phonepe.com"]},
    {"id": "npci", "name": "NPCI / BHIM", "category": "UPI Infrastructure", "tokens": ["npci", "bhimupi"], "official_domains": ["npci.org.in"]},
    {"id": "flipkart", "name": "Flipkart", "category": "E-Commerce", "tokens": ["flipkart"], "official_domains": ["flipkart.com"]},
    {"id": "indiapost", "name": "India Post", "category": "Postal / Courier", "tokens": ["indiapost"], "official_domains": ["indiapost.gov.in"]},
    {"id": "fedex", "name": "FedEx / DHL / USPS", "category": "Logistics", "tokens": ["fedex", "usps", "dhl"], "official_domains": ["fedex.com", "usps.com", "dhl.com"]},
    {"id": "netflix", "name": "Netflix", "category": "Streaming", "tokens": ["netflix"], "official_domains": ["netflix.com"]},
    {"id": "whatsapp", "name": "WhatsApp / Telegram", "category": "Messaging", "tokens": ["whatsapp", "telegram"], "official_domains": ["whatsapp.com", "telegram.org"]},
    {"id": "github", "name": "GitHub", "category": "Developer", "tokens": ["github"], "official_domains": ["github.com"]},
    {"id": "linkedin", "name": "LinkedIn", "category": "Professional", "tokens": ["linkedin"], "official_domains": ["linkedin.com"]},
    {"id": "dropbox", "name": "Dropbox", "category": "Cloud Storage", "tokens": ["dropbox"], "official_domains": ["dropbox.com"]},
]

_SUBSTITUTION_MAP = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
}

_ALL_OFFICIAL_DOMAINS: set[str] = set(TRUSTED_DOMAINS)
for _b in BRAND_CATALOG:
    _ALL_OFFICIAL_DOMAINS.update(_b["official_domains"])


def get_brand_catalog() -> list[dict]:
    """Return a safe copy of the configurable brand reference catalog."""
    return [
        {
            "id": b["id"],
            "name": b["name"],
            "category": b["category"],
            "official_domains": list(b["official_domains"]),
        }
        for b in BRAND_CATALOG
    ]


def _detect_substitutions(raw_label: str) -> list[str]:
    findings: list[str] = []
    if re.search(r"rn", raw_label):
        findings.append("'rn' digraph (visually resembles 'm')")
    if re.search(r"vv", raw_label):
        findings.append("'vv' digraph (visually resembles 'w')")
    for ch, repl in _SUBSTITUTION_MAP.items():
        if ch in raw_label:
            findings.append(f"'{ch}' substituted for '{repl}'")
    return findings


def _detect_homograph_scripts(hostname: str) -> dict:
    has_punycode = "xn--" in hostname
    non_ascii = sorted({ch for ch in hostname if ord(ch) > 127})
    has_cyrillic = any(0x0400 <= ord(ch) <= 0x04FF for ch in non_ascii)
    has_greek = any(0x0370 <= ord(ch) <= 0x03FF for ch in non_ascii)
    mixed_script = bool(non_ascii) and any("a" <= ch <= "z" for ch in hostname)
    warning = None
    if has_punycode:
        warning = "Punycode (xn--) detected. Internationalized labels may visually mimic Latin characters."
    elif mixed_script and (has_cyrillic or has_greek):
        warning = "Mixed Latin and Cyrillic/Greek characters detected — classic IDN homograph risk."
    elif non_ascii:
        warning = "Non-ASCII Unicode characters present in domain name; verify exact spelling manually."
    return {
        "has_punycode": has_punycode,
        "has_non_ascii": bool(non_ascii),
        "mixed_script": mixed_script,
        "has_cyrillic": has_cyrillic,
        "has_greek": has_greek,
        "warning": warning,
    }


def analyze_brand_impersonation(input_value: str, custom_brands: list[str] | None = None) -> dict:
    """Analyze a URL or domain offline for brand similarity, spoofing & homograph indicators."""
    raw = (input_value or "").strip()
    if not raw:
        raise SafeLinkValidationError("Provide a URL or domain name to inspect for brand impersonation.")
    if any(ord(ch) < 32 for ch in raw):
        raise SafeLinkValidationError("Domain or URL contains invalid control characters.")

    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").strip(".").lower()
    if not hostname:
        raise SafeLinkValidationError("Could not extract a valid hostname from the input.")

    registered_domain = get_registered_domain(hostname)
    sld = registered_domain.split(".")[0] if registered_domain else hostname
    subdomains = (
        hostname[: -(len(registered_domain) + 1)]
        if registered_domain and hostname.endswith("." + registered_domain)
        else ""
    )

    normalized_sld = _normalize_homoglyphs(sld)
    compact_sld = re.sub(r"[^a-z0-9]", "", normalized_sld)
    normalized_sub = _normalize_homoglyphs(subdomains)
    homograph = _detect_homograph_scripts(hostname)
    substitutions = _detect_substitutions(sld)

    catalog = list(BRAND_CATALOG)
    if custom_brands:
        for cb in custom_brands[:10]:
            tok = re.sub(r"[^a-z0-9]", "", str(cb).lower())
            if len(tok) >= 3:
                catalog.append(
                    {
                        "id": f"custom-{tok}",
                        "name": f"Custom: {cb.strip()[:40]}",
                        "category": "User-Configured Brand",
                        "tokens": [tok],
                        "official_domains": [],
                    }
                )

    is_official = registered_domain in _ALL_OFFICIAL_DOMAINS
    matches: list[dict] = []

    for brand in catalog:
        if registered_domain in brand["official_domains"]:
            continue

        best_brand_match: dict | None = None
        for token in brand["tokens"]:
            max_len = max(len(compact_sld), len(token), 1)
            dist = _levenshtein(compact_sld, token)
            similarity = round(max(0.0, (1.0 - (dist / max_len))) * 100.0, 1)

            match_type = None
            location = "registered_domain"
            score = 0

            if compact_sld == token and not is_official:
                match_type = "homoglyph_or_tld_clone"
                similarity = 100.0
                score = 86 if (homograph["has_non_ascii"] or homograph["has_punycode"] or substitutions) else 76
            elif subdomains and re.search(rf"(^|[.\-_]){re.escape(token)}([.\-_]|$)", normalized_sub):
                match_type = "suspicious_subdomain"
                similarity = max(similarity, 85.0)
                location = "subdomain"
                score = 72
            elif len(token) >= 4 and 1 <= dist <= (2 if len(token) >= 7 else 1):
                match_type = "typosquat_similarity"
                score = 74 if dist == 1 else 60
            elif len(token) >= 4 and token in compact_sld and len(compact_sld) > len(token):
                match_type = "combosquat_keyword"
                similarity = max(similarity, round((len(token) / len(compact_sld)) * 100.0, 1))
                score = 62
            elif len(token) == 3 and re.search(rf"(^|[^a-z0-9]){re.escape(token)}([^a-z0-9]|$)", normalized_sld) and not is_official:
                match_type = "embedded_short_token"
                similarity = max(similarity, 70.0)
                score = 52

            if match_type:
                cand = {
                    "brand_id": brand["id"],
                    "brand_name": brand["name"],
                    "category": brand["category"],
                    "matched_token": token,
                    "official_domains": list(brand["official_domains"]),
                    "match_type": match_type,
                    "location": location,
                    "edit_distance": dist,
                    "similarity_percent": similarity,
                    "match_score": score,
                }
                if best_brand_match is None or cand["match_score"] > best_brand_match["match_score"]:
                    best_brand_match = cand

        if best_brand_match:
            matches.append(best_brand_match)

    matches.sort(key=lambda m: (m["match_score"], m["similarity_percent"]), reverse=True)
    top = matches[0] if matches else None

    risk_score = 0
    if is_official and not homograph["has_non_ascii"] and not homograph["has_punycode"]:
        risk_score = 0
        assessment = "Matches Known Official Domain"
    elif top:
        risk_score = top["match_score"]
        if homograph["mixed_script"] or homograph["has_punycode"]:
            risk_score = min(100, risk_score + 12)
        if substitutions:
            risk_score = min(100, risk_score + 8)
        if top["location"] == "subdomain" and len(subdomains.split(".")) >= 2:
            risk_score = min(100, risk_score + 8)
        assessment = "Potential Brand Impersonation Detected" if risk_score >= 61 else "Possible Brand Similarity Notice"
    elif homograph["mixed_script"] or homograph["has_punycode"]:
        risk_score = 58
        assessment = "Homograph / Punycode Warning (No Catalog Brand Match)"
    else:
        risk_score = 0
        assessment = "No Configured Brand Similarity Found"

    explanation_parts: list[str] = []
    if is_official:
        explanation_parts.append(
            f"'{registered_domain}' matches an official reference domain in SafeLink's configured catalog."
        )
    elif top:
        explanation_parts.append(
            f"'{hostname}' shows {top['similarity_percent']}% lexical similarity to '{top['matched_token']}' "
            f"({top['brand_name']}) via {top['match_type'].replace('_', ' ')} in the {top['location'].replace('_', ' ')}."
        )
        if top["official_domains"]:
            explanation_parts.append(
                f"Known official domain(s) for reference: {', '.join(top['official_domains'][:3])}."
            )
    else:
        explanation_parts.append(
            f"No strong lexical similarity to the {len(catalog)} configured brand entries was detected for '{registered_domain}'."
        )

    if homograph["warning"]:
        explanation_parts.append(homograph["warning"])
    if substitutions and not is_official:
        explanation_parts.append(
            "Character substitutions spotted in domain label: " + "; ".join(substitutions[:4]) + "."
        )

    disclaimer = (
        "Important: Lexical similarity, alternate TLDs, or shared words do NOT by themselves prove fraud. "
        "Verify legitimate ownership independently via official bookmarks or published contact channels. "
        "SafeLink performed zero DNS or HTTP requests."
    )

    return {
        "analysis_type": "brand_protection",
        "defanged_input": defang_url(candidate),
        "hostname": hostname,
        "registered_domain": registered_domain,
        "sld": sld,
        "normalized_sld": normalized_sld,
        "subdomain": subdomains,
        "is_official_domain": is_official,
        "risk_score": risk_score,
        "assessment": assessment,
        "matches": matches[:5],
        "substitutions": substitutions,
        "homograph": homograph,
        "catalog_size": len(catalog),
        "explanation": " ".join(explanation_parts),
        "disclaimer": disclaimer,
        "dns_lookup_performed": False,
        "http_request_performed": False,
    }

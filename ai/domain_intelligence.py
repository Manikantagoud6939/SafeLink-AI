"""Offline Domain Intelligence module for SafeLink.

Wraps static lexical URL inspection with Shannon entropy, digit-swap checks,
expanded banking/UPI brand lookalike matching, and static redirect-parameter
chain inspection (NEVER sends HTTP requests or resolves DNS).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qs, unquote, urlparse

from ai.url_analyzer import (
    BRAND_KEYWORDS,
    LOOKALIKE_TARGETS,
    SHORTENER_DOMAINS,
    TRUSTED_DOMAINS,
    _levenshtein,
    _normalize_homoglyphs,
    analyze_url,
    get_registered_domain,
)

EXTENDED_BRAND_TARGETS = tuple(
    dict.fromkeys(
        list(LOOKALIKE_TARGETS)
        + list(BRAND_KEYWORDS)
        + [
            "sbi",
            "onlinesbi",
            "hdfc",
            "hdfcbank",
            "icici",
            "icicibank",
            "axisbank",
            "kotak",
            "paytm",
            "phonepe",
            "gpay",
            "googlepay",
            "npci",
            "bhim",
            "razorpay",
            "indiapost",
            "flipkart",
            "whatsapp",
            "telegram",
            "instagram",
            "facebook",
            "linkedin",
            "dropbox",
        ]
    )
)

TRUSTED_INDIAN_AND_GLOBAL = set(TRUSTED_DOMAINS) | {
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "paytm.com",
    "phonepe.com",
    "npci.org.in",
    "indiapost.gov.in",
    "cybercrime.gov.in",
    "gov.in",
    "nic.in",
    "flipkart.com",
    "whatsapp.com",
}

REDIRECT_PARAM_KEYS = {
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "target",
    "dest",
    "destination",
    "goto",
    "return",
    "returnurl",
    "continue",
    "r",
    "u",
}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) to spot algorithmically generated domains."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = float(len(text))
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _find_lookalike_match(sld: str, registered_domain: str) -> dict | None:
    if registered_domain in TRUSTED_INDIAN_AND_GLOBAL:
        return None
    normalized = _normalize_homoglyphs(sld.lower())
    compact = re.sub(r"[^a-z0-9]", "", normalized)
    best: dict | None = None

    for target in EXTENDED_BRAND_TARGETS:
        if len(target) < 4:
            # Avoid false positives on 3-char strings like 'irs'/'sbi' unless exact token match
            if re.search(rf"(^|[^a-z0-9]){re.escape(target)}([^a-z0-9]|$)", normalized) and registered_domain not in TRUSTED_INDIAN_AND_GLOBAL:
                return {
                    "target_brand": target,
                    "match_type": "embedded_brand_token",
                    "edit_distance": 0,
                }
            continue

        if compact == target and registered_domain not in TRUSTED_INDIAN_AND_GLOBAL:
            return {
                "target_brand": target,
                "match_type": "homoglyph_or_tld_clone",
                "edit_distance": 0,
            }

        dist = _levenshtein(compact, target)
        if 1 <= dist <= (2 if len(target) >= 7 else 1):
            candidate = {
                "target_brand": target,
                "match_type": "typosquat_levenshtein",
                "edit_distance": dist,
            }
            if best is None or dist < best["edit_distance"]:
                best = candidate
        elif target in compact and len(compact) > len(target):
            if best is None:
                best = {
                    "target_brand": target,
                    "match_type": "combosquat_substring",
                    "edit_distance": len(compact) - len(target),
                }
    return best


def _extract_static_redirect_chain(url: str) -> list[dict]:
    """Inspect redirect query parameters statically without making any HTTP call."""
    candidate = url if "://" in url else f"http://{url}"
    chain: list[dict] = []
    seen: set[str] = set()
    current = candidate

    for depth in range(1, 5):
        parsed = urlparse(current)
        qs = parse_qs(parsed.query, keep_blank_values=False)
        found_next = None
        found_param = None
        for key, vals in qs.items():
            if key.lower() in REDIRECT_PARAM_KEYS and vals:
                raw_val = unquote(vals[0]).strip()
                if re.match(r"^https?://", raw_val, flags=re.IGNORECASE):
                    found_next = raw_val
                    found_param = key
                    break
        if not found_next or found_next in seen:
            break
        seen.add(found_next)
        next_parsed = urlparse(found_next)
        chain.append(
            {
                "depth": depth,
                "param": found_param,
                "target_host": (next_parsed.hostname or "").lower(),
                "uses_https": next_parsed.scheme.lower() == "https",
                "target_analysis_score": analyze_url(found_next)["risk_score"],
            }
        )
        current = found_next
    return chain


def analyze_domain_intelligence(url: str) -> dict:
    """Return enriched offline domain intelligence alongside static URL signals."""
    base = analyze_url(url)
    candidate = url if "://" in url else f"http://{url}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").strip(".").lower()
    registered_domain = base.get("registered_domain") or get_registered_domain(hostname)
    sld = registered_domain.split(".")[0] if registered_domain else hostname

    entropy = shannon_entropy(sld)
    hyphen_count = hostname.count("-")
    digit_count = sum(1 for ch in hostname if ch.isdigit())
    subdomain_depth = max(0, len([p for p in hostname.split(".") if p]) - len(registered_domain.split(".")))
    is_shortener = registered_domain in SHORTENER_DOMAINS or bool(base.get("is_shortened"))
    is_trusted = registered_domain in TRUSTED_INDIAN_AND_GLOBAL

    lookalike = _find_lookalike_match(sld, registered_domain)
    redirect_chain = _extract_static_redirect_chain(candidate)

    extra_signals: list[dict] = []
    extra_score = 0

    if lookalike and not any(s.get("category") == "Domain Spoofing" for s in base.get("signals", [])):
        if lookalike["match_type"] == "homoglyph_or_tld_clone":
            impact = 38
            title = f"Lookalike Clone of '{lookalike['target_brand']}'"
            desc = (
                f"Domain '{registered_domain}' mimics '{lookalike['target_brand']}' using an alternate TLD "
                f"or character substitution."
            )
        elif lookalike["match_type"] == "typosquat_levenshtein":
            impact = 34
            title = f"Possible Typosquat of '{lookalike['target_brand']}'"
            desc = (
                f"Registered label '{sld}' is edit-distance {lookalike['edit_distance']} from "
                f"known brand '{lookalike['target_brand']}'."
            )
        else:
            impact = 26
            title = f"Brand Keyword Impersonation ('{lookalike['target_brand']}')"
            desc = (
                f"Unofficial domain '{registered_domain}' embeds '{lookalike['target_brand']}' "
                f"to imply affiliation."
            )
        extra_signals.append(
            {
                "category": "Domain Intelligence",
                "title": title,
                "description": desc,
                "severity": "high" if impact >= 30 else "medium",
                "score_impact": impact,
            }
        )
        extra_score += impact

    if entropy >= 3.7 and len(sld) >= 12 and not is_trusted:
        extra_signals.append(
            {
                "category": "Domain Intelligence",
                "title": f"High Domain Label Entropy ({entropy} bits/char)",
                "description": "Long high-entropy domain names often indicate auto-generated phishing infrastructure.",
                "severity": "medium",
                "score_impact": 18,
            }
        )
        extra_score += 18

    if redirect_chain:
        worst_target = max(hop["target_analysis_score"] for hop in redirect_chain)
        impact = 25 if worst_target >= 40 else 14
        extra_signals.append(
            {
                "category": "Redirect Parameter",
                "title": f"Static Redirect Chain Detected ({len(redirect_chain)} hop(s))",
                "description": (
                    "URL embeds nested destination parameter(s) ("
                    + ", ".join(h["target_host"] or "unknown" for h in redirect_chain)
                    + "). SafeLink did NOT follow these redirects."
                ),
                "severity": "high" if worst_target >= 61 else "medium",
                "score_impact": impact,
            }
        )
        extra_score += impact

    combined_signals = list(base.get("signals", [])) + extra_signals
    combined_score = min(100, int(base.get("risk_score", 0)) + extra_score)

    enriched = dict(base)
    enriched["risk_score"] = combined_score
    enriched["signals"] = combined_signals
    enriched["is_trusted_domain"] = is_trusted
    enriched["is_shortened"] = is_shortener
    enriched["domain_intel"] = {
        "hostname": hostname,
        "registered_domain": registered_domain,
        "sld": sld,
        "shannon_entropy": entropy,
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "subdomain_depth": subdomain_depth,
        "is_shortener": is_shortener,
        "is_known_official_domain": is_trusted,
        "lookalike_match": lookalike,
        "static_redirect_chain": redirect_chain,
        "active_http_redirect_check": False,
        "dns_lookup_performed": False,
        "domain_age_note": "Domain age/WHOIS requires a configured external lookup API; not guessed offline.",
    }
    return enriched

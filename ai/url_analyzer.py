"""Static lexical URL extraction and phishing risk analyzer.

Security Guarantee:
This module NEVER resolves DNS, opens sockets, fetches HTTP resources,
or executes submitted URLs. All inspection is 100% offline and lexical.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

from security.validation import defang_url

# Regex to extract http(s)://, hxxp(s)://, or www. links from text safely (including [.] defanging)
_URL_EXTRACT_RE = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)(?:\[\.\]|[^\s<>\"'\[\]])+",
    re.IGNORECASE,
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "cutt.ly",
    "s.id",
    "tiny.cc",
    "lnkd.in",
    "cli.re",
    "soo.gd",
}

OFFICIAL_SHORTENERS = {"aka.ms"}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "icu",
    "buzz",
    "work",
    "support",
    "cam",
    "loan",
    "zip",
    "mov",
    "rest",
    "monster",
    "quest",
    "cfd",
    "sbs",
}

TRUSTED_DOMAINS = {
    "microsoft.com",
    "office.com",
    "live.com",
    "outlook.com",
    "microsoftonline.com",
    "azure.com",
    "sharepoint.com",
    "onedrive.com",
    "teams.microsoft.com",
    "github.com",
    "google.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "linkedin.com",
    "wikipedia.org",
}

BRAND_KEYWORDS = [
    "microsoft",
    "microsoftonline",
    "office365",
    "outlook",
    "onedrive",
    "sharepoint",
    "azure",
    "paypal",
    "apple",
    "icloud",
    "amazon",
    "google",
    "gmail",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "netflix",
    "usps",
    "fedex",
    "dhl",
    "irs",
]

LOOKALIKE_TARGETS = [
    "microsoft",
    "outlook",
    "office",
    "onedrive",
    "paypal",
    "google",
    "apple",
    "amazon",
    "netflix",
]

CREDENTIAL_PATH_TOKENS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "password",
    "passcode",
    "reset",
    "mfa",
    "2fa",
    "oauth",
    "unlock",
    "suspend",
    "billing",
    "confirm",
    "webmail",
    "auth",
)

DANGEROUS_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".iso",
    ".lnk",
    ".hta",
    ".ps1",
    ".apk",
)

_SECOND_LEVEL_PUBLIC_SUFFIXES = {"co.uk", "org.uk", "com.au", "co.in", "com.br"}


def extract_urls(text: str, max_urls: int = 25) -> list[str]:
    """Extract unique candidate URLs from an email or SMS message."""
    if not text:
        return []

    found: list[str] = []
    seen: set[str] = set()

    for match in _URL_EXTRACT_RE.finditer(text):
        raw = match.group(0).rstrip(".,;:!?\"')")
        # Refang hxxp(s) or [.] for lexical parsing only (never fetched)
        normalized = re.sub(r"^hxxps://", "https://", raw, flags=re.IGNORECASE)
        normalized = re.sub(r"^hxxp://", "http://", normalized, flags=re.IGNORECASE)
        normalized = normalized.replace("[.]", ".")
        if normalized.lower().startswith("www."):
            normalized = "http://" + normalized
        if normalized not in seen:
            seen.add(normalized)
            found.append(normalized)
        if len(found) >= max_urls:
            break

    return found


def get_registered_domain(hostname: str) -> str:
    """Extract approximate registrable domain (e.g., sub.example.com -> example.com)."""
    host = hostname.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _SECOND_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _decode_idna_and_confusables(hostname: str) -> str:
    """Decode Punycode IDN labels and fold common Unicode/Cyrillic homoglyphs to ASCII."""
    decoded = hostname
    if "xn--" in hostname:
        try:
            decoded = hostname.encode("ascii").decode("idna")
        except UnicodeError:
            decoded = hostname

    # Strip combining diacritical marks (e.g. o-umlaut -> o)
    decomposed = unicodedata.normalize("NFKD", decoded)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))

    # Map common Cyrillic/Greek lookalikes to Latin equivalents
    confusables = str.maketrans(
        {
            "\u0430": "a",  # Cyrillic а
            "\u0435": "e",  # Cyrillic е
            "\u043e": "o",  # Cyrillic о
            "\u0440": "p",  # Cyrillic р
            "\u0441": "c",  # Cyrillic с
            "\u0443": "y",  # Cyrillic у
            "\u0445": "x",  # Cyrillic х
            "\u0456": "i",  # Cyrillic і
            "\u0455": "s",  # Cyrillic ѕ
            "\u03bf": "o",  # Greek omicron
            "\u03b1": "a",  # Greek alpha
            "\u03b5": "e",  # Greek epsilon
        }
    )
    return stripped.lower().translate(confusables)


def _normalize_homoglyphs(text: str) -> str:
    """Normalize common visual character substitutions used in typosquatting."""
    normalized = _decode_idna_and_confusables(text)
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    table = str.maketrans(
        {
            "0": "o",
            "1": "i",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "@": "a",
            "$": "s",
        }
    )
    return normalized.translate(table)


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _is_trusted_host(hostname: str, registered_domain: str) -> bool:
    """Return True only when the registered domain itself belongs to a trusted domain."""
    host = hostname.lower()
    return registered_domain in TRUSTED_DOMAINS or host in TRUSTED_DOMAINS


def _detect_brand_impersonation(hostname: str, registered_domain: str) -> tuple[bool, str]:
    """Detect brand names in subdomains or typosquatted domains not owned by the brand."""
    if _is_trusted_host(hostname, registered_domain):
        return False, ""

    host_lower = hostname.lower()
    reg_label = registered_domain.split(".")[0]
    norm_host = _normalize_homoglyphs(host_lower)
    norm_reg = _normalize_homoglyphs(reg_label)

    # Check direct brand keyword or homoglyph match inside untrusted host
    for brand in BRAND_KEYWORDS:
        if brand in host_lower or brand in norm_host:
            return (
                True,
                f"References '{brand}' while hosted on unrelated domain '{registered_domain}'",
            )

    # Check small edit distance typosquatting on main domain label
    for target in LOOKALIKE_TARGETS:
        if len(reg_label) >= 5 and _levenshtein(norm_reg, target) <= 2 and norm_reg != target:
            return (
                True,
                f"Domain label '{reg_label}' closely resembles '{target}' (possible typosquatting)",
            )

    return False, ""


def analyze_url(raw_url: str) -> dict:
    """Perform static lexical threat analysis on a single URL."""
    cleaned = raw_url.strip()
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))
    parse_target = cleaned if has_explicit_scheme else f"http://{cleaned}"
    malformed_url_reason: str | None = None
    try:
        parsed = urlparse(parse_target)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower().strip(".")
    except ValueError as exc:
        malformed_url_reason = str(exc)
        parsed = urlparse("http://invalid-url.invalid/")
        scheme = "https" if cleaned.lower().startswith("https://") else "http"
        hostname = ""
    registered_domain = get_registered_domain(hostname) if hostname else ""
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    score = 0
    flags: list[str] = []
    signals: list[dict] = []

    def add_signal(category: str, title: str, description: str, severity: str, points: int) -> None:
        nonlocal score
        score += points
        flags.append(title)
        signals.append(
            {
                "category": category,
                "title": title,
                "description": description,
                "severity": severity,
                "score_impact": points,
            }
        )

    # 1. HTTPS usage
    uses_https = has_explicit_scheme and scheme == "https"
    if has_explicit_scheme and scheme == "http":
        add_signal(
            "Transport Security",
            "Insecure HTTP protocol (no HTTPS)",
            "The link uses unencrypted http:// instead of https://, which is frequently seen on temporary phishing pages.",
            "medium",
            15,
        )
    elif not has_explicit_scheme:
        add_signal(
            "Transport Security",
            "Missing explicit HTTPS scheme",
            "No explicit https:// scheme was provided; destination encryption cannot be assumed.",
            "low",
            5,
        )

    # 2. Userinfo '@' trick
    if "@" in parsed.netloc:
        add_signal(
            "URL Obfuscation",
            "Misleading '@' authority separator",
            "Contains '@' before the host, a classic trick to disguise the real destination server.",
            "high",
            35,
        )

    # 3. IP-based host
    is_ip_host = False
    if hostname:
        try:
            ipaddress.ip_address(hostname)
            is_ip_host = True
        except ValueError:
            # Also catch decimal or hex encoded IP hosts like 0x7f000001
            if re.fullmatch(r"(?:\d+|0x[0-9a-f]+)", hostname, re.IGNORECASE):
                is_ip_host = True

    if is_ip_host:
        add_signal(
            "Domain Reputation",
            "Direct IP address host",
            "Uses a raw IP address instead of a registered domain name to evade domain checks.",
            "high",
            35,
        )

    # 4. Punycode / Non-ASCII IDN homograph
    has_non_ascii = any(ord(ch) > 127 for ch in hostname)
    if "xn--" in hostname or has_non_ascii:
        add_signal(
            "Domain Spoofing",
            "Punycode / Internationalized Domain Name",
            "Uses 'xn--' Punycode or non-ASCII characters that can visually mimic legitimate Latin characters.",
            "high",
            36,
        )

    # 5. Shortened URLs
    is_shortened = False
    if registered_domain in SHORTENER_DOMAINS or hostname in SHORTENER_DOMAINS:
        is_shortened = True
        add_signal(
            "Obfuscated Destination",
            f"URL shortener detected ({registered_domain})",
            "Shortened links conceal the true destination domain until clicked, increasing phishing risk.",
            "medium",
            32,
        )
    elif registered_domain in OFFICIAL_SHORTENERS:
        is_shortened = True
        add_signal(
            "Obfuscated Destination",
            f"Microsoft shortener detected ({registered_domain})",
            "aka.ms is an official Microsoft shortener, but verify message context before opening.",
            "low",
            5,
        )

    # 6. Trusted domain check vs Brand impersonation
    trusted = _is_trusted_host(hostname, registered_domain) and "@" not in parsed.netloc and not is_ip_host
    impersonated, imp_detail = _detect_brand_impersonation(hostname, registered_domain)
    if impersonated:
        add_signal(
            "Brand Impersonation",
            "Lookalike or spoofed brand domain",
            imp_detail + ".",
            "high",
            38,
        )

    # 7. Suspicious TLD
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        add_signal(
            "Domain Characteristics",
            f"High-abuse top-level domain (.{tld})",
            f"The .{tld} domain suffix is disproportionately used in disposable phishing infrastructure.",
            "medium",
            20,
        )

    # 8. Structural anomalies (subdomains, hyphens, length, encoding, non-standard port)
    labels = [lbl for lbl in hostname.split(".") if lbl]
    if len(labels) >= 4 and not trusted:
        add_signal(
            "URL Structure",
            "Excessive subdomain nesting",
            f"Hostname has {len(labels)} subdomain segments, often used to push deceptive brand names to the left.",
            "medium",
            14,
        )

    if hostname.count("-") >= 3 and not trusted:
        add_signal(
            "URL Structure",
            "Multiple hyphens in hostname",
            "Domains packed with hyphens (e.g., login-account-verify) commonly imitate corporate portals.",
            "medium",
            12,
        )

    if len(cleaned) > 100 and not trusted:
        add_signal(
            "URL Structure",
            "Unusually long URL",
            f"URL length ({len(cleaned)} chars) may conceal tracking tokens or redirect parameters.",
            "low",
            10,
        )

    if cleaned.count("%") >= 5:
        add_signal(
            "URL Obfuscation",
            "Heavy percent-encoding in URL",
            "Multiple hex-encoded characters may obscure parameters or redirect destinations.",
            "medium",
            12,
        )

    try:
        port = parsed.port
    except ValueError:
        port = None
        add_signal(
            "Network Anomaly",
            "Malformed port in URL",
            "URL contains a non-numeric or out-of-range port specification often used in obfuscated payloads.",
            "medium",
            22,
        )

    if malformed_url_reason:
        add_signal(
            "URL Structure",
            "Malformed URL authority or brackets",
            f"URL structure failed strict host parsing ({malformed_url_reason}).",
            "medium",
            24,
        )

    if port and port not in (80, 443):
        add_signal(
            "Network Anomaly",
            f"Non-standard web port (:{port})",
            "Standard web portals rarely ask users to sign in over non-standard ports.",
            "medium",
            18,
        )

    # 9. Suspicious credential/redirect patterns on non-trusted domains
    matched_tokens: list[str] = []
    has_open_redirect = any(
        key in (parsed.query or "").lower()
        for key in ("redirect=", "next=", "returnurl=", "url=http")
    )
    if not trusted:
        matched_tokens = [tok for tok in CREDENTIAL_PATH_TOKENS if tok in path_and_query]
        if matched_tokens:
            sample = ", ".join(matched_tokens[:4])
            add_signal(
                "Suspicious Path Pattern",
                "Credential or authentication keywords in path/query",
                f"Untrusted URL contains login/verification keywords ({sample}) typical of credential harvesting.",
                "medium",
                16,
            )

        if has_open_redirect:
            add_signal(
                "Suspicious Path Pattern",
                "Open-redirect parameter pattern",
                "Query string contains redirect parameters that may bounce users to another host.",
                "medium",
                12,
            )

    # 10. Dangerous file extension in path
    path_lower = (parsed.path or "").lower()
    if any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
        add_signal(
            "Payload Risk",
            "Executable or high-risk file extension",
            "URL points directly to an executable or script file type often used in malware delivery.",
            "high",
            35,
        )

    # Explicit HTTPS warning when suspicious indicators exist (HTTPS alone != safe)
    if uses_https and score > 0 and not trusted:
        flags.append("HTTPS encrypts transit only — does not verify domain legitimacy")

    # Clamp score 0..100 (0-30 Low Risk, 31-60 Medium Risk, 61-100 High Risk)
    final_score = max(0, min(100, score))
    if final_score >= 61:
        risk_level = "High Risk"
    elif final_score >= 31:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"

    https_note = (
        "HTTPS enabled (encrypts connection, does not guarantee site legitimacy)"
        if uses_https
        else "HTTPS not enabled (unencrypted connection)"
    )

    if is_shortened and has_open_redirect:
        redirect_status = "Shortened link + open-redirect query parameters detected (live hop tracing disabled offline)"
    elif is_shortened:
        redirect_status = f"URL shortener ({registered_domain}) masks target hop; live expansion disabled for zero-execution safety"
    elif has_open_redirect:
        redirect_status = "Open-redirect query parameter detected (redirect=/next=/returnurl=); verify target host"
    else:
        redirect_status = "No shortener or open-redirect query tokens detected (live HTTP chasing disabled offline)"

    reputation_status = (
        "trusted_allowlist"
        if trusted
        else ("flagged_suspicious" if final_score >= 31 else "unverified_external")
    )

    return {
        "defanged_url": defang_url(cleaned),
        "domain": hostname or "unknown",
        "registered_domain": registered_domain or "unknown",
        "uses_https": uses_https,
        "https_note": https_note,
        "ssl_status": "TLS scheme present (certificate chain not inspected offline)" if uses_https else "No HTTPS encryption",
        "reputation_status": reputation_status,
        "domain_age_note": "Offline lexical mode (WHOIS domain age unavailable without external lookup)",
        "is_shortened": is_shortened,
        "is_trusted_domain": trusted,
        "matched_keywords": matched_tokens[:6],
        "has_open_redirect": has_open_redirect,
        "redirect_analysis": redirect_status,
        "risk_score": final_score,
        "risk_level": risk_level,
        "flags": flags,
        "signals": signals,
    }

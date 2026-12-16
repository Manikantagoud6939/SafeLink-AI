"""Input validation and safe text/URL sanitization utilities for SafeLink AI."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlparse


class SafeLinkValidationError(ValueError):
    """Raised when user-supplied input fails security or format validation."""


_DISALLOWED_CONTROL_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DISALLOWED_SCHEMES = {"javascript", "data", "vbscript", "file", "about", "blob"}
_ALLOWED_SCHEMES = {"http", "https"}


def sanitize_text(
    value: object,
    field_name: str,
    max_length: int,
    required: bool = True,
) -> str:
    """Validate and sanitize text input without mutating benign punctuation.

    Rejects non-strings, null bytes, empty required values, and oversized strings.
    """
    if value is None:
        if required:
            raise SafeLinkValidationError(f"{field_name} is required and cannot be empty.")
        return ""

    if not isinstance(value, str):
        raise SafeLinkValidationError(f"{field_name} must be a valid text string.")

    if "\x00" in value:
        raise SafeLinkValidationError(f"{field_name} contains disallowed null bytes.")

    cleaned = _DISALLOWED_CONTROL_RE.sub("", value).strip()

    if required and not cleaned:
        raise SafeLinkValidationError(f"{field_name} cannot be empty or whitespace only.")

    if len(cleaned) > max_length:
        raise SafeLinkValidationError(
            f"{field_name} exceeds the maximum allowed length of {max_length} characters."
        )

    return cleaned


def validate_url_input(value: object, max_length: int = 2048) -> str:
    """Validate a submitted URL structurally without making any network calls."""
    cleaned = sanitize_text(value, "URL", max_length=max_length, required=True)

    if re.search(r"\s", cleaned):
        raise SafeLinkValidationError("URL must not contain spaces or line breaks.")

    # Check explicit scheme if present
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", cleaned)
    has_scheme = False
    candidate = cleaned

    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in _DISALLOWED_SCHEMES:
            raise SafeLinkValidationError(
                f"Disallowed URL scheme '{scheme}:'. Only HTTP/HTTPS web URLs are supported."
            )
        if scheme not in _ALLOWED_SCHEMES:
            raise SafeLinkValidationError(
                f"Unsupported URL scheme '{scheme}:'. Use http:// or https://."
            )
        if not cleaned.lower().startswith(f"{scheme}://"):
            raise SafeLinkValidationError("Invalid URL syntax after scheme.")
        has_scheme = True
    else:
        # Allow domain-only inputs like "bit.ly/demo" for inspection
        candidate = f"http://{cleaned}"

    try:
        parsed = urlparse(candidate)
        _ = parsed.port  # Validates port range 0..65535
    except ValueError as exc:
        raise SafeLinkValidationError(f"Invalid URL structure: {exc}") from exc

    hostname = (parsed.hostname or "").strip(".")
    if not hostname:
        raise SafeLinkValidationError("Invalid URL: missing domain or host name.")

    if not _is_valid_host(hostname):
        raise SafeLinkValidationError(
            "Invalid URL: host must be a valid domain name or IP address."
        )

    return cleaned if has_scheme else cleaned


def _is_valid_host(hostname: str) -> bool:
    """Check whether hostname looks like a syntactically valid IP, localhost, or domain."""
    if hostname.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    if "." not in hostname or len(hostname) > 253:
        return False

    labels = hostname.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False

    return True


def defang_url(url: str) -> str:
    """Convert a URL into a non-clickable defanged representation."""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    parts = defanged.split("://", 1)
    if len(parts) == 2:
        scheme, rest = parts
        slash_idx = rest.find("/")
        if slash_idx == -1:
            host_part, path_part = rest, ""
        else:
            host_part, path_part = rest[:slash_idx], rest[slash_idx:]
        host_part = host_part.replace(".", "[.]")
        return f"{scheme}://{host_part}{path_part}"
    return defanged.replace(".", "[.]")


def mask_url_for_storage(url: str) -> str:
    """Redact query string values and defang host so secrets in URLs are never stored."""
    candidate = url if "://" in url else f"http://{url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "unknown").replace(".", "[.]")
        path = parsed.path or ""
        if len(path) > 48:
            path = path[:45] + "..."
        query_note = "?[REDACTED]" if parsed.query else ""
        scheme = parsed.scheme.lower().replace("http", "hxxp")
        return f"{scheme}://{host}{path}{query_note}"
    except ValueError:
        return "[invalid-url]"


def compute_fingerprint(raw_text: str) -> str:
    """Generate a non-reversible SHA-256 prefix + character length for deduplication."""
    digest = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"sha256:{digest} ({len(raw_text)} chars)"

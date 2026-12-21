"""Input validation, QR upload checks, and safe sanitization for SafeLink AI."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from io import BytesIO
from urllib.parse import urlparse

from PIL import Image, UnidentifiedImageError


class SafeLinkValidationError(ValueError):
    """Raised when user-supplied input fails security or format validation."""


_DISALLOWED_CONTROL_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DISALLOWED_SCHEMES = {"javascript", "data", "vbscript", "file", "about", "blob"}
_ALLOWED_SCHEMES = {"http", "https"}
_ALLOWED_QR_FORMATS = {"PNG", "JPEG", "WEBP", "BMP", "GIF"}
_ALLOWED_QR_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
SUPPORTED_LANGUAGES = {"en", "hi", "te"}


def validate_language(lang: str | None) -> str:
    """Normalize and validate requested UI/response language ('en', 'hi', 'te')."""
    if not lang:
        return "en"
    cleaned = str(lang).strip().lower().split("-")[0]
    if cleaned in SUPPORTED_LANGUAGES:
        return cleaned
    return "en"


def sanitize_text(
    value: object,
    field_name: str,
    max_length: int,
    required: bool = True,
) -> str:
    """Validate and sanitize text input without mutating benign punctuation."""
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

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", cleaned)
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
    else:
        candidate = f"http://{cleaned}"

    try:
        parsed = urlparse(candidate)
        _ = parsed.port
    except ValueError as exc:
        raise SafeLinkValidationError(f"Invalid URL structure: {exc}") from exc

    hostname = (parsed.hostname or "").strip(".")
    if not hostname:
        raise SafeLinkValidationError("Invalid URL: missing domain or host name.")

    if not _is_valid_host(hostname):
        raise SafeLinkValidationError(
            "Invalid URL: host must be a valid domain name or IP address."
        )

    return cleaned


def validate_qr_image_bytes(
    data: bytes,
    filename: str | None = None,
    max_bytes: int = 2 * 1024 * 1024,
    max_pixels: int = 4096 * 4096,
) -> Image.Image:
    """Validate uploaded QR image bytes safely against size, format, and pixel bombs."""
    if not data:
        raise SafeLinkValidationError("Uploaded QR image file is empty.")

    if len(data) > max_bytes:
        raise SafeLinkValidationError(
            f"QR image exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB."
        )

    if filename:
        lower_name = filename.lower()
        dot_idx = lower_name.rfind(".")
        ext = lower_name[dot_idx:] if dot_idx != -1 else ""
        if ext and ext not in _ALLOWED_QR_EXTENSIONS:
            raise SafeLinkValidationError(
                "Unsupported file extension. Upload PNG, JPG, JPEG, WEBP, BMP, or GIF."
            )

    # Guard against SVG/HTML masquerading as an image
    head_sample = data[:256].lstrip().lower()
    if head_sample.startswith(b"<svg") or head_sample.startswith(b"<?xml") or b"<script" in head_sample:
        raise SafeLinkValidationError("SVG or XML payloads are not permitted for QR image uploads.")

    old_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        with Image.open(BytesIO(data)) as img:
            img_format = (img.format or "").upper()
            if img_format not in _ALLOWED_QR_FORMATS:
                raise SafeLinkValidationError(
                    f"Unsupported image format '{img_format or 'unknown'}'. Use PNG, JPEG, WEBP, BMP, or GIF."
                )
            width, height = img.size
            if width < 16 or height < 16:
                raise SafeLinkValidationError("Uploaded image dimensions are too small to contain a QR code.")
            if width * height > max_pixels:
                raise SafeLinkValidationError("Uploaded image resolution exceeds safe processing limits.")
            # Composite transparent RGBA/LA/palette QR images onto white so dark modules remain readable
            if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
                rgba = img.convert("RGBA")
                white_bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                composited = Image.alpha_composite(white_bg, rgba)
                return composited.convert("RGB")
            loaded = img.convert("RGB")
            return loaded
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        if isinstance(exc, SafeLinkValidationError):
            raise
        raise SafeLinkValidationError("Invalid or corrupted image file uploaded.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = old_max_pixels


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

"""Offline screenshot OCR extraction module for SafeLink.

Security Guarantee:
- Accepts PNG, JPG, and JPEG only (strict format check, SVG/HTML rejection, size/pixel caps).
- Extracts text locally using `pytesseract` if available, else Windows 11 built-in
  `Windows.Media.Ocr.OcrEngine` via `ai/win_ocr.ps1` (no cloud upload, no shell interpolation).
- Temporary PNG files are written strictly inside a private temp directory and deleted in `finally`.
- Extracted text is never executed and suspicious URLs are never opened.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from ai.qr_analyzer import decode_qr_from_bytes
from ai.url_analyzer import extract_urls
from config import settings
from security.validation import SafeLinkValidationError, defang_url, validate_qr_image_bytes

_ALLOWED_SCREENSHOT_EXTENSIONS = {".png", ".jpg", ".jpeg"}
_WIN_OCR_SCRIPT = Path(__file__).resolve().parent / "win_ocr.ps1"


def get_ocr_capabilities() -> dict:
    """Report which local OCR engine is currently available on this machine."""
    tess_bin = shutil.which("tesseract")
    try:
        import pytesseract  # noqa: F401

        has_pytesseract = bool(tess_bin)
    except ImportError:
        has_pytesseract = False

    has_win_ocr = os.name == "nt" and _WIN_OCR_SCRIPT.exists() and bool(shutil.which("powershell"))

    if has_pytesseract:
        active = "pytesseract"
    elif has_win_ocr:
        active = "windows_media_ocr"
    else:
        active = "unavailable"

    return {
        "available": active != "unavailable",
        "active_engine": active,
        "pytesseract_ready": has_pytesseract,
        "windows_ocr_ready": has_win_ocr,
    }


def extract_text_from_screenshot(image_bytes: bytes, filename: str | None = None) -> dict:
    """Validate PNG/JPG/JPEG bytes and run local OCR extraction."""
    if filename:
        lower_name = filename.lower()
        dot_idx = lower_name.rfind(".")
        ext = lower_name[dot_idx:] if dot_idx != -1 else ""
        if ext not in _ALLOWED_SCREENSHOT_EXTENSIONS:
            raise SafeLinkValidationError(
                "Screenshot analyzer only accepts PNG, JPG, or JPEG images."
            )

    pil_image = validate_qr_image_bytes(
        image_bytes,
        filename=filename,
        max_bytes=settings.MAX_SCREENSHOT_BYTES,
        max_pixels=settings.MAX_QR_IMAGE_PIXELS,
    )

    caps = get_ocr_capabilities()
    extracted_text = ""
    engine_used = caps["active_engine"]

    if caps["pytesseract_ready"]:
        import pytesseract

        extracted_text = pytesseract.image_to_string(pil_image) or ""
        engine_used = "pytesseract"
    elif caps["windows_ocr_ready"]:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
                tmp_path = Path(tmp.name)
            pil_image.save(tmp_path, format="PNG")
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(_WIN_OCR_SCRIPT),
                    str(tmp_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                raise SafeLinkValidationError(
                    "Local Windows OCR failed to process this image. Ensure the text is clear and try again."
                )
            extracted_text = (proc.stdout or "").strip()
            engine_used = "windows_media_ocr"
        except subprocess.TimeoutExpired as exc:
            raise SafeLinkValidationError("Local OCR timed out on this image.") from exc
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
    else:
        raise SafeLinkValidationError(
            "No local OCR engine is available on this host. On Linux/Docker install Tesseract OCR + pytesseract; on Windows 11 ensure PowerShell and Windows.Media.Ocr are enabled."
        )

    embedded_qr_payload = ""
    try:
        qr_res = decode_qr_from_bytes(image_bytes, filename=filename)
        embedded_qr_payload = qr_res.get("raw_payload", "")
    except SafeLinkValidationError:
        embedded_qr_payload = ""

    cleaned = extracted_text.strip()
    if not cleaned and not embedded_qr_payload:
        raise SafeLinkValidationError(
            "No readable text or QR code was detected in the uploaded screenshot. Try a higher-contrast PNG/JPG screenshot."
        )

    qr_urls = extract_urls(embedded_qr_payload) if embedded_qr_payload else []
    defanged_qr = (
        defang_url(qr_urls[0])
        if qr_urls
        else (embedded_qr_payload[:120] if embedded_qr_payload else "")
    )

    return {
        "ocr_engine": engine_used,
        "extracted_text": cleaned,
        "char_count": len(cleaned),
        "image_dimensions": f"{pil_image.width}x{pil_image.height}",
        "embedded_qr_detected": bool(embedded_qr_payload),
        "embedded_qr_payload": embedded_qr_payload,
        "embedded_qr_defanged": defanged_qr,
    }

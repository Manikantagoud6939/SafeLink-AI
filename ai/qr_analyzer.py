"""Offline QR-code image decoding and destination extraction for SafeLink AI.

Security Guarantee:
Uploaded images are validated via Pillow, decoded strictly in-memory with OpenCV,
and extracted URLs are NEVER automatically fetched or opened.
"""

from __future__ import annotations

import cv2
import numpy as np

from ai.url_analyzer import extract_urls
from config import settings
from security.validation import (
    SafeLinkValidationError,
    defang_url,
    validate_qr_image_bytes,
    validate_url_input,
)


def decode_qr_from_bytes(image_bytes: bytes, filename: str | None = None) -> dict:
    """Validate an uploaded image and decode embedded QR code payload(s)."""
    pil_image = validate_qr_image_bytes(
        image_bytes,
        filename=filename,
        max_bytes=settings.MAX_QR_IMAGE_BYTES,
        max_pixels=settings.MAX_QR_IMAGE_PIXELS,
    )

    rgb_arr = np.array(pil_image)
    bgr_arr = cv2.cvtColor(rgb_arr, cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()

    decoded_text = ""
    candidates = [bgr_arr]

    # Add grayscale, upscaled, and Otsu-thresholded views for noisy/small phone photos
    gray = cv2.cvtColor(bgr_arr, cv2.COLOR_BGR2GRAY)
    candidates.append(gray)
    if min(gray.shape[:2]) < 320:
        upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        candidates.append(upscaled)
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    candidates.append(otsu)

    for view in candidates:
        text, _pts, _ = detector.detectAndDecode(view)
        if text and text.strip():
            decoded_text = text.strip()
            break

    if not decoded_text:
        raise SafeLinkValidationError(
            "No readable QR code was found in the uploaded image. Ensure the QR code is clear and uncropped."
        )

    extracted_urls = extract_urls(decoded_text)
    # Handle bare domain QR codes (e.g. "bit.ly/3xDemo")
    if not extracted_urls:
        try:
            validated = validate_url_input(decoded_text)
            normalized = validated if "://" in validated else f"http://{validated}"
            extracted_urls = [normalized]
        except SafeLinkValidationError:
            extracted_urls = []

    payload_type = _classify_qr_payload(decoded_text, extracted_urls)
    defanged_preview = (
        defang_url(extracted_urls[0])
        if extracted_urls
        else (decoded_text[:120] + ("..." if len(decoded_text) > 120 else ""))
    )

    return {
        "raw_payload": decoded_text,
        "payload_type": payload_type,
        "extracted_urls": extracted_urls,
        "defanged_destination": defanged_preview,
        "image_dimensions": f"{pil_image.width}x{pil_image.height}",
    }


def _classify_qr_payload(payload: str, extracted_urls: list[str]) -> str:
    lower = payload.lower().strip()
    if extracted_urls:
        return "url"
    if lower.startswith("upi://"):
        return "upi_payment"
    if lower.startswith("wifi:"):
        return "wifi_config"
    if lower.startswith(("mailto:", "matmsg:")):
        return "email_action"
    if lower.startswith(("tel:", "smsto:", "sms:")):
        return "phone_or_sms"
    return "text"

"""Tests for SafeLink AI QR code decoding, image upload validation, and threat scoring."""

from __future__ import annotations

import sys
import unittest
from io import BytesIO
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PIL import Image

from ai.ai_detector import ThreatIntelligenceService
from ai.qr_analyzer import decode_qr_from_bytes
from config import settings
from security.validation import SafeLinkValidationError


class TestSafeLinkQR(unittest.TestCase):
    def test_demo_phishing_qr_decoded_and_flagged_high_risk(self) -> None:
        qr_bytes = (settings.STATIC_DIR / "demo_qr_phish.png").read_bytes()
        engine = ThreatIntelligenceService()
        res = engine.run_qr_analysis(qr_bytes, filename="demo_qr_phish.png", check_threat_intel=False)

        self.assertEqual(res["analysis_type"], "qr")
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertGreaterEqual(res["risk_score"], 61)
        self.assertFalse(res["qr_details"]["auto_opened"])
        self.assertIn("micros0ft-login-verify[.]xyz", res["qr_details"]["defanged_destination"])

    def test_demo_safe_qr_decoded_as_low_risk(self) -> None:
        qr_bytes = (settings.STATIC_DIR / "demo_qr_safe.png").read_bytes()
        engine = ThreatIntelligenceService()
        res = engine.run_qr_analysis(qr_bytes, filename="demo_qr_safe.png", check_threat_intel=False)

        self.assertEqual(res["risk_level"], "Low Risk")
        self.assertLessEqual(res["risk_score"], 30)
        self.assertIn("learn[.]microsoft[.]com", res["qr_details"]["defanged_destination"])

    def test_blank_image_without_qr_raises_validation_error(self) -> None:
        buf = BytesIO()
        Image.new("RGB", (200, 200), color="white").save(buf, format="PNG")
        with self.assertRaises(SafeLinkValidationError):
            decode_qr_from_bytes(buf.getvalue(), filename="blank.png")

    def test_svg_and_corrupted_bytes_rejected(self) -> None:
        with self.assertRaises(SafeLinkValidationError):
            decode_qr_from_bytes(b"<svg><script>alert(1)</script></svg>", filename="evil.svg")

        with self.assertRaises(SafeLinkValidationError):
            decode_qr_from_bytes(b"not an image at all", filename="broken.png")

    def test_transparent_and_inverted_qr_images_decode_cleanly(self) -> None:
        import qrcode

        qr_img = qrcode.make("https://learn.microsoft.com/en-us/azure/").convert("RGBA")
        # Replace white pixels with transparent alpha background
        pixels = qr_img.load()
        for y in range(qr_img.height):
            for x in range(qr_img.width):
                r, g, b, _ = pixels[x, y]
                if r > 128:
                    pixels[x, y] = (0, 0, 0, 0)
        buf_rgba = BytesIO()
        qr_img.save(buf_rgba, format="PNG")
        decoded_rgba = decode_qr_from_bytes(buf_rgba.getvalue(), filename="transparent_qr.png")
        self.assertEqual(decoded_rgba["raw_payload"], "https://learn.microsoft.com/en-us/azure/")

        # Inverted dark-mode QR (white modules on dark navy background)
        inv_img = qrcode.make("http://micros0ft-login-verify.xyz/login").convert("L")
        inv_pixels = inv_img.load()
        for y in range(inv_img.height):
            for x in range(inv_img.width):
                inv_pixels[x, y] = 255 - inv_pixels[x, y]
        buf_inv = BytesIO()
        inv_img.save(buf_inv, format="PNG")
        decoded_inv = decode_qr_from_bytes(buf_inv.getvalue(), filename="darkmode_qr.png")
        self.assertEqual(decoded_inv["raw_payload"], "http://micros0ft-login-verify.xyz/login")


if __name__ == "__main__":
    unittest.main()

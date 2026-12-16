"""Tests for SafeLink AI QR code decoding, image upload validation, and threat scoring."""

from __future__ import annotations

from io import BytesIO
import unittest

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


if __name__ == "__main__":
    unittest.main()

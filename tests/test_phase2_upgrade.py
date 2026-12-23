"""Phase 2 Major System Upgrade tests: health status, 5-tier classification, scanner envelope, RBAC."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from ai.ai_detector import (
    CLASSIFICATION_THRESHOLDS,
    build_primary_recommended_action,
    classify_risk_score,
    classify_severity_tier,
    map_canonical_classification,
)
from backend.api import create_app
from config import settings

REQUIRED_SCAN_FIELDS = (
    "scan_id",
    "risk_score",
    "risk_classification",
    "detection_reasons",
    "suspicious_indicators",
    "recommended_action",
    "scan_timestamp",
    "detection_method",
    "analysis_limitations",
    "scanner_type",
)


class TestPhase2SystemUpgrade(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_health_endpoint_returns_real_status_fields(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["system_status"], "Online")
        self.assertTrue(body["checked_at"].endswith("Z"))
        self.assertIn(body["ai_engine_status"], ("Ready", "Rule-Based"))
        self.assertIn(body["threat_intel_status"], ("Connected", "Offline Lexical Mode"))
        self.assertIn("model_name", body)
        self.assertIn("model_version", body)
        self.assertEqual(body["services"]["api"], "Online")
        self.assertEqual(body["services"]["database"], "Online")

    def test_five_tier_classification_boundaries(self) -> None:
        self.assertEqual(set(CLASSIFICATION_THRESHOLDS.keys()), {
            "VERIFIED SAFE", "UNVERIFIED", "SUSPICIOUS", "HIGH RISK", "CRITICAL"
        })
        self.assertEqual(classify_risk_score(0), "Low Risk")
        self.assertEqual(classify_risk_score(30), "Low Risk")
        self.assertEqual(classify_risk_score(31), "Medium Risk")
        self.assertEqual(classify_risk_score(60), "Medium Risk")
        self.assertEqual(classify_risk_score(61), "High Risk")
        self.assertEqual(classify_risk_score(100), "High Risk")

        self.assertEqual(map_canonical_classification(0, "Safe"), "VERIFIED SAFE")
        self.assertEqual(map_canonical_classification(15, "Unverified"), "UNVERIFIED")
        self.assertEqual(map_canonical_classification(31, "Suspicious"), "SUSPICIOUS")
        self.assertEqual(map_canonical_classification(60, "Suspicious"), "SUSPICIOUS")
        self.assertEqual(map_canonical_classification(61, "High Risk"), "HIGH RISK")
        self.assertEqual(map_canonical_classification(84, "High Risk"), "HIGH RISK")
        self.assertEqual(map_canonical_classification(85, "Critical Risk"), "CRITICAL")
        self.assertEqual(map_canonical_classification(100, "Critical Risk"), "CRITICAL")

        # Unknown URL must be Unverified, NOT Safe
        self.assertEqual(
            classify_severity_tier(5, analysis_type="url", urls_analyzed=[{"is_trusted_domain": False}]),
            "Unverified",
        )
        # Trusted URL can be Safe
        self.assertEqual(
            classify_severity_tier(0, analysis_type="url", urls_analyzed=[{"is_trusted_domain": True}]),
            "Safe",
        )
        for cls_name in CLASSIFICATION_THRESHOLDS:
            self.assertTrue(len(build_primary_recommended_action(cls_name)) > 10)

    def _assert_unified_envelope(self, body: dict, expected_scanner: str) -> None:
        for field in REQUIRED_SCAN_FIELDS:
            self.assertIn(field, body, f"Missing unified field '{field}' for {expected_scanner}")
        self.assertEqual(body["scanner_type"], expected_scanner)
        self.assertGreaterEqual(body["risk_score"], 0)
        self.assertLessEqual(body["risk_score"], 100)
        self.assertIn(body["risk_classification"], CLASSIFICATION_THRESHOLDS)
        self.assertIsInstance(body["detection_reasons"], list)
        self.assertIsInstance(body["analysis_limitations"], list)
        self.assertGreaterEqual(len(body["analysis_limitations"]), 1)
        self.assertTrue(str(body["scan_id"]).startswith("SL-"))
        self.assertTrue(str(body["scan_timestamp"]).endswith("Z"))

    def test_all_scanners_return_unified_envelope_and_handle_bad_inputs(self) -> None:
        # Email
        r_email_ok = self.client.post("/api/analyze/email", json={
            "subject": "Weekly sync",
            "sender": "colleague@company.com",
            "content": "Hi team, please review the agenda before Friday's meeting.",
            "check_threat_intel": False,
        })
        self.assertEqual(r_email_ok.status_code, 200)
        self._assert_unified_envelope(r_email_ok.json(), "email")

        r_email_crit = self.client.post("/api/analyze/email", json={
            "subject": "URGENT: Account Suspended Verify Password",
            "sender": "security@micros0ft-login.xyz",
            "content": "URGENT verify your password and OTP immediately at http://micros0ft-login.xyz/auth",
            "check_threat_intel": False,
        })
        self.assertEqual(r_email_crit.status_code, 200)
        self._assert_unified_envelope(r_email_crit.json(), "email")
        self.assertIn(r_email_crit.json()["risk_classification"], ("HIGH RISK", "CRITICAL"))

        # Empty email rejected
        self.assertEqual(self.client.post("/api/analyze/email", json={"content": "   "}).status_code, 400)

        # SMS
        r_sms = self.client.post("/api/analyze/sms", json={
            "content": "URGENT KYC blocked! Share OTP now to unlock bank account: http://bit.ly/fakekyc",
            "check_threat_intel": False,
        })
        self.assertEqual(r_sms.status_code, 200)
        self._assert_unified_envelope(r_sms.json(), "sms")
        self.assertIn(r_sms.json()["risk_classification"], ("HIGH RISK", "CRITICAL"))

        # URL (trusted vs unknown vs malformed)
        r_url_trusted = self.client.post("/api/analyze/url", json={
            "url": "https://www.microsoft.com/en-us/",
            "check_threat_intel": False,
        })
        self.assertEqual(r_url_trusted.status_code, 200)
        self._assert_unified_envelope(r_url_trusted.json(), "url")
        self.assertEqual(r_url_trusted.json()["risk_classification"], "VERIFIED SAFE")

        r_url_malformed = self.client.post("/api/analyze/url", json={"url": "javascript:alert(1)"})
        self.assertEqual(r_url_malformed.status_code, 400)

        # QR (valid phishing sample + unsupported format)
        qr_bytes = (settings.STATIC_DIR / "demo_qr_phish.png").read_bytes()
        r_qr = self.client.post(
            "/api/analyze/qr",
            files={"file": ("demo.png", qr_bytes, "image/png")},
            data={"check_threat_intel": "false"},
        )
        self.assertEqual(r_qr.status_code, 200)
        self._assert_unified_envelope(r_qr.json(), "qr")

        r_qr_bad = self.client.post(
            "/api/analyze/qr",
            files={"file": ("bad.svg", b"<svg></svg>", "image/svg+xml")},
        )
        self.assertEqual(r_qr_bad.status_code, 400)

        # Extremely long input rejected
        r_long = self.client.post("/api/analyze/sms", json={"content": "A" * (settings.MAX_SMS_CHARS + 50)})
        self.assertEqual(r_long.status_code, 400)

    def test_admin_rbac_blocks_unauthorized_when_token_configured(self) -> None:
        with patch.object(settings, "ADMIN_AUTH_TOKEN", "admin-secret-xyz"):
            self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)
            self.assertEqual(self.client.get("/api/admin/feedback").status_code, 401)
            self.assertEqual(
                self.client.get("/api/admin/overview", headers={"X-Admin-Token": "wrong"}).status_code,
                401,
            )
            ok = self.client.get("/api/admin/overview", headers={"X-Admin-Token": "admin-secret-xyz"})
            self.assertEqual(ok.status_code, 200)
            self.assertTrue(ok.json()["admin_auth_required"])


if __name__ == "__main__":
    unittest.main()

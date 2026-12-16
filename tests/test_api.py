"""Integration tests for SafeLink AI FastAPI endpoints, QR, i18n, and privacy controls."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from backend.api import create_app
from config import settings


class TestSafeLinkAPI(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_frontend_and_static_routes_served(self) -> None:
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("SafeLink AI", res.text)
        self.assertEqual(self.client.get("/frontend/i18n.js").status_code, 200)
        self.assertEqual(self.client.get("/frontend/style.css").status_code, 200)
        self.assertEqual(self.client.get("/frontend/script.js").status_code, 200)
        self.assertEqual(self.client.get("/static/safelink-logo.svg").status_code, 200)
        self.assertEqual(self.client.get("/static/demo_qr_phish.png").status_code, 200)

    def test_health_eval_integrations_and_reports_endpoints(self) -> None:
        health = self.client.get("/api/health").json()
        self.assertEqual(health["status"], "healthy")
        self.assertTrue(health["database_connected"])
        self.assertTrue(health["ml_model_loaded"])
        self.assertFalse(health["azure_ai_active"])

        ev = self.client.get("/api/model/evaluation").json()
        self.assertTrue(ev["ml_model_loaded"])
        self.assertIn("confusion_matrix", ev["report"])

        integ = self.client.get("/api/integrations/status").json()
        self.assertFalse(integ["microsoft"]["any_active"])
        self.assertFalse(integ["microsoft"]["password_collection_allowed"])

        rep = self.client.get("/api/reports/summary").json()
        self.assertIn("telemetry", rep)
        self.assertIn("model_evaluation", rep)

    def test_analyze_email_sms_url_qr_and_history_deletion(self) -> None:
        # 1. Phishing email -> High Risk
        r_email = self.client.post(
            "/api/analyze/email",
            json={
                "sender": "Microsoft Alert <support@micros0ft-verify.xyz>",
                "subject": "URGENT password reset",
                "content": "Account blocked. Verify account and password at http://micros0ft-verify.xyz/signin",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(r_email.status_code, 200)
        email_data = r_email.json()
        self.assertEqual(email_data["risk_level"], "High Risk")
        self.assertIn("model_confidence", email_data)
        self.assertIn("highlights", email_data)

        # 2. Normal SMS -> Low Risk
        r_sms = self.client.post(
            "/api/analyze/sms",
            json={"content": "Hi, your library book is ready for pickup today.", "check_threat_intel": False},
        )
        self.assertEqual(r_sms.status_code, 200)
        self.assertEqual(r_sms.json()["risk_level"], "Low Risk")

        # 3. Shortened URL -> Medium Risk (31-60)
        r_url = self.client.post(
            "/api/analyze/url",
            json={"url": "https://bit.ly/3xY9zDemo", "check_threat_intel": False},
        )
        self.assertEqual(r_url.status_code, 200)
        self.assertEqual(r_url.json()["risk_level"], "Medium Risk")

        # 4. QR upload -> High Risk
        qr_bytes = (settings.STATIC_DIR / "demo_qr_phish.png").read_bytes()
        r_qr = self.client.post(
            "/api/analyze/qr",
            files={"file": ("demo_qr_phish.png", qr_bytes, "image/png")},
            data={"language": "en", "check_threat_intel": "false"},
        )
        self.assertEqual(r_qr.status_code, 200)
        qr_data = r_qr.json()
        self.assertEqual(qr_data["risk_level"], "High Risk")
        self.assertFalse(qr_data["qr_details"]["auto_opened"])

        # Dashboard matches 4 scans
        d = self.client.get("/api/dashboard").json()
        self.assertEqual(d["total_analyses"], 4)
        self.assertEqual(d["high_risk_count"], 2)
        self.assertEqual(d["medium_risk_count"], 1)
        self.assertEqual(d["low_risk_count"], 1)

        # Delete single record then clear remaining
        rec_id = qr_data["analysis_id"]
        self.assertEqual(self.client.delete(f"/api/history/{rec_id}").status_code, 200)
        self.assertEqual(self.client.get("/api/history").json()["count"], 3)

        self.assertEqual(self.client.delete("/api/history").status_code, 200)
        self.assertEqual(self.client.get("/api/history").json()["count"], 0)

    def test_multilingual_responses_hindi_and_telugu(self) -> None:
        r_hi = self.client.post(
            "/api/analyze/sms",
            json={
                "content": "URGENT KYC UPDATE: ACCOUNT BLOCKED. Reply OTP at http://bit.ly/bankkyc",
                "language": "hi",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(r_hi.status_code, 200)
        self.assertEqual(r_hi.json()["risk_level_label"], "उच्च जोखिम")

        r_te = self.client.post(
            "/api/analyze/sms",
            json={
                "content": "URGENT KYC UPDATE: ACCOUNT BLOCKED. Reply OTP at http://bit.ly/bankkyc",
                "language": "te",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(r_te.status_code, 200)
        self.assertEqual(r_te.json()["risk_level_label"], "అధిక ప్రమాదం")

    def test_privacy_store_history_toggle_prevents_sqlite_writes(self) -> None:
        r_off = self.client.post("/api/privacy/settings", json={"store_history": False})
        self.assertEqual(r_off.status_code, 200)
        self.assertFalse(r_off.json()["store_history"])

        r_scan = self.client.post(
            "/api/analyze/sms",
            json={"content": "Reminder: Dentist tomorrow at 10 AM.", "check_threat_intel": False},
        )
        self.assertEqual(r_scan.status_code, 200)
        self.assertFalse(r_scan.json()["stored_in_history"])
        self.assertEqual(self.client.get("/api/history").json()["count"], 0)

    def test_empty_invalid_and_oversized_inputs(self) -> None:
        self.assertEqual(self.client.post("/api/analyze/email", json={"content": "   "}).status_code, 400)
        self.assertEqual(self.client.post("/api/analyze/url", json={"url": "javascript:alert(1)"}).status_code, 400)
        self.assertEqual(self.client.post("/api/analyze/sms", json={"content": 12345}).status_code, 422)
        self.assertEqual(
            self.client.post(
                "/api/analyze/qr",
                files={"file": ("bad.svg", b"<svg></svg>", "image/svg+xml")},
            ).status_code,
            400,
        )


if __name__ == "__main__":
    unittest.main()

"""Integration tests for SafeLink AI FastAPI endpoints and SQLite persistence."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from backend.api import create_app


class TestSafeLinkAPI(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_frontend_and_static_routes_served(self) -> None:
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("SafeLink AI", res.text)

        self.assertEqual(self.client.get("/frontend/style.css").status_code, 200)
        self.assertEqual(self.client.get("/frontend/script.js").status_code, 200)
        self.assertEqual(self.client.get("/static/safelink-logo.svg").status_code, 200)

    def test_health_endpoint(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "healthy")
        self.assertTrue(data["database_connected"])
        self.assertFalse(data["is_ml_model"])
        self.assertFalse(data["azure_ai_active"])

    def test_analyze_email_sms_url_and_dashboard_persistence(self) -> None:
        # 1. Phishing email -> High Risk
        r_email = self.client.post(
            "/api/analyze/email",
            json={
                "sender": "Microsoft Alert <support@micros0ft-verify.xyz>",
                "subject": "Urgent password reset required",
                "content": (
                    "Account will be suspended within 2 hours. Verify your password at "
                    "http://micros0ft-verify.xyz/signin"
                ),
            },
        )
        self.assertEqual(r_email.status_code, 200)
        email_data = r_email.json()
        self.assertEqual(email_data["risk_level"], "High Risk")
        self.assertFalse(email_data["stored_raw_content"])
        self.assertIn("disclaimer", email_data)

        # 2. Normal SMS -> Low Risk
        r_sms = self.client.post(
            "/api/analyze/sms",
            json={"content": "Hi, your library book is ready for pickup today."},
        )
        self.assertEqual(r_sms.status_code, 200)
        self.assertEqual(r_sms.json()["risk_level"], "Low Risk")

        # 3. Shortened URL -> Medium Risk
        r_url = self.client.post(
            "/api/analyze/url",
            json={"url": "https://bit.ly/3xY9zDemo"},
        )
        self.assertEqual(r_url.status_code, 200)
        url_data = r_url.json()
        self.assertEqual(url_data["risk_level"], "Medium Risk")
        self.assertTrue(url_data["urls_analyzed"][0]["is_shortened"])

        # 4. Dashboard aggregates match 3 scans
        dash = self.client.get("/api/dashboard")
        self.assertEqual(dash.status_code, 200)
        d = dash.json()
        self.assertEqual(d["total_analyses"], 3)
        self.assertEqual(d["high_risk_count"], 1)
        self.assertEqual(d["medium_risk_count"], 1)
        self.assertEqual(d["low_risk_count"], 1)

        # 5. History filters work
        hist_email = self.client.get("/api/history?analysis_type=email")
        self.assertEqual(hist_email.status_code, 200)
        self.assertEqual(hist_email.json()["count"], 1)

        hist_high = self.client.get("/api/history?risk_level=High%20Risk")
        self.assertEqual(hist_high.status_code, 200)
        self.assertEqual(hist_high.json()["count"], 1)

    def test_empty_and_invalid_inputs_return_consistent_errors(self) -> None:
        # Empty whitespace email
        r1 = self.client.post("/api/analyze/email", json={"content": "   "})
        self.assertEqual(r1.status_code, 400)
        self.assertEqual(r1.json()["error"], "Validation Error")

        # Empty SMS
        r2 = self.client.post("/api/analyze/sms", json={"content": ""})
        self.assertEqual(r2.status_code, 400)

        # Invalid URL syntax
        r3 = self.client.post("/api/analyze/url", json={"url": "not_a_valid_url"})
        self.assertEqual(r3.status_code, 400)

        # Disallowed javascript scheme
        r4 = self.client.post("/api/analyze/url", json={"url": "javascript:alert(1)"})
        self.assertEqual(r4.status_code, 400)

        # Wrong JSON type (integer instead of string)
        r5 = self.client.post("/api/analyze/sms", json={"content": 12345})
        self.assertEqual(r5.status_code, 422)
        self.assertIn("detail", r5.json())

        # Malformed JSON body
        r6 = self.client.post(
            "/api/analyze/email",
            content=b"{bad json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(r6.status_code, 422)

    def test_long_message_limits_enforced(self) -> None:
        too_long_sms = "A" * 2500
        r_sms = self.client.post("/api/analyze/sms", json={"content": too_long_sms})
        self.assertEqual(r_sms.status_code, 400)

        too_long_url = "https://example.com/" + ("a" * 2100)
        r_url = self.client.post("/api/analyze/url", json={"url": too_long_url})
        self.assertEqual(r_url.status_code, 400)


if __name__ == "__main__":
    unittest.main()

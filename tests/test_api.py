"""Integration tests for SafeLink AI FastAPI endpoints, QR, i18n, and privacy controls."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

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
        self.assertNotIn("view-demo-mode", res.text)
        self.assertNotIn("nav_demo_mode", res.text)
        self.assertEqual(self.client.get("/frontend/network_bg.js").status_code, 200)
        self.assertEqual(self.client.get("/frontend/i18n.js").status_code, 200)
        self.assertEqual(self.client.get("/frontend/style.css").status_code, 200)
        self.assertEqual(self.client.get("/frontend/script.js").status_code, 200)
        self.assertEqual(self.client.get("/frontend/v2_modules.js").status_code, 200)
        self.assertEqual(self.client.get("/frontend/nextlevel.js").status_code, 200)
        pres = self.client.get("/presentation")
        self.assertEqual(pres.status_code, 200)
        self.assertIn("Judge Presentation Mode", pres.text)
        self.assertEqual(self.client.get("/presentation-assets/style.css").status_code, 200)
        self.assertEqual(self.client.get("/presentation-assets/script.js").status_code, 200)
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
        self.assertIn("attachment_indicators", email_data)
        self.assertIn("sender_mismatch", email_data)

        # 2. Normal SMS -> Low Risk
        r_sms = self.client.post(
            "/api/analyze/sms",
            json={"content": "Hi, your library book is ready for pickup today.", "check_threat_intel": False},
        )
        self.assertEqual(r_sms.status_code, 200)
        sms_data = r_sms.json()
        self.assertEqual(sms_data["risk_level"], "Low Risk")
        self.assertIn("detected_input_language", sms_data)

        # 3. Shortened URL -> Medium Risk (31-60)
        r_url = self.client.post(
            "/api/analyze/url",
            json={"url": "https://bit.ly/3xY9zDemo", "check_threat_intel": False},
        )
        self.assertEqual(r_url.status_code, 200)
        url_data = r_url.json()
        self.assertEqual(url_data["risk_level"], "Medium Risk")
        self.assertIn("ssl_status", url_data["urls_analyzed"][0])
        self.assertIn("domain_age_note", url_data["urls_analyzed"][0])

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

        # Dashboard matches 4 scans and real activity series / safe_urls / suspicious_messages
        d = self.client.get("/api/dashboard").json()
        self.assertEqual(d["total_analyses"], 4)
        self.assertEqual(d["high_risk_count"], 2)
        self.assertEqual(d["medium_risk_count"], 1)
        self.assertEqual(d["low_risk_count"], 1)
        self.assertIn("safe_urls_count", d)
        self.assertIn("suspicious_messages_count", d)
        self.assertIn("urls_scanned_count", d)
        self.assertIn("high_risk_messages_count", d)
        self.assertGreaterEqual(d["urls_scanned_count"], 1)
        self.assertGreaterEqual(d["high_risk_messages_count"], 1)
        self.assertTrue(isinstance(d["activity_series"], list) and len(d["activity_series"]) >= 1)
        self.assertTrue(isinstance(d["weekly_series"], list) and len(d["weekly_series"]) >= 1)
        self.assertTrue(isinstance(d["recent_threats"], list) and len(d["recent_threats"]) >= 1)

        d7 = self.client.get("/api/dashboard?days=7").json()
        self.assertEqual(d7["total_analyses"], 4)
        self.assertEqual(d7["days_window"], 7)

        # History search query filtering and PDF report download
        search_qr = self.client.get("/api/history?search=qr&days=7").json()
        self.assertGreaterEqual(search_qr["count"], 1)
        self.assertEqual(self.client.get("/api/history?search=NONEXISTENT_QUERY_XYZ").json()["count"], 0)

        pdf_resp = self.client.get("/api/reports/pdf?days=7")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.headers.get("content-type"), "application/pdf")
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf_resp.content.rstrip().endswith(b"%%EOF"))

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

        qr_bytes = (settings.STATIC_DIR / "demo_qr_phish.png").read_bytes()
        r_qr_hi = self.client.post(
            "/api/analyze/qr",
            files={"file": ("demo_qr_phish.png", qr_bytes, "image/png")},
            data={"language": "hi", "check_threat_intel": "false"},
        )
        self.assertEqual(r_qr_hi.status_code, 200)
        self.assertIn("QR", r_qr_hi.json()["qr_details"]["safety_warning"])
        self.assertNotIn("Do NOT open", r_qr_hi.json()["qr_details"]["safety_warning"])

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
        self.assertIn(r_scan.json()["severity_tier"], ("Safe", "Suspicious", "High Risk", "Critical Risk"))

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

    def test_favicon_cors_and_unverified_url_history_persistence(self) -> None:
        fav = self.client.get("/favicon.ico")
        self.assertEqual(fav.status_code, 200)

        cors_res = self.client.get(
            "/api/health",
            headers={"Origin": "https://demo-session.trycloudflare.com"},
        )
        self.assertEqual(cors_res.status_code, 200)
        self.assertEqual(
            cors_res.headers.get("access-control-allow-origin"),
            "https://demo-session.trycloudflare.com",
        )

        # Unverified low-risk URL must NOT increment safe_urls_count and must store severity_tier='Unverified'
        r_unv = self.client.post(
            "/api/analyze/url",
            json={"url": "https://neutral-example-portal.org/docs", "check_threat_intel": False},
        )
        self.assertEqual(r_unv.status_code, 200)
        self.assertEqual(r_unv.json()["severity_tier"], "Unverified")

        d1 = self.client.get("/api/dashboard").json()
        self.assertEqual(d1["urls_scanned_count"], 1)
        self.assertEqual(d1["safe_urls_count"], 0)

        hist = self.client.get("/api/history").json()["items"]
        self.assertEqual(hist[0]["severity_tier"], "Unverified")

        # Allowlisted trusted domain increments safe_urls_count
        r_safe = self.client.post(
            "/api/analyze/url",
            json={"url": "https://learn.microsoft.com/en-us/azure/", "check_threat_intel": False},
        )
        self.assertEqual(r_safe.status_code, 200)
        self.assertEqual(r_safe.json()["severity_tier"], "Safe")
        d2 = self.client.get("/api/dashboard").json()
        self.assertEqual(d2["urls_scanned_count"], 2)
        self.assertEqual(d2["safe_urls_count"], 1)

    def test_edge_case_ids_nulls_json_idn_and_ipv6(self) -> None:
        # Out-of-range / non-positive record IDs return 422 instead of SQLite OverflowError
        self.assertEqual(self.client.delete("/api/history/0").status_code, 422)
        self.assertEqual(self.client.delete("/api/history/999999999999999999999999").status_code, 422)

        # Malformed JSON returns structured 422
        bad_json = self.client.post(
            "/api/analyze/url",
            content=b"{bad-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(bad_json.status_code, 422)

        # Null optional fields on email analyze succeed cleanly
        null_email = self.client.post(
            "/api/analyze/email",
            json={"content": "hello team sprint meeting tomorrow", "subject": None, "sender": None, "language": None, "check_threat_intel": False},
        )
        self.assertEqual(null_email.status_code, 200)

        # Unicode Cyrillic homograph URL and IPv6 host handled cleanly
        idn_res = self.client.post(
            "/api/analyze/url",
            json={"url": "https://m\u0456crosoft.com/login", "check_threat_intel": False},
        )
        self.assertEqual(idn_res.status_code, 200)
        self.assertEqual(idn_res.json()["risk_level"], "High Risk")

        v6_res = self.client.post(
            "/api/analyze/url",
            json={"url": "http://[::1]:8000/admin", "check_threat_intel": False},
        )
        self.assertEqual(v6_res.status_code, 200)
        self.assertEqual(v6_res.json()["risk_level"], "High Risk")


if __name__ == "__main__":
    unittest.main()

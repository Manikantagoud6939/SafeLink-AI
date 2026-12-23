"""Automated security verification tests for SafeLink AI."""

from __future__ import annotations

import os
import re
import socket
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from backend.api import create_app
from config import settings


class TestSafeLinkSecurity(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_security_headers_present(self) -> None:
        res_page = self.client.get("/")
        self.assertEqual(res_page.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res_page.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res_page.headers.get("referrer-policy"), "no-referrer")
        self.assertIn("default-src 'self'", res_page.headers.get("content-security-policy", ""))
        self.assertEqual(self.client.get("/api/health").headers.get("cache-control"), "no-store")

    def test_rate_limiting_enforced_with_429(self) -> None:
        fd, rl_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            rl_app = create_app(db_path=rl_db, rate_limit_enabled=True, rate_limit_per_min=2)
            rl_client = TestClient(rl_app)
            self.assertEqual(
                rl_client.post("/api/analyze/sms", json={"content": "Hello one", "check_threat_intel": False}).status_code,
                200,
            )
            self.assertEqual(
                rl_client.post("/api/analyze/sms", json={"content": "Hello two", "check_threat_intel": False}).status_code,
                200,
            )
            blocked = rl_client.post("/api/analyze/sms", json={"content": "Hello three", "check_threat_intel": False})
            self.assertEqual(blocked.status_code, 429)
            self.assertIn("Retry-After", blocked.headers)

            # Verify X-Forwarded-For cannot spoof rate limiting when trust_proxy_headers=False
            spoofed = rl_client.post(
                "/api/analyze/sms",
                json={"content": "Spoof attempt", "check_threat_intel": False},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            self.assertEqual(spoofed.status_code, 429)

            # When behind trusted local proxy, distinct forwarded IPs get independent buckets
            proxy_app = create_app(
                db_path=rl_db,
                rate_limit_enabled=True,
                rate_limit_per_min=1,
                trust_proxy_headers=True,
            )
            proxy_client = TestClient(proxy_app)
            self.assertEqual(
                proxy_client.post(
                    "/api/analyze/sms",
                    json={"content": "User A", "check_threat_intel": False},
                    headers={"X-Forwarded-For": "198.51.100.1"},
                ).status_code,
                200,
            )
            self.assertEqual(
                proxy_client.post(
                    "/api/analyze/sms",
                    json={"content": "User B", "check_threat_intel": False},
                    headers={"X-Forwarded-For": "198.51.100.2"},
                ).status_code,
                200,
            )
        finally:
            if os.path.exists(rl_db):
                os.unlink(rl_db)

    def test_request_body_and_qr_upload_size_limits(self) -> None:
        oversized_payload = {"content": "X" * (settings.MAX_REQUEST_BODY_BYTES + 1024)}
        res = self.client.post("/api/analyze/email", json=oversized_payload)
        self.assertEqual(res.status_code, 413)

        oversized_qr = b"A" * (settings.MAX_QR_IMAGE_BYTES + 64)
        res_qr = self.client.post(
            "/api/analyze/qr",
            files={"file": ("big.png", oversized_qr, "image/png")},
        )
        self.assertIn(res_qr.status_code, (400, 413))

    def test_null_byte_and_sql_injection_protection(self) -> None:
        self.assertEqual(self.client.post("/api/analyze/sms", json={"content": "Urgent\x00OTP"}).status_code, 400)
        sqli = "'; DROP TABLE analysis_history; --"
        self.assertEqual(
            self.client.post("/api/analyze/email", json={"content": sqli, "check_threat_intel": False}).status_code,
            200,
        )
        self.assertEqual(self.client.get("/api/history?analysis_type=email'%20OR%201=1--").status_code, 422)
        self.assertEqual(self.client.get("/api/history?search=' OR 1=1 --").json()["count"], 0)
        self.assertEqual(self.client.get("/api/dashboard").json()["total_analyses"], 1)

    def test_optional_api_token_authentication_guard(self) -> None:
        with patch.object(settings, "API_AUTH_TOKEN", "test-secret-token-123"):
            denied = self.client.get("/api/dashboard")
            self.assertEqual(denied.status_code, 401)
            allowed = self.client.get("/api/dashboard", headers={"X-API-Key": "test-secret-token-123"})
            self.assertEqual(allowed.status_code, 200)
            self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_zero_network_execution_when_scanning_urls_and_qr(self) -> None:
        def forbid_network(*_args, **_kwargs):
            raise AssertionError("Network call attempted during offline scan!")

        qr_bytes = (settings.STATIC_DIR / "demo_qr_phish.png").read_bytes()
        with patch.object(socket, "create_connection", side_effect=forbid_network), patch.object(
            socket, "getaddrinfo", side_effect=forbid_network
        ):
            r_url = self.client.post(
                "/api/analyze/url",
                json={"url": "http://micros0ft-evil-test.xyz/login?payload=1", "check_threat_intel": False},
            )
            self.assertEqual(r_url.status_code, 200)
            r_qr = self.client.post(
                "/api/analyze/qr",
                files={"file": ("demo.png", qr_bytes, "image/png")},
                data={"check_threat_intel": "false"},
            )
            self.assertEqual(r_qr.status_code, 200)

    def test_privacy_guarantee_raw_messages_never_stored_in_sqlite(self) -> None:
        secret_email = "PRIVATE_BODY_SECRET_991827"
        secret_sms = "MY_SECRET_OTP_554433"
        secret_url_tok = "ACCESS_TOKEN_CONFIDENTIAL_8822"

        self.client.post(
            "/api/analyze/email",
            json={"content": f"Urgent verify password {secret_email} http://evil.xyz", "check_threat_intel": False},
        )
        self.client.post(
            "/api/analyze/sms",
            json={"content": f"Reply with OTP {secret_sms}", "check_threat_intel": False},
        )
        self.client.post(
            "/api/analyze/url",
            json={"url": f"https://evil-login.xyz/auth?token={secret_url_tok}", "check_threat_intel": False},
        )

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT * FROM analysis_history").fetchall()
        conn.close()

        self.assertEqual(len(rows), 3)
        serialized = str(rows)
        self.assertNotIn(secret_email, serialized)
        self.assertNotIn(secret_sms, serialized)
        self.assertNotIn(secret_url_tok, serialized)

    def test_frontend_js_avoids_unsafe_innerhtml(self) -> None:
        targets = [
            Path(settings.FRONTEND_DIR) / name
            for name in ("script.js", "i18n.js", "v2_modules.js", "network_bg.js", "nextlevel.js", "v3_modules.js", "hybrid_premium.js", "world_map_data.js", "threat_map.js")
        ] + [
            Path(settings.PRESENTATION_SITE_DIR) / "script.js",
            Path(settings.STATIC_DIR) / "sw.js",
        ]
        for js_path in targets:
            js_text = js_path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"\.\s*(?:innerHTML|outerHTML)\b|insertAdjacentHTML\s*\(", js_text)
            )
            self.assertNotIn("document.write", js_text)
            self.assertNotIn("eval(", js_text)


if __name__ == "__main__":
    unittest.main()

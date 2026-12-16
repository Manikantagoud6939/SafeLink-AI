"""Automated security verification tests for SafeLink AI.

Tests cover:
1. Input sanitization & null-byte rejection
2. HTTP request size limits (413 Payload Too Large)
3. XSS resistance (backend safe handling + no unsafe innerHTML in frontend JS)
4. SQL injection resistance on SQLite parameterized queries
5. Zero network execution guarantee when inspecting malicious URLs
6. Privacy guarantee confirming raw message bodies and URL secrets are NOT stored in SQLite
7. Security HTTP response headers
"""

from __future__ import annotations

import os
import re
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.api import create_app
from config import settings


class TestSafeLinkSecurity(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path)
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

        res_api = self.client.get("/api/health")
        self.assertEqual(res_api.headers.get("cache-control"), "no-store")

    def test_request_body_size_limit_returns_413(self) -> None:
        oversized_payload = {"content": "X" * (settings.MAX_REQUEST_BODY_BYTES + 1024)}
        res = self.client.post("/api/analyze/email", json=oversized_payload)
        self.assertEqual(res.status_code, 413)
        self.assertEqual(res.json()["error"], "Payload Too Large")

    def test_null_byte_injection_rejected(self) -> None:
        res = self.client.post("/api/analyze/sms", json={"content": "Urgent\x00OTP"})
        self.assertEqual(res.status_code, 400)

    def test_sql_injection_payloads_do_not_corrupt_sqlite(self) -> None:
        # Attempt SQLi via content and via query parameters
        sqli = "'; DROP TABLE analysis_history; --"
        r1 = self.client.post("/api/analyze/email", json={"content": sqli})
        self.assertEqual(r1.status_code, 200)

        r2 = self.client.get("/api/history?analysis_type=email'%20OR%201=1--")
        self.assertEqual(r2.status_code, 422)

        # Verify table still exists and holds valid rows
        dash = self.client.get("/api/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertEqual(dash.json()["total_analyses"], 1)

    def test_zero_network_execution_on_url_and_message_scans(self) -> None:
        """Prove URL analysis never performs DNS lookups, TCP connects, or HTTP calls."""
        def forbid_network(*_args, **_kwargs):
            raise AssertionError("Network call attempted during static URL analysis!")

        with patch.object(socket, "create_connection", side_effect=forbid_network), patch.object(
            socket, "getaddrinfo", side_effect=forbid_network
        ):
            r_url = self.client.post(
                "/api/analyze/url",
                json={"url": "http://micros0ft-evil-test.xyz/login?payload=1"},
            )
            self.assertEqual(r_url.status_code, 200)

            r_email = self.client.post(
                "/api/analyze/email",
                json={"content": "Verify immediately at https://bit.ly/NoOutboundCall"},
            )
            self.assertEqual(r_email.status_code, 200)

    def test_privacy_guarantee_raw_messages_never_stored_in_sqlite(self) -> None:
        secret_email_token = "PRIVATE_USER_BODY_SECRET_991827"
        secret_sms_otp = "MY_SECRET_OTP_554433"
        secret_url_token = "ACCESS_TOKEN_CONFIDENTIAL_8822"

        self.client.post(
            "/api/analyze/email",
            json={"content": f"Urgent verify password {secret_email_token} http://evil.xyz"},
        )
        self.client.post(
            "/api/analyze/sms",
            json={"content": f"Reply with OTP {secret_sms_otp}"},
        )
        self.client.post(
            "/api/analyze/url",
            json={"url": f"https://evil-login.xyz/auth?token={secret_url_token}"},
        )

        # Inspect raw SQLite rows directly
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT * FROM analysis_history").fetchall()
        conn.close()

        self.assertEqual(len(rows), 3)
        serialized_db = str(rows)
        self.assertNotIn(secret_email_token, serialized_db)
        self.assertNotIn(secret_sms_otp, serialized_db)
        self.assertNotIn(secret_url_token, serialized_db)

    def test_frontend_js_avoids_unsafe_innerhtml(self) -> None:
        js_path = Path(settings.FRONTEND_DIR) / "script.js"
        js_text = js_path.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"\.\s*(?:innerHTML|outerHTML)\b|insertAdjacentHTML\s*\(", js_text)
        )
        self.assertNotIn("document.write", js_text)
        self.assertNotIn("eval(", js_text)


if __name__ == "__main__":
    unittest.main()

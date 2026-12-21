"""Tests for SafeLink 2.0 Advanced Add-On modules and API endpoints."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import qrcode
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ai.ai_detector import deduplicate_reasons
from ai.screenshot_analyzer import get_ocr_capabilities
from backend.api import create_app
from config import settings
from security.redaction import redact_sensitive_text


def _make_qr_png(payload: str) -> bytes:
    img = qrcode.make(payload)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestSafeLinkV2Modules(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_reason_deduplication_prevents_double_counting(self) -> None:
        reasons = [
            {"category": "Domain Spoofing", "title": "Lookalike domain", "score_impact": 30},
            {"category": "Brand Impersonation", "title": "Lookalike domain", "score_impact": 20},
            {"category": "Urgency & Pressure", "title": "Urgent deadline", "score_impact": 15},
        ]
        deduped, removed = deduplicate_reasons(reasons)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(removed, 20)
        self.assertEqual(max(r["score_impact"] for r in deduped), 30)

    def test_sensitive_redaction_utility(self) -> None:
        raw = "Email alice@example.com OTP 482910 UPI refund.help@ybl phone +91 9876543210 card 4111 2222 3333 4444"
        masked = redact_sensitive_text(raw)
        self.assertNotIn("482910", masked)
        self.assertNotIn("alice@example.com", masked)
        self.assertNotIn("refund.help@ybl", masked)
        self.assertNotIn("9876543210", masked)
        self.assertNotIn("4111 2222 3333 4444", masked)
        self.assertIn("a***@example.com", masked)
        self.assertIn("r***@ybl", masked)

    def test_domain_intelligence_lookalike_and_redirect(self) -> None:
        res = self.client.post(
            "/api/analyze/domain",
            json={"url": "https://onlinesb1-kyc-update.xyz/auth?redirect=http://198.51.100.42/login", "check_threat_intel": False},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["analysis_type"], "domain")
        self.assertGreaterEqual(data["risk_score"], 50)
        self.assertIn("domain_intel", data)
        self.assertFalse(data["domain_intel"]["active_http_redirect_check"])
        self.assertEqual(len(data["domain_intel"]["static_redirect_chain"]), 1)
        self.assertIn("detection_method", data)
        self.assertIn("confidence_info", data)
        self.assertEqual(data["analysis_source"], "local_offline")

        safe_res = self.client.post(
            "/api/analyze/domain",
            json={"url": "https://learn.microsoft.com/en-us/defender/", "check_threat_intel": False},
        )
        self.assertEqual(safe_res.status_code, 200)
        self.assertEqual(safe_res.json()["severity_tier"], "Safe")

    def test_email_auth_never_claims_verified_when_missing(self) -> None:
        empty = self.client.post("/api/analyze/email-auth", json={"raw_headers": ""})
        self.assertEqual(empty.status_code, 200)
        d_empty = empty.json()["email_auth_details"]
        self.assertFalse(d_empty["authentication_verified"])
        self.assertEqual(d_empty["overall_status"], "unavailable")
        self.assertEqual(d_empty["spf"]["status"], "missing")
        self.assertIsNone(empty.json()["confidence_info"]["value"])

        spoof = (
            "From: Microsoft Support <alert@microsoft.com>\n"
            "Reply-To: attacker@scam-domain.xyz\n"
            "Return-Path: <bounce@evil-sender.top>\n"
            "Authentication-Results: spf=fail; dkim=none; dmarc=fail\n"
        )
        fail_res = self.client.post("/api/analyze/email-auth", json={"raw_headers": spoof})
        self.assertEqual(fail_res.status_code, 200)
        d_fail = fail_res.json()["email_auth_details"]
        self.assertTrue(d_fail["sender_mismatch"])
        self.assertEqual(d_fail["overall_status"], "failed")
        self.assertEqual(d_fail["spf"]["status"], "fail")
        self.assertEqual(d_fail["dmarc"]["status"], "fail")
        self.assertGreaterEqual(fail_res.json()["risk_score"], 61)

    def test_smart_qr_upi_payment_decoding(self) -> None:
        qr_bytes = _make_qr_png("upi://pay?pa=cashback-refund@oksbi&am=15000&cu=INR&tn=PrizeRefund")
        res = self.client.post(
            "/api/analyze/qr",
            files={"file": ("upi.png", qr_bytes, "image/png")},
            data={"check_threat_intel": "false"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["qr_details"]["payload_type"], "upi_payment")
        self.assertFalse(data["qr_details"]["auto_opened"])
        self.assertFalse(data["qr_details"]["payment_initiated"])
        self.assertEqual(data["qr_details"]["upi_details"]["payee_vpa"], "cashback-refund@oksbi")
        self.assertGreaterEqual(data["risk_score"], 61)

    def test_screenshot_ocr_and_upload_validation(self) -> None:
        bad = self.client.post(
            "/api/analyze/screenshot",
            files={"file": ("bad.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "image/svg+xml")},
        )
        self.assertEqual(bad.status_code, 400)

        ocr_sample = Path(
            r"C:\Users\manik\.gemini\antigravity\brain\a87c6b00-e0bd-44b2-9f32-3dd84b713476\scratch\ocr_test.png"
        )
        caps = get_ocr_capabilities()
        if ocr_sample.exists() and caps["available"]:
            res = self.client.post(
                "/api/analyze/screenshot",
                files={"file": ("ocr_test.png", ocr_sample.read_bytes(), "image/png")},
                data={"check_threat_intel": "false"},
            )
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertIn("OTP", data["ocr_details"]["extracted_text"].upper())
            self.assertFalse(data["ocr_details"]["stored_image"])
            self.assertGreaterEqual(data["risk_score"], 61)

    def test_call_transcript_en_hi_te_and_txt_upload(self) -> None:
        samples = [
            "CBI officer: You are under digital arrest. Do not disconnect. Transfer money to safe account immediately.",
            "नमस्ते, मैं बैंक अधिकारी बोल रहा हूँ। आपका खाता फ्रीज होने वाला है। कॉल मत काटो और अपना ओटीपी अभी बताएं।",
            "నమస్కారం, నేను బ్యాంకు అధికారి మాట్లాడుతున్నాను. మీ ఖాతా బ్లాక్ అవుతుంది. కాల్ కట్ చేయవద్దు మరియు మీ ఓటీపీ వెంటనే చెప్పండి.",
        ]
        for txt in samples:
            res = self.client.post(
                "/api/analyze/call-transcript",
                json={"transcript": txt, "check_threat_intel": False},
            )
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertFalse(data["live_call_detection"])
            self.assertGreaterEqual(data["risk_score"], 61)

        upload = self.client.post(
            "/api/analyze/transcript-file",
            files={"file": ("call.txt", samples[0].encode("utf-8"), "text/plain")},
            data={"check_threat_intel": "false"},
        )
        self.assertEqual(upload.status_code, 200)

        bad_ext = self.client.post(
            "/api/analyze/transcript-file",
            files={"file": ("malware.exe", b"MZtest", "application/octet-stream")},
        )
        self.assertEqual(bad_ext.status_code, 400)

    def test_upi_and_job_lottery_modules(self) -> None:
        upi = self.client.post(
            "/api/analyze/upi",
            json={
                "upi_id": "instant-refund-help@ybl",
                "text": "Enter your UPI PIN to receive cashback refund of Rs 5000 immediately.",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(upi.status_code, 200)
        self.assertFalse(upi.json()["payment_initiated"])
        self.assertGreaterEqual(upi.json()["risk_score"], 61)

        job = self.client.post(
            "/api/analyze/job-lottery",
            json={
                "content": "Work from home! Earn Rs 5000 daily liking YouTube videos. Pay registration fee upfront on Telegram.",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(job.status_code, 200)
        self.assertGreaterEqual(job.json()["risk_score"], 61)

    def test_single_scan_pdf_privacy_opt_in_and_incident_report(self) -> None:
        secret = "TOP_SECRET_PRIVATE_BODY_776655"
        pdf_default = self.client.post(
            "/api/reports/analysis-pdf",
            json={
                "analysis_type": "email",
                "risk_score": 82,
                "severity_tier": "High Risk",
                "summary": "High risk phishing email.",
                "reasons": [{"category": "Urgency", "title": "Urgent", "severity": "high"}],
                "recommendations": ["Do not click links."],
                "include_raw": False,
                "raw_content": secret,
            },
        )
        self.assertEqual(pdf_default.status_code, 200)
        self.assertTrue(pdf_default.content.startswith(b"%PDF-1.4"))
        self.assertNotIn(secret.encode("ascii"), pdf_default.content)

        pdf_opt_in = self.client.post(
            "/api/reports/analysis-pdf",
            json={
                "analysis_type": "email",
                "risk_score": 82,
                "severity_tier": "High Risk",
                "summary": "High risk phishing email.",
                "include_raw": True,
                "raw_content": secret,
            },
        )
        self.assertEqual(pdf_opt_in.status_code, 200)
        self.assertIn(secret.encode("ascii"), pdf_opt_in.content)

        inc = self.client.post(
            "/api/incidents/generate",
            json={
                "analysis_type": "upi",
                "risk_score": 88,
                "severity_tier": "Critical Risk",
                "summary": "Fake refund UPI scam attempt.",
                "user_notes": "Caller asked OTP 998877 from alice@example.com",
            },
        )
        self.assertEqual(inc.status_code, 200)
        inc_data = inc.json()
        self.assertFalse(inc_data["auto_submitted_to_authorities"])
        self.assertNotIn("998877", inc_data["redacted_notes"])

        inc_pdf = self.client.post(
            "/api/incidents/pdf",
            json={"analysis_type": "upi", "risk_score": 88, "severity_tier": "Critical Risk", "summary": "Test"},
        )
        self.assertEqual(inc_pdf.status_code, 200)
        self.assertTrue(inc_pdf.content.startswith(b"%PDF-1.4"))

    def test_feedback_redaction_no_autoretrain_and_admin_token_guard(self) -> None:
        fb = self.client.post(
            "/api/feedback",
            json={
                "analysis_type": "sms",
                "predicted_label": "Legitimate",
                "user_label": "phishing",
                "privacy_consent": True,
                "note": "Asked OTP 112233 via scam@ybl",
            },
        )
        self.assertEqual(fb.status_code, 200)
        fb_data = fb.json()
        self.assertFalse(fb_data["auto_retrain_triggered"])
        fid = fb_data["id"]

        # Verify SQLite redacted the note
        conn = sqlite3.connect(self.db_path)
        note_row = conn.execute("SELECT redacted_note FROM user_feedback WHERE id = ?", (fid,)).fetchone()
        conn.close()
        self.assertNotIn("112233", note_row[0])

        # Open demo mode works when SAFELINK_ADMIN_TOKEN is unset
        with patch.object(settings, "ADMIN_AUTH_TOKEN", ""):
            ov = self.client.get("/api/admin/overview")
            self.assertEqual(ov.status_code, 200)
            self.assertFalse(ov.json()["auto_retrain_enabled"])
            self.assertFalse(ov.json()["raw_private_submissions_exposed"])

            rev = self.client.post(
                f"/api/admin/feedback/{fid}/review",
                json={"status": "approved", "reviewer_note": "Confirmed scam"},
            )
            self.assertEqual(rev.status_code, 200)
            self.assertEqual(rev.json()["review_status"], "approved")
            self.assertFalse(rev.json()["auto_retrain_triggered"])

        # Token-protected mode rejects unauthenticated calls
        with patch.object(settings, "ADMIN_AUTH_TOKEN", "admin-secret-999"):
            self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)
            self.assertEqual(self.client.get("/api/admin/feedback").status_code, 401)
            self.assertEqual(self.client.get("/api/admin/feedback/export?format=csv").status_code, 401)
            self.assertEqual(
                self.client.get("/api/admin/overview", headers={"X-Admin-Token": "admin-secret-999"}).status_code,
                200,
            )
            # Export verified dataset (approved-only + CSV formula neutralization)
            fb_pending = self.client.post(
                "/api/feedback",
                json={"analysis_type": "url", "user_label": "legitimate", "privacy_consent": True, "note": "=SUM(A1:A2)"},
            ).json()["id"]
            exp_json = self.client.get(
                "/api/admin/feedback/export?format=json",
                headers={"X-Admin-Token": "admin-secret-999"},
            )
            self.assertEqual(exp_json.status_code, 200)
            self.assertEqual(exp_json.json()["count"], 1)  # only approved #1, excludes pending
            self.assertFalse(exp_json.json()["auto_retrain_enabled"])
            self.assertFalse(exp_json.json()["raw_private_messages_included"])

            self.client.post(
                f"/api/admin/feedback/{fb_pending}/review",
                headers={"X-Admin-Token": "admin-secret-999"},
                json={"status": "approved", "reviewer_note": "Verified safe"},
            )
            exp_csv = self.client.get(
                "/api/admin/feedback/export?format=csv",
                headers={"X-Admin-Token": "admin-secret-999"},
            )
            self.assertEqual(exp_csv.status_code, 200)
            self.assertIn("'=SUM(A1:A2)", exp_csv.text)

    def test_upi_support_impersonation_and_embedded_qr_in_screenshot(self) -> None:
        sup = self.client.post(
            "/api/analyze/upi",
            json={
                "text": "Call PhonePe customer care helpline immediately and install AnyDesk to unlock your wallet refund.",
                "check_threat_intel": False,
            },
        )
        self.assertEqual(sup.status_code, 200)
        self.assertGreaterEqual(sup.json()["risk_score"], 50)
        self.assertTrue(
            any("Support Impersonation" in r["title"] for r in sup.json()["reasons"])
        )

        # Embedded QR code inside screenshot (UPI QR payload)
        qr_img = _make_qr_png("upi://pay?pa=refund-care@oksbi&am=8500&cu=INR&tn=CashbackRefund")
        ss_qr = self.client.post(
            "/api/analyze/screenshot",
            files={"file": ("upi_shot.png", qr_img, "image/png")},
            data={"check_threat_intel": "false"},
        )
        self.assertEqual(ss_qr.status_code, 200)
        data = ss_qr.json()
        self.assertTrue(data["ocr_details"]["embedded_qr_detected"])
        self.assertGreaterEqual(data["risk_score"], 31)
        self.assertEqual(data["upi_details"]["payee_vpa"], "refund-care@oksbi")


if __name__ == "__main__":
    unittest.main()

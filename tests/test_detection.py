"""Unit tests for SafeLink AI threat detection, keyword highlighting, and threat intel."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

import httpx

from ai.ai_detector import ThreatIntelligenceService, classify_risk_score
from ai.phishing_detector import extract_keyword_highlights
from ai.threat_intel import ThreatIntelligenceClient
from ai.url_analyzer import analyze_url, extract_urls


class TestThreatDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ThreatIntelligenceService()

    def test_normal_email_stays_low_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="Engineering Weekly <digest@contoso.com>",
            subject="Weekly Project Sync Notes",
            content=(
                "Hi team, please review our sprint planning guide on "
                "https://learn.microsoft.com/en-us/azure/ before Friday's meeting."
            ),
            check_threat_intel=False,
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertLessEqual(result["risk_score"], 30)
        self.assertTrue(result["ml_available"])
        self.assertIsNotNone(result["model_confidence"])

    def test_single_keyword_does_not_classify_as_phishing(self) -> None:
        """Requirement 5: Do not classify a message as phishing based only on one keyword."""
        samples = [
            ("email", "Hi team, URGENT reminder about Friday's standup room change to Room 204."),
            ("email", "Please review your password hygiene tips in the employee handbook."),
            ("sms", "Your verification OTP is 819204 for shopping checkout. Do NOT share it."),
        ]
        for channel, text in samples:
            res = self.engine.run_analysis(
                analysis_type=channel,
                content=text,
                check_threat_intel=False,
            )
            self.assertEqual(
                res["risk_level"],
                "Low Risk",
                f"Single-keyword false positive on {channel}: {text} -> {res['risk_score']}",
            )

    def test_phishing_email_m365_impersonation_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="Microsoft Security <alert@micros0ft-login-verify.xyz>",
            subject="URGENT: Action required within 2 hours",
            content=(
                "Dear User, unusual sign-in activity detected. Your ACCOUNT BLOCKED notice applies "
                "unless you VERIFY ACCOUNT and PASSWORD immediately: "
                "http://micros0ft-login-verify.xyz/oauth2/signin"
            ),
            check_threat_intel=False,
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 61)
        self.assertGreaterEqual(len(result["reasons"]), 3)
        self.assertGreaterEqual(len(result["highlights"]["highlighted_keywords"]), 2)
        self.assertEqual(len(result["highlights"]["highlighted_urls"]), 1)

    def test_bec_gift_card_and_wire_scam_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="CEO Office <exec@gmail.com>",
            subject="Urgent Microsoft vendor invoice payment",
            content=(
                "I am in a board meeting and cannot take calls. Please process an urgent invoice "
                "wire transfer today and buy 5 Apple gift cards. Keep this confidential."
            ),
            check_threat_intel=False,
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 61)

    def test_suspicious_sms_kyc_otp_and_delivery_scams(self) -> None:
        kyc_sms = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "URGENT KYC UPDATE: Your bank account is ACCOUNT BLOCKED today. "
                "Complete BANK VERIFICATION and reply with your 6-digit OTP at http://bit.ly/3xVerifyBank"
            ),
            check_threat_intel=False,
        )
        self.assertEqual(kyc_sms["risk_level"], "High Risk")
        self.assertGreaterEqual(kyc_sms["risk_score"], 61)

        delivery_sms = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "USPS Notice: Package delivery failed due to unpaid customs fee. "
                "Update payment within 12 hours at http://parcel-fee-update.click/pay"
            ),
            check_threat_intel=False,
        )
        self.assertEqual(delivery_sms["risk_level"], "High Risk")
        self.assertGreaterEqual(delivery_sms["risk_score"], 61)

    def test_legitimate_bank_otp_warning_not_flagged_as_scam(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "Your one-time verification code is 482910 for your sign-in. "
                "Do NOT share this OTP with anyone, including bank staff."
            ),
            check_threat_intel=False,
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertLessEqual(result["risk_score"], 30)

    def test_fraudulent_url_patterns_and_https_not_proof_of_safety(self) -> None:
        spoof = analyze_url("https://login.microsoftonline.com.verify-auth.xyz/oauth2/signin")
        self.assertEqual(spoof["risk_level"], "High Risk")
        self.assertTrue(spoof["uses_https"])
        self.assertTrue(any("HTTPS encrypts transit only" in f for f in spoof["flags"]))

        ip_url = analyze_url("http://198.51.100.42/login/verify")
        self.assertEqual(ip_url["risk_level"], "High Risk")

        at_url = analyze_url("https://microsoft.com@evil-phish.top/signin")
        self.assertEqual(at_url["risk_level"], "High Risk")

        idn_url = analyze_url("https://xn--microsft-b4a.com/login")
        self.assertEqual(idn_url["risk_level"], "High Risk")

    def test_shortened_and_official_urls(self) -> None:
        short = analyze_url("https://bit.ly/3VerifyNow")
        self.assertTrue(short["is_shortened"])
        self.assertEqual(short["risk_level"], "Medium Risk")

        safe = analyze_url("https://login.microsoftonline.com/common/oauth2/v2.0/authorize")
        self.assertEqual(safe["risk_level"], "Low Risk")
        self.assertTrue(safe["is_trusted_domain"])

    def test_keyword_highlight_spans(self) -> None:
        text = "URGENT: CLICK HERE to VERIFY ACCOUNT at http://evil-login.xyz/auth"
        hl = extract_keyword_highlights(text)
        labels = {item["keyword"] for item in hl["highlighted_keywords"]}
        self.assertIn("URGENT", labels)
        self.assertIn("CLICK HERE", labels)
        self.assertIn("VERIFY ACCOUNT", labels)
        self.assertEqual(len(hl["highlighted_urls"]), 1)

    def test_threat_intel_handles_api_timeout_safely(self) -> None:
        client = ThreatIntelligenceClient()
        with patch("ai.threat_intel.settings.GOOGLE_SAFE_BROWSING_API_KEY", "dummy-key"), patch(
            "ai.threat_intel.httpx.Client"
        ) as mock_http:
            ctx = MagicMock()
            ctx.post.side_effect = httpx.TimeoutException("Timed out")
            mock_http.return_value.__enter__.return_value = ctx
            res = client.check_urls(["https://example.com"], allow_external=True)
            self.assertEqual(res["providers"]["google_safe_browsing"], "unavailable")
            self.assertEqual(res["malicious_hits"], 0)

    def test_extract_urls_and_risk_boundaries(self) -> None:
        urls = extract_urls("Check hxxps://example[.]com/path, and https://learn.microsoft.com/azure).")
        self.assertEqual(urls, ["https://example.com/path", "https://learn.microsoft.com/azure"])

        self.assertEqual(classify_risk_score(0), "Low Risk")
        self.assertEqual(classify_risk_score(30), "Low Risk")
        self.assertEqual(classify_risk_score(31), "Medium Risk")
        self.assertEqual(classify_risk_score(60), "Medium Risk")
        self.assertEqual(classify_risk_score(61), "High Risk")
        self.assertEqual(classify_risk_score(100), "High Risk")


if __name__ == "__main__":
    unittest.main()

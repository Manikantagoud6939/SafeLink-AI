"""Unit tests for SafeLink AI threat detection, risk scoring, and false-positive control."""

from __future__ import annotations

import unittest

from ai.ai_detector import ThreatIntelligenceService, classify_risk_score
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
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertLess(result["risk_score"], 30)
        self.assertFalse(result["is_ml_model"])

    def test_false_positive_resistance_for_casual_gmail_mentioning_brand(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="Alex Friend <alex.dev@gmail.com>",
            subject="Coffee tomorrow?",
            content=(
                "Hey, I finally renewed my Microsoft 365 family subscription. "
                "Are you free for lunch tomorrow at 1 PM?"
            ),
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertLess(result["risk_score"], 30)

    def test_phishing_email_m365_impersonation_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="Microsoft Security <alert@micros0ft-login-verify.xyz>",
            subject="URGENT: Action required within 2 hours",
            content=(
                "Dear User, unusual sign-in activity was detected. Your account will be suspended "
                "within 2 hours unless you verify your password and MFA code immediately: "
                "http://micros0ft-login-verify.xyz/oauth2/signin"
            ),
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)
        self.assertGreaterEqual(len(result["reasons"]), 3)
        self.assertEqual(len(result["urls_analyzed"]), 1)

    def test_subtle_phishing_without_all_caps_still_caught(self) -> None:
        """Guard against false negatives on calmer credential-harvesting phishing."""
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="IT Support <helpdesk@office365-verify-portal.top>",
            subject="Mailbox verification notice",
            content=(
                "Your mailbox quota is locked and expires today. Please confirm your credentials "
                "at http://office365-verify-portal.top/signin to restore access."
            ),
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_bec_gift_card_and_wire_scam_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="email",
            sender="CEO Office <exec@gmail.com>",
            subject="Urgent Microsoft vendor invoice payment",
            content=(
                "I am in a board meeting and cannot take calls. Please process an urgent invoice "
                "wire transfer today and buy 5 Apple gift cards. Keep this confidential."
            ),
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_suspicious_sms_otp_scam_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "ALERT: Your bank account is temporarily locked. Reply with your 6-digit OTP "
                "immediately at http://bit.ly/3xBankVerify to prevent closure."
            ),
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_delivery_smishing_is_high_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "USPS Notice: Package delivery failed due to unpaid customs fee. "
                "Update payment within 12 hours at http://parcel-fee-update.click/pay"
            ),
        )
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_legitimate_bank_otp_warning_not_flagged_as_scam(self) -> None:
        """Real bank alerts say 'Do not share this OTP' and must not trigger OTP theft."""
        result = self.engine.run_analysis(
            analysis_type="sms",
            content=(
                "Your one-time verification code is 482910 for your sign-in. "
                "Do NOT share this OTP with anyone, including bank staff."
            ),
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertLess(result["risk_score"], 30)

    def test_legitimate_sms_appointment_is_low_risk(self) -> None:
        result = self.engine.run_analysis(
            analysis_type="sms",
            content="Reminder: Your appointment with Dr. Patel is tomorrow at 10:30 AM.",
        )
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertEqual(result["risk_score"], 0)

    def test_fraudulent_url_patterns(self) -> None:
        # Subdomain spoofing
        spoof = analyze_url("http://login.microsoftonline.com.verify-auth.xyz/oauth2/signin")
        self.assertEqual(spoof["risk_level"], "High Risk")
        self.assertFalse(spoof["uses_https"])

        # Raw IP URL with login path
        ip_url = analyze_url("http://198.51.100.42/login/verify")
        self.assertEqual(ip_url["risk_level"], "High Risk")

        # Userinfo '@' trick
        at_url = analyze_url("https://microsoft.com@evil-phish.top/signin")
        self.assertEqual(at_url["risk_level"], "High Risk")

        # Punycode IDN homograph
        idn_url = analyze_url("https://xn--microsft-b4a.com/login")
        self.assertEqual(idn_url["risk_level"], "High Risk")

    def test_shortened_urls_flagged(self) -> None:
        short = analyze_url("https://bit.ly/3VerifyNow")
        self.assertTrue(short["is_shortened"])
        self.assertGreaterEqual(short["risk_score"], 25)
        self.assertTrue(any("shortener" in f.lower() for f in short["flags"]))

        # Official Microsoft shortener treated as informational/low risk
        aka = analyze_url("https://aka.ms/entra-docs")
        self.assertTrue(aka["is_shortened"])
        self.assertEqual(aka["risk_level"], "Low Risk")

    def test_official_https_url_is_low_risk(self) -> None:
        safe = analyze_url("https://login.microsoftonline.com/common/oauth2/v2.0/authorize")
        self.assertEqual(safe["risk_level"], "Low Risk")
        self.assertTrue(safe["is_trusted_domain"])
        self.assertTrue(safe["uses_https"])

    def test_extract_urls_handles_defanged_and_punctuation(self) -> None:
        text = "Check hxxps://example[.]com/path, and https://learn.microsoft.com/azure)."
        urls = extract_urls(text)
        self.assertEqual(
            urls,
            ["https://example.com/path", "https://learn.microsoft.com/azure"],
        )

    def test_risk_classification_boundaries(self) -> None:
        self.assertEqual(classify_risk_score(0), "Low Risk")
        self.assertEqual(classify_risk_score(29), "Low Risk")
        self.assertEqual(classify_risk_score(30), "Medium Risk")
        self.assertEqual(classify_risk_score(59), "Medium Risk")
        self.assertEqual(classify_risk_score(60), "High Risk")
        self.assertEqual(classify_risk_score(100), "High Risk")


if __name__ == "__main__":
    unittest.main()

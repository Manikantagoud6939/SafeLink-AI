"""Tests for SafeLink AI Global Cyber Threat Map API, integrity rules, and fallback safety."""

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

from backend.api import create_app
from config import settings


class TestThreatMapModule(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_config_exposes_no_server_secrets_and_defaults_safely(self) -> None:
        with patch.object(settings, "VIRUSTOTAL_API_KEY", "SECRET_VT_KEY"), patch.object(
            settings, "GOOGLE_SAFE_BROWSING_API_KEY", "SECRET_GSB_KEY"
        ), patch.object(settings, "GOOGLE_MAPS_API_KEY", ""):
            res = self.client.get("/api/threat-map/config")
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertFalse(data["google_maps_configured"])
            self.assertEqual(data["map_id"], "DEMO_MAP_ID")
            self.assertFalse(data["live_feed_connected"])
            self.assertEqual(len(data["categories"]), 7)
            self.assertEqual(len(data["severities"]), 4)
            serialized = str(data)
            self.assertNotIn("SECRET_VT_KEY", serialized)
            self.assertNotIn("SECRET_GSB_KEY", serialized)

    def test_live_mode_empty_state_never_invents_attacks(self) -> None:
        r = self.client.get("/api/threat-map?mode=live")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["data_mode"], "live")
        self.assertFalse(body["is_demo_data"])
        self.assertFalse(body["live_feed_connected"])
        self.assertEqual(body["count"], 0)
        self.assertIn("No verified external threat intelligence feed", body["disclaimer"])

        summary = self.client.get("/api/threat-map/summary?mode=live").json()
        self.assertEqual(summary["total_reports"], 0)
        self.assertEqual(summary["countries_count"], 0)

    def test_demo_mode_is_clearly_labelled_and_filterable(self) -> None:
        all_demo = self.client.get("/api/threat-map?mode=demo").json()
        self.assertTrue(all_demo["is_demo_data"])
        self.assertGreaterEqual(all_demo["count"], 10)
        cats = {item["category"] for item in all_demo["items"]}
        sevs = {item["severity"] for item in all_demo["items"]}
        self.assertEqual(len(cats), 7)
        self.assertEqual(sevs, {"LOW", "MEDIUM", "HIGH", "CRITICAL"})
        for item in all_demo["items"]:
            self.assertTrue(item["is_demo"])
            self.assertEqual(item["verification_status"], "demo")

        # Demo items must never masquerade as verified real-world attacks
        ver_demo = self.client.get("/api/threat-map?mode=demo&verified=verified").json()
        self.assertEqual(ver_demo["count"], 0)

        india = self.client.get("/api/threat-map?mode=demo&country=india").json()
        self.assertGreaterEqual(india["count"], 1)
        for item in india["items"]:
            self.assertIn("india", item["country"].lower())

        crit = self.client.get("/api/threat-map?mode=demo&severity=CRITICAL").json()
        self.assertGreaterEqual(crit["count"], 1)
        for item in crit["items"]:
            self.assertEqual(item["severity"], "CRITICAL")

        countries = self.client.get("/api/threat-map/countries?mode=demo").json()
        self.assertGreaterEqual(countries["count"], 5)

        recent = self.client.get("/api/threat-map/recent?mode=demo&limit=5").json()
        self.assertEqual(recent["count"], 5)

    def test_real_stored_record_and_input_validation(self) -> None:
        self.app.state.db.add_threat_map_incident(
            {
                "incident_id": "REAL-TEST-001",
                "country": "India",
                "approx_location": "Approximate Region: Test Metro",
                "lat": 17.385,
                "lng": 78.4867,
                "category": "Phishing",
                "severity": "HIGH",
                "reported_at": "2026-12-23T12:00:00Z",
                "source": "Unit Test Feed",
                "verification_status": "verified",
                "is_demo": False,
                "description": "Test verified record without PII.",
                "recommended_action": "Verify sender independently.",
            }
        )
        live = self.client.get("/api/threat-map?mode=live&verified=verified").json()
        self.assertEqual(live["count"], 1)
        self.assertEqual(live["items"][0]["incident_id"], "REAL-TEST-001")

        # Invalid category / date rejected cleanly
        self.assertEqual(self.client.get("/api/threat-map?category=Bogus").status_code, 400)
        self.assertEqual(self.client.get("/api/threat-map?date_from=2026/12/01").status_code, 400)
        self.assertEqual(
            self.client.get("/api/threat-map?date_from=2026-12-25&date_to=2026-12-20").status_code,
            400,
        )

    def test_conditional_csp_allows_google_maps_only_when_key_set(self) -> None:
        with patch.object(settings, "GOOGLE_MAPS_API_KEY", ""):
            csp_off = self.client.get("/").headers.get("content-security-policy", "")
            self.assertNotIn("maps.googleapis.com", csp_off)

        with patch.object(settings, "GOOGLE_MAPS_API_KEY", "DEMO_TEST_KEY"):
            csp_on = self.client.get("/").headers.get("content-security-policy", "")
            self.assertIn("https://maps.googleapis.com", csp_on)

    def test_live_feed_sync_parses_cisa_and_discards_raw_feodo_ips(self) -> None:
        from backend.live_threat_feeds import CISA_KEV_URL, FEODO_URL, live_threat_feeds

        fake_cisa = {
            "catalogVersion": "2026.12.23",
            "dateReleased": "2026-12-23T00:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-99999",
                    "vendorProject": "Microsoft",
                    "product": "Windows",
                    "vulnerabilityName": "Test RCE",
                    "dateAdded": "2026-12-22",
                    "shortDescription": "Remote code execution advisory.",
                    "requiredAction": "Apply updates.",
                    "knownRansomwareCampaignUse": "Known",
                }
            ],
        }
        fake_feodo = [
            {"ip_address": "198.51.100.77", "malware": "Emotet", "status": "online", "last_online": "2026-12-20"}
        ]

        def fake_fetch(url: str):
            return fake_cisa if url == CISA_KEV_URL else fake_feodo if url == FEODO_URL else []

        live_threat_feeds._cache = None
        live_threat_feeds._last_fetch_ts = 0.0
        with patch("backend.live_threat_feeds._fetch_json", side_effect=fake_fetch):
            res = self.client.post("/api/threat-map/sync?force=true")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["live_feed_connected"])
        self.assertEqual(body["recorded_events"], 2)
        self.assertEqual(body["ransomware_linked"], 1)
        self.assertEqual(body["active_vendors"], 1)
        self.assertNotIn("198.51.100.77", res.text)
        live_map = self.client.get("/api/threat-map?mode=live").json()
        self.assertEqual(live_map["count"], 1)
        self.assertEqual(live_map["items"][0]["incident_id"], "CVE-2026-99999")
        self.assertEqual(live_map["items"][0]["verification_status"], "verified")
        live_threat_feeds._cache = None
        live_threat_feeds._last_fetch_ts = 0.0


if __name__ == "__main__":
    unittest.main()

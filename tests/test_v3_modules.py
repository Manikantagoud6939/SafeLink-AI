"""Integration & security tests for SafeLink AI 3.0 Enterprise SOC modules."""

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


class TestSafeLinkV3Modules(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_path=self.db_path, rate_limit_enabled=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_brand_protection_catalog_and_lookalike_detection(self) -> None:
        cat = self.client.get("/api/brands")
        self.assertEqual(cat.status_code, 200)
        self.assertGreaterEqual(cat.json()["count"], 15)

        official = self.client.post(
            "/api/analyze/brand-protection",
            json={"target": "https://learn.microsoft.com/en-us/azure/"},
        )
        self.assertEqual(official.status_code, 200)
        self.assertTrue(official.json()["is_official_domain"])
        self.assertEqual(official.json()["risk_score"], 0)
        self.assertFalse(official.json()["dns_lookup_performed"])

        lookalike = self.client.post(
            "/api/analyze/brand-protection",
            json={"target": "https://login.microsoftonline.com.micros0ft-verify.xyz/signin"},
        )
        self.assertEqual(lookalike.status_code, 200)
        data = lookalike.json()
        self.assertFalse(data["is_official_domain"])
        self.assertGreaterEqual(data["risk_score"], 61)
        self.assertIn("similarity", data["disclaimer"].lower())

        # Cyrillic homograph detection
        homo = self.client.post(
            "/api/analyze/brand-protection",
            json={"target": "https://m\u0456crosoft.com/login"},
        )
        self.assertEqual(homo.status_code, 200)
        self.assertTrue(homo.json()["homograph"]["mixed_script"])
        self.assertIsNotNone(homo.json()["homograph"]["warning"])

        # Custom brand support & invalid input validation
        custom = self.client.post(
            "/api/analyze/brand-protection",
            json={"target": "https://acmecorp-login.top", "custom_brands": ["acmecorp"]},
        )
        self.assertEqual(custom.status_code, 200)
        self.assertGreaterEqual(custom.json()["risk_score"], 60)

        self.assertEqual(
            self.client.post("/api/analyze/brand-protection", json={"target": "   "}).status_code,
            400,
        )

    def test_threat_relationship_graph_single_investigation_only(self) -> None:
        resp = self.client.post(
            "/api/analyze/graph",
            json={
                "analysis_type": "email",
                "sender": "alert@micros0ft-verify.xyz",
                "content": "URGENT password reset! Verify OTP at http://micros0ft-verify.xyz/login",
            },
        )
        self.assertEqual(resp.status_code, 200)
        g = resp.json()["graph"]
        self.assertEqual(g["source_scope"], "single_investigation")
        self.assertFalse(g["cross_scan_links"])
        node_types = {n["type"] for n in g["nodes"]}
        self.assertIn("classification", node_types)
        self.assertIn("sender", node_types)
        self.assertIn("url", node_types)
        self.assertIn("domain", node_types)
        self.assertGreater(g["edge_count"], 2)

        self.assertEqual(
            self.client.post("/api/analyze/graph", json={"analysis_type": "sms", "content": ""}).status_code,
            400,
        )

    def test_evidence_locker_crud_privacy_and_auth_guard(self) -> None:
        secret_msg = "TOP_SECRET_PRIVATE_BODY_774411"
        created = self.client.post(
            "/api/evidence",
            json={
                "channel": "email",
                "risk_score": 88,
                "severity_tier": "Critical Risk",
                "summary": f"Phishing summary containing OTP 123456 and {secret_msg}",
                "selected_evidence": [{"category": "Credential Theft", "title": "Password request", "severity": "high", "score_impact": 30}],
                "tags": ["phish", "demo"],
            },
        )
        self.assertEqual(created.status_code, 200)
        ev = created.json()
        self.assertTrue(ev["evidence_ref"].startswith("EV-"))
        self.assertFalse(ev["raw_message_stored"])

        listed = self.client.get("/api/evidence?search=phish")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["count"], 1)
        self.assertNotIn("123456", str(listed.json()))

        # Admin token guard protects evidence endpoints when configured
        with patch.object(settings, "ADMIN_AUTH_TOKEN", "admin-secret-99"):
            self.assertEqual(self.client.get("/api/evidence").status_code, 401)
            self.assertEqual(
                self.client.get("/api/evidence", headers={"X-Admin-Token": "admin-secret-99"}).status_code,
                200,
            )

        del_res = self.client.delete(f"/api/evidence/{ev['id']}")
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(self.client.delete(f"/api/evidence/{ev['id']}").status_code, 404)

    def test_scan_comparison_and_real_heatmap(self) -> None:
        s1 = self.client.post(
            "/api/analyze/sms",
            json={"content": "Team lunch at 1 PM today.", "check_threat_intel": False},
        ).json()
        s2 = self.client.post(
            "/api/analyze/sms",
            json={"content": "URGENT KYC UPDATE: ACCOUNT BLOCKED. Share OTP at http://bit.ly/kyc-fix", "check_threat_intel": False},
        ).json()

        comp = self.client.get(f"/api/history/compare?a={s1['analysis_id']}&b={s2['analysis_id']}")
        self.assertEqual(comp.status_code, 200)
        data = comp.json()
        self.assertGreater(data["risk_score_delta"], 0)
        self.assertTrue(data["channel_same"])
        self.assertGreaterEqual(len(data["new_in_b"]), 1)

        self.assertEqual(self.client.get("/api/history/compare?a=1&b=99999").status_code, 404)

        hm = self.client.get("/api/dashboard/heatmap?days=7")
        self.assertEqual(hm.status_code, 200)
        self.assertEqual(sum(c["total"] for c in hm.json()["cells"]), 2)

    def test_integrations_health_and_system_alerts(self) -> None:
        integ = self.client.get("/api/integrations/health")
        self.assertEqual(integ.status_code, 200)
        services = {s["id"]: s for s in integ.json()["services"]}
        allowed = {"Connected", "Disconnected", "Not configured", "Error", "Experimental"}
        for s in services.values():
            self.assertIn(s["status"], allowed)
        self.assertEqual(services["backend_api"]["status"], "Connected")
        self.assertEqual(services["database"]["status"], "Connected")
        self.assertEqual(services["ml_model"]["status"], "Connected")
        self.assertEqual(services["microsoft_services"]["status"], "Not configured")

        alerts = self.client.get("/api/alerts/system")
        self.assertEqual(alerts.status_code, 200)
        self.assertFalse(alerts.json()["external_delivery_enabled"])

    def test_xai_studio_separates_true_ml_from_rules(self) -> None:
        res = self.client.post(
            "/api/xai/inspect",
            json={
                "channel": "email",
                "sender": "Microsoft Alert <alert@micros0ft-verify.xyz>",
                "content": "URGENT account blocked! Verify password and OTP immediately at http://micros0ft-verify.xyz/signin",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["ml_prediction"]["ml_available"])
        self.assertIn("true_feature_contributions", data["ml_prediction"])
        self.assertIn("rule_based_findings", data)
        self.assertGreaterEqual(len(data["uncertainty_and_limitations"]), 2)

    def test_pwa_assets_and_13_slide_presentation(self) -> None:
        man = self.client.get("/manifest.webmanifest")
        self.assertEqual(man.status_code, 200)
        self.assertEqual(man.json()["short_name"], "SafeLink AI")

        sw = self.client.get("/sw.js")
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.headers.get("service-worker-allowed"), "/")
        # Confirm service worker strictly refuses to cache /api/*
        self.assertIn('startsWith("/api/")', sw.text)

        off = self.client.get("/static/offline.html")
        self.assertEqual(off.status_code, 200)

        v3_css = self.client.get("/frontend/v3.css")
        self.assertEqual(v3_css.status_code, 200)
        v3_js = self.client.get("/frontend/v3_modules.js")
        self.assertEqual(v3_js.status_code, 200)

        pres = self.client.get("/presentation")
        self.assertEqual(pres.status_code, 200)
        self.assertIn("Slide 1 / 13", pres.text)
        self.assertIn("presenter-notes", pres.text)

        main_html = self.client.get("/")
        self.assertEqual(main_html.status_code, 200)
        self.assertIn("view-threat-graph", main_html.text)
        self.assertIn("view-brand-protection", main_html.text)
        self.assertIn("view-xai-studio", main_html.text)
        self.assertIn("/manifest.webmanifest", main_html.text)


if __name__ == "__main__":
    unittest.main()

"""Optional real-time URL Threat Intelligence API integration.

Supports Google Safe Browsing API v4 and VirusTotal API v3 when API keys are
provided via environment variables. Never calls submitted URLs directly, never
hardcodes secrets, and gracefully degrades if keys are missing or APIs timeout.
"""

from __future__ import annotations

import base64
import logging

import httpx

from config import settings

logger = logging.getLogger("safelink_ai")


class ThreatIntelligenceClient:
    """Optional external URL reputation lookup client with safe timeouts."""

    @staticmethod
    def get_configuration_status() -> dict:
        return {
            "google_safe_browsing_configured": bool(settings.GOOGLE_SAFE_BROWSING_API_KEY.strip()),
            "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY.strip()),
        }

    def check_urls(self, urls: list[str], allow_external: bool = True) -> dict:
        """Query configured threat-intelligence APIs for extracted URLs."""
        gsb_key = settings.GOOGLE_SAFE_BROWSING_API_KEY.strip()
        vt_key = settings.VIRUSTOTAL_API_KEY.strip()

        if not allow_external or (not gsb_key and not vt_key) or not urls:
            return {
                "enabled": False,
                "status": "not_configured" if (not gsb_key and not vt_key) else "skipped",
                "malicious_hits": 0,
                "providers": {
                    "google_safe_browsing": "not_configured" if not gsb_key else "standby",
                    "virustotal": "not_configured" if not vt_key else "standby",
                },
                "findings": [],
            }

        findings: list[dict] = []
        providers_status = {
            "google_safe_browsing": "not_configured",
            "virustotal": "not_configured",
        }

        if gsb_key:
            gsb_res = self._query_google_safe_browsing(urls[:10], gsb_key)
            providers_status["google_safe_browsing"] = gsb_res["status"]
            findings.extend(gsb_res["findings"])

        if vt_key:
            vt_res = self._query_virustotal(urls[:3], vt_key)
            providers_status["virustotal"] = vt_res["status"]
            findings.extend(vt_res["findings"])

        return {
            "enabled": True,
            "status": "checked",
            "malicious_hits": len(findings),
            "providers": providers_status,
            "findings": findings,
        }

    @staticmethod
    def _query_google_safe_browsing(urls: list[str], api_key: str) -> dict:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "safelink-ai", "clientVersion": settings.APP_VERSION},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls],
            },
        }
        try:
            with httpx.Client(timeout=settings.THREAT_INTEL_TIMEOUT_SEC) as client:
                resp = client.post(endpoint, json=payload)
                resp.raise_for_status()
                data = resp.json()
                matches = data.get("matches", [])
                findings = [
                    {
                        "provider": "Google Safe Browsing",
                        "threat_type": m.get("threatType", "SOCIAL_ENGINEERING"),
                    }
                    for m in matches
                ]
                return {"status": "ok", "findings": findings}
        except (httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
            logger.warning("Google Safe Browsing lookup failed safely: %s", type(exc).__name__)
            return {"status": "unavailable", "findings": []}

    @staticmethod
    def _query_virustotal(urls: list[str], api_key: str) -> dict:
        findings: list[dict] = []
        headers = {"x-apikey": api_key}
        try:
            with httpx.Client(timeout=settings.THREAT_INTEL_TIMEOUT_SEC) as client:
                for url in urls:
                    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
                    resp = client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
                    if resp.status_code == 404:
                        continue
                    resp.raise_for_status()
                    stats = (
                        resp.json()
                        .get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats", {})
                    )
                    malicious = int(stats.get("malicious", 0))
                    suspicious = int(stats.get("suspicious", 0))
                    if malicious > 0 or suspicious > 1:
                        findings.append(
                            {
                                "provider": "VirusTotal",
                                "threat_type": f"{malicious} malicious / {suspicious} suspicious engine(s)",
                            }
                        )
            return {"status": "ok", "findings": findings}
        except (httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
            logger.warning("VirusTotal lookup failed safely: %s", type(exc).__name__)
            return {"status": "unavailable", "findings": []}

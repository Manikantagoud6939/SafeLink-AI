"""Live Public Cybersecurity Threat Intelligence Feeds for SafeLink AI.

Connects to genuine, free, official, zero-API-key public JSON feeds:
1. CISA Known Exploited Vulnerabilities (KEV) Catalog (Public Domain CC0)
   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
2. abuse.ch Feodo Tracker Botnet C2 Blocklist (aggregated only — raw IPs discarded)
   https://feodotracker.abuse.ch/downloads/ipblocklist.json

Privacy & Attribution Guarantees:
- Zero fabricated incidents, zero victim PII, zero raw attacker IP addresses exposed.
- Location coordinates on CISA KEV records represent PUBLIC VENDOR HEADQUARTERS
  regions strictly for geographic visualization — NEVER attacker identity or
  physical attack origin.
- Safe timeouts, strict byte-size caps, TLS verification, and graceful offline fallback.
"""

from __future__ import annotations

import json
import logging
import ssl
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("safelink.threat_feeds")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

_MAX_FEED_BYTES = 12 * 1024 * 1024  # 12 MB cap
_CACHE_TTL_SECONDS = 1800  # 30 minutes
_TIMEOUT_SECONDS = 12.0

# Public vendor HQ approximate country centroids (for map visualization ONLY).
# Explicitly labelled as Vendor HQ Region — NOT attacker or victim location.
_COUNTRY_CENTROIDS: dict[str, tuple[float, float, str]] = {
    "United States": (37.6, -95.7, "Vendor HQ Region: United States (NOT attack origin)"),
    "Germany": (51.1, 10.4, "Vendor HQ Region: Germany (NOT attack origin)"),
    "United Kingdom": (52.5, -1.5, "Vendor HQ Region: United Kingdom (NOT attack origin)"),
    "France": (46.6, 2.2, "Vendor HQ Region: France (NOT attack origin)"),
    "Israel": (31.5, 34.8, "Vendor HQ Region: Israel (NOT attack origin)"),
    "Japan": (36.2, 138.2, "Vendor HQ Region: Japan (NOT attack origin)"),
    "South Korea": (36.5, 127.8, "Vendor HQ Region: South Korea (NOT attack origin)"),
    "Taiwan": (23.7, 121.0, "Vendor HQ Region: Taiwan (NOT attack origin)"),
    "China": (35.8, 104.2, "Vendor HQ Region: China (NOT attack origin)"),
    "Canada": (56.1, -106.3, "Vendor HQ Region: Canada (NOT attack origin)"),
    "Australia": (-25.3, 133.8, "Vendor HQ Region: Australia (NOT attack origin)"),
    "India": (20.6, 78.9, "Vendor HQ Region: India (NOT attack origin)"),
    "Netherlands": (52.1, 5.3, "Vendor HQ Region: Netherlands (NOT attack origin)"),
    "Sweden": (60.1, 18.6, "Vendor HQ Region: Sweden (NOT attack origin)"),
    "Finland": (61.9, 25.7, "Vendor HQ Region: Finland (NOT attack origin)"),
    "Switzerland": (46.8, 8.2, "Vendor HQ Region: Switzerland (NOT attack origin)"),
    "Czechia": (49.8, 15.5, "Vendor HQ Region: Czechia (NOT attack origin)"),
    "Russia": (61.5, 105.3, "Vendor HQ Region: Russia (NOT attack origin)"),
    "Singapore": (1.35, 103.82, "Vendor HQ Region: Singapore (NOT attack origin)"),
    "Global": (20.0, 12.0, "Region Unmapped (Global Software Advisory)"),
}

# Lowercased vendor keyword -> Country name
_VENDOR_COUNTRY_MAP: list[tuple[str, str]] = [
    ("microsoft", "United States"),
    ("apple", "United States"),
    ("google", "United States"),
    ("cisco", "United States"),
    ("adobe", "United States"),
    ("oracle", "United States"),
    ("vmware", "United States"),
    ("broadcom", "United States"),
    ("fortinet", "United States"),
    ("palo alto", "United States"),
    ("ivanti", "United States"),
    ("juniper", "United States"),
    ("citrix", "United States"),
    ("f5", "United States"),
    ("servicenow", "United States"),
    ("apache", "United States"),
    ("wordpress", "United States"),
    ("ibm", "United States"),
    ("hp", "United States"),
    ("hewlett", "United States"),
    ("dell", "United States"),
    ("intel", "United States"),
    ("qualcomm", "United States"),
    ("nvidia", "United States"),
    ("solarwinds", "United States"),
    ("sonicwall", "United States"),
    ("netgear", "United States"),
    ("barracuda", "United States"),
    ("progress", "United States"),
    ("zyxel", "Taiwan"),
    ("qnap", "Taiwan"),
    ("synology", "Taiwan"),
    ("d-link", "Taiwan"),
    ("asus", "Taiwan"),
    ("tplink", "China"),
    ("tp-link", "China"),
    ("hikvision", "China"),
    ("huawei", "China"),
    ("dahua", "China"),
    ("sap", "Germany"),
    ("siemens", "Germany"),
    ("atlassian", "Australia"),
    ("papercut", "Australia"),
    ("samsung", "South Korea"),
    ("lg", "South Korea"),
    ("sony", "Japan"),
    ("panasonic", "Japan"),
    ("mitsubishi", "Japan"),
    ("check point", "Israel"),
    ("checkpoint", "Israel"),
    ("schneider", "France"),
    ("jetbrains", "Czechia"),
    ("avast", "Czechia"),
    ("sophos", "United Kingdom"),
    ("arm", "United Kingdom"),
    ("blackberry", "Canada"),
    ("mitel", "Canada"),
    ("ericsson", "Sweden"),
    ("nokia", "Finland"),
    ("kaspersky", "Russia"),
    ("nginx", "United States"),
    ("linux", "United States"),
    ("mozilla", "United States"),
    ("zoom", "United States"),
    ("slack", "United States"),
    ("salesforce", "United States"),
    ("okta", "United States"),
    ("atlassian", "Australia"),
    ("zimbra", "United States"),
    ("moveit", "United States"),
    ("telerik", "United States"),
    ("exchange", "United States"),
    ("roundcube", "Switzerland"),
    ("manageengine", "India"),
    ("zoho", "India"),
    ("infosys", "India"),
]


def _resolve_vendor_country(vendor: str) -> str:
    low = (vendor or "").strip().lower()
    for token, country in _VENDOR_COUNTRY_MAP:
        if token in low:
            return country
    return "Global"


def _classify_kev_category(vuln: dict[str, Any]) -> str:
    if str(vuln.get("knownRansomwareCampaignUse", "")).lower() == "known":
        return "Ransomware"
    text = f"{vuln.get('vulnerabilityName', '')} {vuln.get('shortDescription', '')}".lower()
    if any(w in text for w in ("phish", "credential", "spoof", "oauth", "token theft")):
        return "Phishing"
    if any(w in text for w in ("ddos", "denial of service", "denial-of-service", "resource exhaustion")):
        return "DDoS attacks"
    if any(w in text for w in ("data breach", "information disclosure", "exfiltrat", "leak", "unauthorized access")):
        return "Data breaches"
    if any(w in text for w in ("dns", "domain", "ssrf", "redirect", "url")):
        return "Suspicious domains"
    if any(w in text for w in ("scam", "fraud", "payment")):
        return "Online scams"
    return "Malware"


def _severity_for_kev(vuln: dict[str, Any]) -> str:
    if str(vuln.get("knownRansomwareCampaignUse", "")).lower() == "known":
        return "CRITICAL"
    text = f"{vuln.get('vulnerabilityName', '')} {vuln.get('shortDescription', '')}".lower()
    if any(w in text for w in ("remote code execution", "zero-day", "unauthenticated", "command injection", "arbitrary code")):
        return "HIGH"
    if any(w in text for w in ("privilege escalation", "authentication bypass", "sql injection", "deserialization")):
        return "MEDIUM"
    return "HIGH"


def _truncate_clean(text: str, max_len: int) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= max_len:
        return cleaned
    cut = cleaned[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut if cut else cleaned[: max_len - 1]) + "…"


def _fetch_json(url: str) -> Any:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SafeLink-AI-ThreatMap/1.0 (+https://github.com/Manikantagoud6939/SafeLink-AI)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT_SECONDS, context=ctx) as resp:
        data = resp.read(_MAX_FEED_BYTES + 1)
        if len(data) > _MAX_FEED_BYTES:
            raise ValueError("Feed payload exceeded safety size limit.")
        return json.loads(data.decode("utf-8"))


class LiveThreatFeedService:
    """In-memory TTL-cached fetcher for official public threat intelligence feeds."""

    def __init__(self) -> None:
        self._cache: dict[str, Any] | None = None
        self._last_fetch_ts: float = 0.0

    def is_fresh(self) -> bool:
        return self._cache is not None and (time.monotonic() - self._last_fetch_ts) < _CACHE_TTL_SECONDS

    def get_cached(self) -> dict[str, Any] | None:
        return self._cache

    def sync(self, force: bool = False, db: Any = None) -> dict[str, Any]:
        """Fetch CISA KEV + Feodo Tracker (or return TTL cache if fresh and not forced)."""
        if not force and self.is_fresh() and self._cache is not None:
            return self._cache

        synced_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        feeds_status: list[dict[str, Any]] = []
        all_incidents: list[dict[str, Any]] = []

        yearly_counter: Counter[str] = Counter()
        vendor_counter: Counter[str] = Counter()
        country_counter: Counter[str] = Counter()
        category_counter: Counter[str] = Counter()
        ransomware_count = 0
        total_events = 0

        # 1. CISA Known Exploited Vulnerabilities (KEV) Catalog
        cisa_count = 0
        cisa_version = ""
        try:
            cisa_payload = _fetch_json(CISA_KEV_URL)
            vulns = cisa_payload.get("vulnerabilities", []) if isinstance(cisa_payload, dict) else []
            cisa_version = str(cisa_payload.get("catalogVersion", ""))
            cisa_released = str(cisa_payload.get("dateReleased", synced_at))
            cisa_count = len(vulns)
            total_events += cisa_count

            for v in vulns:
                date_added = str(v.get("dateAdded", ""))
                if len(date_added) >= 4 and date_added[:4].isdigit():
                    yearly_counter[date_added[:4]] += 1
                vendor = str(v.get("vendorProject", "Unknown")).strip() or "Unknown"
                vendor_counter[vendor] += 1
                country = _resolve_vendor_country(vendor)
                country_counter[country] += 1
                cat = _classify_kev_category(v)
                category_counter[cat] += 1
                if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known":
                    ransomware_count += 1

            # Sort newest first and map the most recent 60 advisories for the interactive map
            sorted_vulns = sorted(vulns, key=lambda x: str(x.get("dateAdded", "")), reverse=True)
            for v in sorted_vulns[:60]:
                vendor = str(v.get("vendorProject", "Unknown")).strip() or "Unknown"
                product = str(v.get("product", "")).strip()
                cve_id = str(v.get("cveID", "UNKNOWN"))[:48]
                country = _resolve_vendor_country(vendor)
                lat, lng, loc_note = _COUNTRY_CENTROIDS.get(country, _COUNTRY_CENTROIDS["Global"])
                date_added = str(v.get("dateAdded", synced_at[:10]))[:10]
                cat = _classify_kev_category(v)
                sev = _severity_for_kev(v)
                desc = _truncate_clean(v.get("shortDescription", v.get("vulnerabilityName", "")), 340)
                action = _truncate_clean(v.get("requiredAction", "Apply vendor security updates immediately."), 260)
                item = {
                    "incident_id": cve_id,
                    "country": country,
                    "approx_location": _truncate_clean(f"{loc_note} — {vendor} {product}", 118),
                    "lat": lat,
                    "lng": lng,
                    "category": cat,
                    "severity": sev,
                    "reported_at": f"{date_added}T00:00:00Z",
                    "source": f"CISA KEV Catalog ({cisa_version or 'live'})",
                    "verification_status": "verified",
                    "is_demo": False,
                    "description": desc,
                    "recommended_action": action,
                }
                all_incidents.append(item)

            feeds_status.append({
                "name": "CISA KEV Catalog",
                "url": CISA_KEV_URL,
                "status": "live",
                "count": cisa_count,
                "version": cisa_version,
                "released": cisa_released,
                "note": "Official US Gov public-domain catalog of actively exploited vulnerabilities (zero API key).",
            })
        except Exception as exc:
            logger.warning("CISA KEV fetch failed: %s", exc)
            feeds_status.append({
                "name": "CISA KEV Catalog",
                "url": CISA_KEV_URL,
                "status": "error",
                "count": 0,
                "version": "",
                "note": f"Fetch unavailable: {type(exc).__name__}",
            })

        # 2. abuse.ch Feodo Tracker (aggregated malware family telemetry ONLY — NO raw IPs!)
        feodo_count = 0
        feodo_families: Counter[str] = Counter()
        feodo_online = 0
        try:
            feodo_payload = _fetch_json(FEODO_URL)
            if isinstance(feodo_payload, list):
                feodo_count = len(feodo_payload)
                total_events += feodo_count
                for entry in feodo_payload:
                    if not isinstance(entry, dict):
                        continue
                    # Immediately discard ip_address — privacy rule: zero raw IPs stored or returned
                    fam = str(entry.get("malware", "Botnet C2")).strip() or "Botnet C2"
                    feodo_families[fam] += 1
                    category_counter["Malware"] += 1
                    if str(entry.get("status", "")).lower() == "online":
                        feodo_online += 1
                    last_seen = str(entry.get("last_online", ""))
                    if len(last_seen) >= 4 and last_seen[:4].isdigit():
                        yearly_counter[last_seen[:4]] += 1
            feeds_status.append({
                "name": "abuse.ch Feodo Tracker",
                "url": FEODO_URL,
                "status": "live",
                "count": feodo_count,
                "online_count": feodo_online,
                "families": dict(feodo_families.most_common(5)),
                "note": "Aggregated botnet C2 family counts only — raw IP addresses are discarded on ingest.",
            })
        except Exception as exc:
            logger.warning("Feodo Tracker fetch failed: %s", exc)
            feeds_status.append({
                "name": "abuse.ch Feodo Tracker",
                "url": FEODO_URL,
                "status": "error",
                "count": 0,
                "note": f"Fetch unavailable: {type(exc).__name__}",
            })

        # Persist recent verified CISA incidents to SQLite for offline resilience
        if db is not None and all_incidents:
            for inc in all_incidents[:60]:
                try:
                    db.add_threat_map_incident(inc)
                except Exception as exc:
                    logger.debug("Skipping incident DB write: %s", exc)

        timeline = [
            {"year": yr, "count": cnt}
            for yr, cnt in sorted(yearly_counter.items())
        ]
        top_vendors = [
            {"name": name, "count": cnt}
            for name, cnt in vendor_counter.most_common(8)
        ]
        top_countries = [
            {"country": name, "count": cnt}
            for name, cnt in country_counter.most_common(10)
            if name != "Global"
        ]
        all_country_weights = dict(country_counter)
        top_categories = [
            {"category": name, "count": cnt}
            for name, cnt in category_counter.most_common(7)
        ]

        any_live = any(f["status"] == "live" for f in feeds_status)
        if any_live:
            result = {
                "live_feed_connected": True,
                "source_summary": "CISA KEV + abuse.ch Feodo Tracker (Public Live Feeds)",
                "last_synced": synced_at,
                "recorded_events": total_events,
                "active_vendors": len(vendor_counter),
                "ransomware_linked": ransomware_count,
                "countries_represented": len([c for c in country_counter if c != "Global"]),
                "timeline": timeline,
                "top_vendors": top_vendors,
                "top_countries": top_countries,
                "country_weights": all_country_weights,
                "top_categories": top_categories,
                "feodo_families": dict(feodo_families.most_common(5)),
                "feeds": feeds_status,
                "recent_items_count": len(all_incidents),
            }
            self._cache = result
            self._last_fetch_ts = time.monotonic()
            return result

        # If all live feeds failed, keep previous cache if available
        if self._cache is not None:
            stale = dict(self._cache)
            stale["feeds"] = feeds_status
            stale["is_stale_cache"] = True
            return stale

        return {
            "live_feed_connected": False,
            "source_summary": "No live feed reachable",
            "last_synced": synced_at,
            "recorded_events": 0,
            "active_vendors": 0,
            "ransomware_linked": 0,
            "countries_represented": 0,
            "timeline": [],
            "top_vendors": [],
            "top_countries": [],
            "country_weights": {},
            "top_categories": [],
            "feodo_families": {},
            "feeds": feeds_status,
            "recent_items_count": 0,
        }


live_threat_feeds = LiveThreatFeedService()

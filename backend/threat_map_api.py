"""Global Cyber Threat Map Intelligence API Router for SafeLink AI.

Data Integrity & Privacy Guarantees:
- Default (`mode=live`) returns ONLY real non-sensitive records stored in SQLite
  (`threat_map_incidents WHERE is_demo = 0`). Zero fabricated cyberattacks.
- Separate `mode=demo` explicitly returns clearly labelled FICTIONAL demonstration
  incidents across all 7 threat categories and 4 severity levels.
- Zero victim PII, zero raw IP addresses, and explicit disclaimer that approximate
  country locations NEVER prove attacker identity or physical location.
- Never exposes server-side secrets; `/api/threat-map/config` exposes only the
  optional referrer-restricted browser Maps key and Map ID when configured.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Query, Request

from config import settings
from backend.live_threat_feeds import live_threat_feeds
from security.validation import SafeLinkValidationError

THREAT_CATEGORIES = (
    "Phishing",
    "Malware",
    "Ransomware",
    "Suspicious domains",
    "Data breaches",
    "Online scams",
    "DDoS attacks",
)

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Explicitly FICTIONAL demonstration dataset (returned ONLY when mode=demo).
# Uses broad approximate country centroids — zero real victims, zero IP addresses.
DEMO_INCIDENTS: list[dict] = [
    {
        "incident_id": "DEMO-2026-001",
        "country": "India",
        "approx_location": "Approximate Region: Western India (Mumbai metro centroid)",
        "lat": 19.076,
        "lng": 72.8777,
        "category": "Online scams",
        "severity": "CRITICAL",
        "reported_at": "2026-12-23T11:20:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: spoofed cashback UPI collect request paired with tampered QR poster.",
        "recommended_action": "Never enter a UPI PIN to receive money. Verify merchant handles and inspect QR destinations before scanning.",
    },
    {
        "incident_id": "DEMO-2026-002",
        "country": "United States",
        "approx_location": "Approximate Region: Eastern US (Virginia centroid)",
        "lat": 37.4316,
        "lng": -78.6569,
        "category": "Phishing",
        "severity": "HIGH",
        "reported_at": "2026-12-23T10:45:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: credential-harvesting email mimicking password expiry alerts for cloud accounts.",
        "recommended_action": "Verify sender headers (SPF/DKIM/DMARC) and sign in only through bookmarked official portals.",
    },
    {
        "incident_id": "DEMO-2026-003",
        "country": "Germany",
        "approx_location": "Approximate Region: Central Germany (Frankfurt centroid)",
        "lat": 50.1109,
        "lng": 8.6821,
        "category": "Ransomware",
        "severity": "CRITICAL",
        "reported_at": "2026-12-23T09:30:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: simulated invoice attachment lure modeled to illustrate ransomware delivery chains.",
        "recommended_action": "Do not open unexpected macro-enabled attachments. Keep offline backups and endpoint protection updated.",
    },
    {
        "incident_id": "DEMO-2026-004",
        "country": "United Kingdom",
        "approx_location": "Approximate Region: Southern UK (London centroid)",
        "lat": 51.5072,
        "lng": -0.1276,
        "category": "Suspicious domains",
        "severity": "MEDIUM",
        "reported_at": "2026-12-23T08:15:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: cluster of newly coined lookalike login domains using digit substitutions.",
        "recommended_action": "Read the registered domain right-to-left before entering credentials and check SafeLink Brand Protection.",
    },
    {
        "incident_id": "DEMO-2026-005",
        "country": "Singapore",
        "approx_location": "Approximate Region: Central Singapore",
        "lat": 1.3521,
        "lng": 103.8198,
        "category": "Malware",
        "severity": "HIGH",
        "reported_at": "2026-12-22T22:10:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: shortened URL chain redirecting to a fictional untrusted APK download prompt.",
        "recommended_action": "Install applications only from official app stores and avoid sideloading packages from SMS links.",
    },
    {
        "incident_id": "DEMO-2026-006",
        "country": "Japan",
        "approx_location": "Approximate Region: Kanto Region (Tokyo centroid)",
        "lat": 35.6762,
        "lng": 139.6503,
        "category": "DDoS attacks",
        "severity": "HIGH",
        "reported_at": "2026-12-22T19:40:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: modeled volumetric HTTP flood against an illustrative public web endpoint.",
        "recommended_action": "Enable WAF rate limiting, CDN caching, and upstream DDoS mitigation rules before traffic spikes.",
    },
    {
        "incident_id": "DEMO-2026-007",
        "country": "Brazil",
        "approx_location": "Approximate Region: Southeastern Brazil (Sao Paulo centroid)",
        "lat": -23.5505,
        "lng": -46.6333,
        "category": "Data breaches",
        "severity": "MEDIUM",
        "reported_at": "2026-12-22T16:25:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: educational alert illustrating leaked test credentials recycled in stuffing attacks.",
        "recommended_action": "Use unique passwords per service, enable MFA/Passkeys, and rotate credentials if reused.",
    },
    {
        "incident_id": "DEMO-2026-008",
        "country": "Australia",
        "approx_location": "Approximate Region: New South Wales (Sydney centroid)",
        "lat": -33.8688,
        "lng": 151.2093,
        "category": "Online scams",
        "severity": "LOW",
        "reported_at": "2026-12-22T14:05:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: low-volume parcel customs-fee SMS lure requesting a small card charge.",
        "recommended_action": "Track parcels directly on the carrier's official website using your original order confirmation.",
    },
    {
        "incident_id": "DEMO-2026-009",
        "country": "India",
        "approx_location": "Approximate Region: Southern India (Hyderabad centroid)",
        "lat": 17.385,
        "lng": 78.4867,
        "category": "Phishing",
        "severity": "HIGH",
        "reported_at": "2026-12-22T12:00:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: multilingual KYC deactivation SMS impersonating telecom support.",
        "recommended_action": "Never share OTPs over calls or SMS. Confirm account status inside the official carrier app.",
    },
    {
        "incident_id": "DEMO-2026-010",
        "country": "Canada",
        "approx_location": "Approximate Region: Ontario (Toronto centroid)",
        "lat": 43.6532,
        "lng": -79.3832,
        "category": "Suspicious domains",
        "severity": "LOW",
        "reported_at": "2026-12-21T20:15:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: high-entropy subdomain flagged during static lexical testing.",
        "recommended_action": "Treat unfamiliar high-entropy domains as Unverified; avoid signing in without independent confirmation.",
    },
    {
        "incident_id": "DEMO-2026-011",
        "country": "France",
        "approx_location": "Approximate Region: Ile-de-France (Paris centroid)",
        "lat": 48.8566,
        "lng": 2.3522,
        "category": "Malware",
        "severity": "MEDIUM",
        "reported_at": "2026-12-21T15:50:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: fake browser-update popup redirecting to an unverified download page.",
        "recommended_action": "Update browsers strictly via built-in browser settings, never through web popup banners.",
    },
    {
        "incident_id": "DEMO-2026-012",
        "country": "South Africa",
        "approx_location": "Approximate Region: Gauteng (Johannesburg centroid)",
        "lat": -26.2041,
        "lng": 28.0473,
        "category": "Data breaches",
        "severity": "HIGH",
        "reported_at": "2026-12-21T11:30:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: illustrative third-party vendor exposure notice highlighting least-privilege hygiene.",
        "recommended_action": "Audit third-party OAuth grants periodically and enforce scoped API tokens with rotation.",
    },
    {
        "incident_id": "DEMO-2026-013",
        "country": "Netherlands",
        "approx_location": "Approximate Region: North Holland (Amsterdam centroid)",
        "lat": 52.3676,
        "lng": 4.9041,
        "category": "DDoS attacks",
        "severity": "LOW",
        "reported_at": "2026-12-20T18:10:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: brief synthetic SYN-flood alert used for SOC dashboard testing.",
        "recommended_action": "Monitor edge request-rate thresholds and verify automated mitigation alerts.",
    },
    {
        "incident_id": "DEMO-2026-014",
        "country": "United Arab Emirates",
        "approx_location": "Approximate Region: Dubai Emirate centroid",
        "lat": 25.2048,
        "lng": 55.2708,
        "category": "Ransomware",
        "severity": "MEDIUM",
        "reported_at": "2026-12-20T09:00:00Z",
        "source": "SafeLink Fictional Demo Dataset",
        "verification_status": "demo",
        "is_demo": True,
        "description": "Fictional demonstration scenario: job-portal resume phishing simulated to show endpoint isolation workflow.",
        "recommended_action": "Isolate suspected devices from corporate Wi-Fi immediately and notify your IT security team.",
    },
]


def _validate_iso_date(value: str | None, field_name: str) -> str | None:
    if not value or not value.strip():
        return None
    cleaned = value.strip()
    if not _DATE_RE.match(cleaned):
        raise SafeLinkValidationError(f"{field_name} must use YYYY-MM-DD format.")
    try:
        datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError as exc:
        raise SafeLinkValidationError(f"{field_name} is not a valid calendar date.") from exc
    return cleaned


def _filter_demo_incidents(
    country: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    verified: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> list[dict]:
    items = []
    c_term = (country or "").strip().lower()
    for row in DEMO_INCIDENTS:
        if c_term and c_term not in row["country"].lower():
            continue
        if category and category != "all" and row["category"] != category:
            continue
        if severity and severity != "all" and row["severity"].upper() != severity.upper():
            continue
        if verified == "verified":
            # Fictional demo items are NEVER falsely marked as verified real-world attacks
            continue
        if date_from and row["reported_at"][:10] < date_from:
            continue
        if date_to and row["reported_at"][:10] > date_to:
            continue
        items.append(dict(row))
    return sorted(items, key=lambda r: r["reported_at"], reverse=True)


def _fetch_incidents(
    request: Request,
    mode: str,
    country: str | None,
    category: str | None,
    severity: str | None,
    verified: str | None,
    date_from: str | None,
    date_to: str | None,
) -> list[dict]:
    d_from = _validate_iso_date(date_from, "date_from")
    d_to = _validate_iso_date(date_to, "date_to")
    if d_from and d_to and d_from > d_to:
        raise SafeLinkValidationError("date_from cannot be after date_to.")
    if category and category != "all" and category not in THREAT_CATEGORIES:
        raise SafeLinkValidationError(f"Unsupported threat category: {category}")
    if severity and severity != "all" and severity.upper() not in SEVERITY_LEVELS:
        raise SafeLinkValidationError(f"Unsupported severity level: {severity}")

    if mode == "demo":
        return _filter_demo_incidents(country, category, severity, verified, d_from, d_to)
    return request.app.state.db.list_threat_map_incidents(
        include_demo=False,
        country=country,
        category=category,
        severity=severity,
        verified=verified,
        date_from=d_from,
        date_to=d_to,
        limit=500,
    )


def build_threat_map_router() -> APIRouter:
    router = APIRouter()

    @router.get("/api/threat-map/config")
    async def threat_map_config(request: Request):
        key = settings.GOOGLE_MAPS_API_KEY
        map_id = settings.GOOGLE_MAPS_MAP_ID or "DEMO_MAP_ID"
        cached = live_threat_feeds.get_cached()
        has_live = bool((cached and cached.get("live_feed_connected")) or request.app.state.db.list_threat_map_incidents(include_demo=False, limit=1))
        return {
            "google_maps_configured": bool(key),
            "api_key": key,
            "map_id": map_id,
            "using_demo_map_id": map_id == "DEMO_MAP_ID",
            "categories": list(THREAT_CATEGORIES),
            "severities": list(SEVERITY_LEVELS),
            "live_feed_connected": has_live,
            "live_sources": ["CISA KEV Catalog", "abuse.ch Feodo Tracker"],
            "demo_key_note": (
                "Google offers a free Maps Demo Key (no credit card, ~100 req/day) for prototyping "
                "with DEMO_MAP_ID. Production deployments require a billing-linked, HTTP-referrer-restricted API key."
            ),
        }

    @router.post("/api/threat-map/sync")
    async def sync_threat_map_feeds(request: Request, force: bool = Query(default=True)):
        """Fetch genuine public threat intelligence (CISA KEV + Feodo Tracker) and cache in SQLite."""
        telemetry = live_threat_feeds.sync(force=force, db=request.app.state.db)
        return telemetry

    @router.get("/api/threat-map/telemetry")
    async def get_threat_map_telemetry(
        request: Request,
        sync: bool = Query(default=False),
    ):
        """Return live feed telemetry (recorded events, yearly timeline, top vendors, countries, categories)."""
        if sync:
            return live_threat_feeds.sync(force=False, db=request.app.state.db)
        cached = live_threat_feeds.get_cached()
        if cached is not None:
            return cached
        # Honest empty state when not synced yet (zero fabricated numbers)
        return {
            "live_feed_connected": False,
            "source_summary": "Click 'Sync Live Feeds' to fetch CISA KEV + Feodo Tracker",
            "last_synced": None,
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
            "feeds": [],
            "recent_items_count": 0,
        }

    @router.get("/api/threat-map")
    async def get_threat_map(
        request: Request,
        mode: Literal["live", "demo"] = Query(default="live"),
        country: Optional[str] = Query(default=None, max_length=80),
        category: Optional[str] = Query(default="all", max_length=40),
        severity: Optional[str] = Query(default="all", max_length=16),
        verified: Literal["all", "verified", "unverified"] = Query(default="all"),
        date_from: Optional[str] = Query(default=None, max_length=16),
        date_to: Optional[str] = Query(default=None, max_length=16),
    ):
        items = _fetch_incidents(request, mode, country, category, severity, verified, date_from, date_to)
        cached = live_threat_feeds.get_cached()
        live_connected = bool(cached and cached.get("live_feed_connected")) or (mode == "live" and len(items) > 0)
        return {
            "data_mode": mode,
            "is_demo_data": mode == "demo",
            "live_feed_connected": live_connected,
            "count": len(items),
            "last_refreshed": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "disclaimer": (
                "FICTIONAL DEMO DATA — Simulated incidents for demonstration only, NOT live attacks. "
                "Approximate country locations do NOT prove attacker identity or physical location."
                if mode == "demo"
                else (
                    "No verified external threat intelligence feed is currently connected. "
                    "Click 'Sync Live Feeds' to load real CISA KEV + Feodo Tracker data, or enable Demo Mode."
                    if not items
                    else "REAL PUBLIC DATA (CISA KEV Catalog & Feodo Tracker). Locations show public vendor HQ regions for visualization — NOT attacker identity or physical attack origin."
                )
            ),
            "items": items,
        }

    @router.get("/api/threat-map/summary")
    async def get_threat_map_summary(
        request: Request,
        mode: Literal["live", "demo"] = Query(default="live"),
        country: Optional[str] = Query(default=None, max_length=80),
        category: Optional[str] = Query(default="all", max_length=40),
        severity: Optional[str] = Query(default="all", max_length=16),
        verified: Literal["all", "verified", "unverified"] = Query(default="all"),
        date_from: Optional[str] = Query(default=None, max_length=16),
        date_to: Optional[str] = Query(default=None, max_length=16),
    ):
        items = _fetch_incidents(request, mode, country, category, severity, verified, date_from, date_to)
        by_cat = {c: 0 for c in THREAT_CATEGORIES}
        by_sev = {s: 0 for s in SEVERITY_LEVELS}
        verified_count = 0
        countries = set()
        for row in items:
            if row["category"] in by_cat:
                by_cat[row["category"]] += 1
            sev = row["severity"].upper()
            if sev in by_sev:
                by_sev[sev] += 1
            if row.get("verification_status") == "verified":
                verified_count += 1
            countries.add(row["country"])

        cached = live_threat_feeds.get_cached()
        live_connected = bool(cached and cached.get("live_feed_connected")) or (mode == "live" and len(items) > 0)
        return {
            "data_mode": mode,
            "is_demo_data": mode == "demo",
            "live_feed_connected": live_connected,
            "total_reports": len(items),
            "verified_count": verified_count,
            "countries_count": len(countries),
            "by_category": by_cat,
            "by_severity": by_sev,
            "last_refreshed": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @router.get("/api/threat-map/countries")
    async def get_threat_map_countries(
        request: Request,
        mode: Literal["live", "demo"] = Query(default="live"),
        country: Optional[str] = Query(default=None, max_length=80),
        category: Optional[str] = Query(default="all", max_length=40),
        severity: Optional[str] = Query(default="all", max_length=16),
        verified: Literal["all", "verified", "unverified"] = Query(default="all"),
        date_from: Optional[str] = Query(default=None, max_length=16),
        date_to: Optional[str] = Query(default=None, max_length=16),
    ):
        items = _fetch_incidents(request, mode, country, category, severity, verified, date_from, date_to)
        buckets: dict[str, dict] = {}
        for row in items:
            cname = row["country"]
            b = buckets.setdefault(cname, {"country": cname, "count": 0, "max_severity": "LOW", "cats": Counter()})
            b["count"] += 1
            if _SEVERITY_RANK.get(row["severity"].upper(), 0) > _SEVERITY_RANK.get(b["max_severity"], 0):
                b["max_severity"] = row["severity"].upper()
            b["cats"][row["category"]] += 1
        summary = [
            {
                "country": b["country"],
                "count": b["count"],
                "max_severity": b["max_severity"],
                "top_category": b["cats"].most_common(1)[0][0] if b["cats"] else "",
            }
            for b in buckets.values()
        ]
        summary.sort(key=lambda x: (-x["count"], -_SEVERITY_RANK.get(x["max_severity"], 0), x["country"]))
        return {
            "data_mode": mode,
            "is_demo_data": mode == "demo",
            "count": len(summary),
            "countries": summary,
        }

    @router.get("/api/threat-map/recent")
    async def get_threat_map_recent(
        request: Request,
        mode: Literal["live", "demo"] = Query(default="live"),
        limit: int = Query(default=10, ge=1, le=50),
    ):
        items = _fetch_incidents(request, mode, None, "all", "all", "all", None, None)[:limit]
        return {
            "data_mode": mode,
            "is_demo_data": mode == "demo",
            "count": len(items),
            "items": items,
        }

    return router

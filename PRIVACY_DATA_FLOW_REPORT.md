# SafeLink AI — Privacy & External Data Flow Report

**Audit Date:** 2026-12-23  
**Method:** Code inspection of `ai/`, `backend/`, `integrations/`, `frontend/`, and socket-blocked automated tests.

## Local Data Storage & Retention
- **Database:** Local SQLite (`safelink.db`)
- **Stored in `analysis_history`:** Non-sensitive metadata only (`analysis_type`, `risk_score`, `risk_level`, `severity_tier`, `prediction`, summary, indicator count, categories, URL count, engine mode, SHA-256 fingerprint prefix, UTC timestamp). **Raw emails, SMS messages, OTPs, query tokens, screenshots, and QR images are NOT stored.**
- **Stored in `threat_map_incidents`:** Public CISA KEV advisories (`is_demo = 0`, zero victim PII, zero raw attacker IPs).
- **Deletion Controls:** Users can delete individual scan records (`DELETE /api/history/{id}`), clear all history (`DELETE /api/history`), or toggle in-memory-only mode (`POST /api/privacy/settings` with `store_history: false`).

## External Services Privacy Matrix
| Service Name | Data Transmitted | Purpose | Currently Active? | Consent / Config | Privacy Implications |
|---|---|---|---|---|---|
| **Local ML & Heuristic Engine** | None (in-process) | Phishing/scam classification | **Yes** | Not required (local) | Data stays in memory; zero egress |
| **Local OCR (`windows_media_ocr` / `pytesseract`)** | None (in-process) | Screenshot text extraction | **Yes** | Not required (local) | Image processed in memory and discarded |
| **CISA KEV Catalog (`cisa.gov`)** | Outbound `GET` only (no user data) | Public CVE threat telemetry | **Yes (on Sync)** | Built-in public feed | Zero user data transmitted |
| **abuse.ch Feodo Tracker (`feodotracker.abuse.ch`)** | Outbound `GET` only (no user data) | Aggregated botnet C2 counts | **Yes (on Sync)** | Built-in public feed | Raw IPs discarded immediately on ingest |
| **Google Safe Browsing API v4** | Extracted URLs (when enabled) | URL reputation lookup | **No** (not configured) | Requires API key in `.env` | URL paths/domains sent to Google if enabled |
| **VirusTotal API v3** | URL ID hash / lookup | Multi-engine URL reputation | **No** (not configured) | Requires API key in `.env` | Lookup query sent to VirusTotal if enabled |
| **Google Maps JS API** | Browser viewport / referrer | Vector world map tiles | **No** (not configured) | Requires `GOOGLE_MAPS_API_KEY` | Standard Google Maps browser request if enabled |
| **Microsoft Azure AI / Graph / Defender** | None (placeholders only) | Future enterprise integration | **No** (disabled) | Requires official OAuth/MSAL | Not active; zero data sent |
| **Analytics / Ad Trackers** | None | — | **No** | — | Zero third-party analytics included |

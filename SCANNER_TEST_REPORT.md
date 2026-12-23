# SafeLink AI — Scanner Test & Unified Envelope Report

**Audit Date:** 2026-12-23  
**Suite:** `tests/test_phase2_upgrade.py`, `tests/test_detection.py`, `tests/test_qr.py`, `tests/test_api.py`

## Canonical 5-Tier Risk Classification (`ai/ai_detector.py`)
| Classification | Score Band | Condition | Legacy `risk_level` |
|---|---|---|---|
| **VERIFIED SAFE** | `0–30` | No suspicious indicators; trusted allowlist or complete local check (no absolute guarantee) | `Low Risk` |
| **UNVERIFIED** | `0–30` | Unknown domain/URL, missing headers, or unavailable external reputation API | `Low Risk` |
| **SUSPICIOUS** | `31–60` | One or more suspicious indicators; manual verification recommended | `Medium Risk` |
| **HIGH RISK** | `61–84` | Multiple strong phishing/scam indicators; avoid interacting | `High Risk` |
| **CRITICAL** | `85–100` | Strong evidence of high-danger phishing/scam or external TI match; immediate action | `High Risk` |

## Unified 10-Field Scanner Envelope
Every scanner now returns all required fields alongside backward-compatible legacy keys:
1. `scan_id` (`SL-<id>` when stored in SQLite, `SL-MEM-<hash8>` when in-memory)
2. `risk_score` (`0–100`)
3. `risk_classification` (`VERIFIED SAFE` | `UNVERIFIED` | `SUSPICIOUS` | `HIGH RISK` | `CRITICAL`)
4. `detection_reasons` (list of evidence objects with category, title, severity, score impact)
5. `suspicious_indicators` (`{"keywords": [...], "urls": [...]}`)
6. `recommended_action` (single classification-aligned primary directive)
7. `scan_timestamp` (UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`)
8. `detection_method` + `detection_mode_label` (`hybrid` | `rule-based`)
9. `analysis_limitations` (explicit caveats on missing TI, dataset size, and zero absolute guarantees)
10. `scanner_type` (`email` | `sms` | `url` | `qr` | `domain` | `email_auth` | `screenshot` | `call` | `upi` | `job_lottery`)

## Measured Test Coverage
- **58 / 58 tests passed** across `test_phase2_upgrade`, `test_threat_map`, `test_v3_modules`, `test_api`, `test_detection`, `test_ml`, `test_qr`, and `security.security_tests` (`7.054s`).
- Verified empty input (`400`), oversized SMS (`400`), malformed/disallowed URL `javascript:alert(1)` (`400`), SVG masquerading as QR (`400`), trusted URL (`VERIFIED SAFE`), unknown URL (`UNVERIFIED`), high-risk phishing email/SMS (`HIGH RISK`/`CRITICAL`), and phishing QR decode (`PASS`).

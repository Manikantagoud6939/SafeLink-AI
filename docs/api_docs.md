# SafeLink 2.0 — REST API Reference

Base URL (local): `http://127.0.0.1:8000`  
Interactive OpenAPI / Swagger UI: `http://127.0.0.1:8000/api/docs`

> **Security Notes**
> - All `/api/*` endpoints return `Cache-Control: no-store`.
> - If `SAFELINK_API_TOKEN` is set in `.env`, supply `X-API-Key: <token>` or `Authorization: Bearer <token>` on `/api/*` routes (except `/api/health`).
> - If `SAFELINK_ADMIN_TOKEN` is set in `.env`, supply `X-Admin-Token: <token>` (or Bearer token) on `/api/admin/*`.
> - JSON request body cap: `64 KB`. Image uploads (QR/Screenshot): `5 MB`. Transcript `.txt` uploads: `30 KB`.

---

## Core & Health

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Service status, SQLite connectivity, ML load status, OCR availability (`ocr_engine`), rate-limit status. |
| `GET` | `/api/dashboard?days=` | Real SQLite KPIs, daily/weekly series, channel breakdown (all 10 channels), `analysis_source_breakdown` (`live_api` vs `local_offline`), top categories, recent scans. |
| `GET` | `/api/model/evaluation` | Actual held-out ML metrics (`accuracy`, `precision`, `recall`, `f1_score`, `false_positive_rate`, confusion matrix). |
| `GET` | `/api/integrations/status` | Honest readiness flags for Google Safe Browsing, VirusTotal, and Microsoft OAuth/MSAL blueprints. |

## Threat Analysis Endpoints (`POST`, Rate-Limited)

| Endpoint | Body / Form | Notes |
|---|---|---|
| `/api/analyze/email` | JSON `{content, subject?, sender?, language?, check_threat_intel?}` | ML + NLP + rules + embedded URLs + attachment indicators. |
| `/api/analyze/sms` | JSON `{content, language?, check_threat_intel?}` | Smishing/KYC/OTP/prize/delivery detection + EN/HI/TE script tag. |
| `/api/analyze/url` | JSON `{url, language?, check_threat_intel?}` | Zero-execution lexical inspection + optional TI API. |
| `/api/analyze/domain` | JSON `{url, language?, check_threat_intel?}` | Adds Levenshtein lookalikes (SBI/HDFC/Paytm/Microsoft), Shannon entropy, static redirect chain parsing. |
| `/api/analyze/email-auth` | JSON `{raw_headers?, sender?, reply_to?, language?}` | Offline RFC 5322 `HeaderParser` for SPF/DKIM/DMARC & From/Reply-To/Return-Path mismatches. Missing headers return `overall_status: "unavailable"`. |
| `/api/analyze/qr` | Multipart `file` (<= 5 MB), `language?`, `check_threat_intel?` | In-memory OpenCV decode. Detects URLs and `upi://pay?...` URIs without auto-opening or paying. |
| `/api/analyze/screenshot` | Multipart `file` (PNG/JPG/JPEG <= 5 MB), `language?`, `check_threat_intel?` | Local offline OCR (`pytesseract` or Windows 11 `Windows.Media.Ocr`) + multi-engine threat scan. Deletes temp image in `finally`. |
| `/api/analyze/call-transcript` | JSON `{transcript, language?, check_threat_intel?}` | EN/HI/TE fake police/digital-arrest/bank/OTP transcript scan. `live_call_detection: false`. |
| `/api/analyze/transcript-file` | Multipart `file` (`.txt` UTF-8 <= 30 KB), `language?`, `check_threat_intel?` | Rejects non-`.txt` and binary/null-byte files. |
| `/api/analyze/upi` | JSON `{text?, upi_id?, amount?, qr_payload?, language?, check_threat_intel?}` | Fake refunds, collect-request traps, PIN/OTP requests, suspicious `upi://pay` notes. `payment_initiated: false`. |
| `/api/analyze/job-lottery` | JSON `{content, language?, check_threat_intel?}` | Advance-fee, WFH daily-pay task scams, fake lottery/KBC lures, Telegram/WhatsApp redirects. |

Every analysis response includes: `risk_score` (`0–100`), `risk_level`, `severity_tier`, `prediction`, `detection_method`, `analysis_source` (`local_offline` | `live_api`), `confidence_info` (`value`, `calibrated`, `type`, `uncertainty_note`), `reasons` / `evidence`, `recommendations`, and `stored_raw_content: false`.

## History, Reports, Incidents & Privacy

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/history` | Filters: `limit`, `analysis_type` (all 10 types), `risk_level`, `search`, `days`. |
| `DELETE` | `/api/history/{id}` | Deletes single record (64-bit SQLite integer bounds validated). |
| `DELETE` | `/api/history` | Clears all anonymized history summaries. |
| `GET` / `POST` | `/api/privacy/settings` | Read or toggle `store_history` SQLite logging. |
| `GET` | `/api/reports/summary?days=` | JSON telemetry + ML metrics + integration readiness. |
| `GET` | `/api/reports/pdf?days=` | Downloadable multi-section PDF 1.4 summary report. |
| `POST` | `/api/reports/analysis-pdf` | Single-scan PDF 1.4 download. `include_raw` defaults to `false` (omits raw private message unless opted in). |
| `POST` | `/api/incidents/generate` | Structured incident draft + official reporting channels (`cybercrime.gov.in` / `1930`, bank desk, IT/M365). `auto_submitted_to_authorities: false`. |
| `POST` | `/api/incidents/pdf` | Downloadable PDF 1.4 incident report. |
| `GET` | `/api/incidents` | List saved anonymized incident metadata drafts. |

## Feedback & Admin Governance

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/feedback` | Standard | Mark verdict `phishing` or `legitimate`. Redacts sensitive PII in optional note. Never triggers auto-retraining. |
| `GET` | `/api/admin/overview` | `X-Admin-Token` (if set) | Aggregated usage stats, live vs offline counts, model metrics, service/OCR availability. Zero raw private submissions exposed. |
| `GET` | `/api/admin/feedback` | `X-Admin-Token` (if set) | Filterable review queue (`status=pending\|approved\|rejected`). |
| `POST` | `/api/admin/feedback/{id}/review` | `X-Admin-Token` (if set) | Manually mark `approved` or `rejected` (`auto_retrain_triggered: false`). |
| `GET` | `/api/admin/feedback/export?format=json\|csv` | `X-Admin-Token` (if set) | Exports ONLY `approved` privacy-redacted feedback rows (CSV formula-injection neutralized; never auto-retrains). |

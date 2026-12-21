# SafeLink 2.0 — System Architecture Documentation

## 1. End-to-End Architecture Flow

```text
User (Desktop / Tablet / Mobile Browser • Dark & Light Theme)
  │
  ▼
Frontend Dashboard (HTML5 / CSS3 / Vanilla JS • i18n EN / HI / TE • XSS-Safe DOM)
  │  HTTPS / REST + Multipart
  ▼
FastAPI Backend (CORS • CSP • Security Headers • Rate Limiter • 64 KB / 5 MB / 30 KB Limits)
  │  Optional API Token (`SAFELINK_API_TOKEN`) & Admin Token (`SAFELINK_ADMIN_TOKEN`)
  ▼
Input Validation & PII Redaction (`security/validation.py` + `security/redaction.py`)
  │
  ▼
Unified Detection Engine (`ai/ai_detector.py` — Signal Deduplication + Confidence Info)
  ├── ML Phishing Classifier (`ml/` — Calibrated Logistic Regression + Heuristic Fallback)
  ├── Email & SMS Phishing Detector (`ai/phishing_detector.py` — Highlighting & Script Tag)
  ├── Domain Intelligence (`ai/domain_intelligence.py` — Lookalikes, Entropy, Static Redirects)
  ├── Email Header Auth Parser (`ai/email_auth.py` — Offline SPF / DKIM / DMARC; Never Fakes Pass)
  ├── Smart QR Scanner (`ai/qr_analyzer.py` — OpenCV In-Memory URL & `upi://pay` Decoder)
  ├── Screenshot OCR Analyzer (`ai/screenshot_analyzer.py` — Local `pytesseract` / Win11 OCR)
  ├── Call Transcript Analyzer (`ai/scam_modules.py` — EN / HI / TE; Transcript-Only)
  ├── UPI & Payment Scam Module (`ai/scam_modules.py` — Zero Payment Execution)
  ├── Job & Lottery Scam Module (`ai/scam_modules.py` — Advance-Fee & Task Scams)
  └── Optional Threat Intelligence API (`ai/threat_intel.py` — Safe Browsing v4 / VirusTotal v3)
  │
  ▼
Risk Assessment Engine (0–30 Low / Safe / Unverified | 31–60 Suspicious | 61–84 High | 85–100 Critical)
  │
  ├──► Privacy-Safe SQLite (`safelink.db`: `analysis_history`, `user_feedback`, `incident_reports`, `app_settings`)
  ├──► PDF 1.4 & JSON Export (`backend/pdf_export.py` — Single-Scan Privacy Opt-In, Summary & Incident PDFs)
  ├──► Incident Report Builder (`backend/incident_reporter.py` — Never Auto-Contacts Authorities)
  └──► Optional Microsoft Services Blueprints (Entra ID / Graph / Outlook / Azure AI / Defender — Inactive Until Configured)
```

## 2. Key Architectural Guarantees

1. **Zero Automatic Execution**: Submitted URLs, redirect parameters, QR destinations, and uploaded images/files are never fetched, opened, or executed.
2. **Honest Verification & Uncertainty**: Missing email headers report `authentication_verified: false`; unknown low-risk URLs report `Unverified`; offline OCR/rules report `confidence_info.calibrated: false` (`value: null`); live API checks are tracked separately from `local_offline` analyses.
3. **Privacy-by-Default**: Raw private email bodies, SMS texts, screenshots, and call transcripts are never stored in SQLite. Single-scan PDF exports omit raw text unless the user explicitly checks the opt-in toggle. Feedback notes and incident notes pass through `redact_sensitive_text()`.
4. **Controlled Moderation**: User feedback queues for manual admin review (`pending` -> `approved` / `rejected`) and **never triggers automatic model retraining**.
5. **No Double-Counting**: `deduplicate_reasons()` merges overlapping warning topics before scoring so identical signals aren't counted twice.

# SafeLink AI — Phishing, Scam & Cyber Threat Detection Platform

SafeLink AI is an interactive cybersecurity web application designed to help users and Microsoft 365 environments evaluate suspicious emails, SMS messages, and URLs before clicking or responding.

> **Transparency & Prototype Disclaimer:**
> SafeLink AI's default local engine uses **explainable rule-based heuristics and weighted pattern analysis** (it does **not** claim to be a trained machine-learning model). Risk scores (`0–100`) are prototype estimates to support user awareness, not guaranteed security verdicts. Microsoft ecosystem integrations (Azure AI Foundry, Microsoft Graph, Outlook, Entra ID, Microsoft Defender) are architectural roadmap designs and are **not active by default**.

---

## Key Features

- **Email Phishing Detection (`POST /api/analyze/email`)**: Detects urgency lures, brand/sender impersonation (e.g., lookalike Microsoft 365 domains, free webmail spoofing, `From` vs `Reply-To` mismatches), credential requests, Business Email Compromise (BEC)/gift-card scams, and embedded links.
- **SMS / Smishing Detection (`POST /api/analyze/sms`)**: Identifies OTP/PIN theft attempts (while avoiding false positives on legitimate *"Do NOT share this OTP"* bank alerts), fake delivery/toll fees, fake prize offers, and shortened links.
- **Zero-Execution URL Threat Inspection (`POST /api/analyze/url`)**: Inspects URLs purely via static lexical parsing—never opens, fetches, crawls, or resolves DNS for submitted links. Detects raw IP hosts, `@` authority tricks, Punycode/IDN homographs, subdomain brand spoofing, suspicious TLDs, URL shorteners, non-HTTPS links, and executable extensions.
- **Explainable Risk Scoring (`0–100`)**:
  - `0–29`: **Low Risk**
  - `30–59`: **Medium Risk**
  - `60–100`: **High Risk**
  - Displays scored indicator reasons and tailored protective recommendations.
- **Privacy-Safe SQLite Dashboard & History**: Tracks KPI metrics, interactive Canvas charts (Risk Distribution Donut + Channel Breakdown Bar Chart), and anonymized history summaries without storing raw private message text.

---

## Project Architecture

```text
SafeLink-AI project folder/
├── main.py                     # Uvicorn local entry point
├── config.py                   # Environment-driven configuration & security limits
├── requirements.txt            # Python package dependencies
├── .env.example                # Safe environment variable template
├── README.md                   # Complete project & API documentation
│
├── frontend/
│   ├── index.html              # 8-view responsive dark-navy UI
│   ├── style.css               # Microsoft Fluent-inspired dark theme & layout
│   └── script.js               # Fetch API client, Canvas charts, XSS-safe DOM rendering
│
├── backend/
│   ├── api.py                  # FastAPI routes, security headers, 64 KB size-limit middleware
│   ├── analyzer.py             # Validation -> detection -> anonymized storage pipeline
│   └── database.py             # Privacy-safe SQLite storage manager
│
├── ai/
│   ├── ai_detector.py          # Modular ThreatIntelligenceService + future Azure adapter
│   ├── phishing_detector.py    # Email & SMS heuristic detection rules
│   └── url_analyzer.py         # Offline lexical URL extraction & spoofing analyzer
│
├── security/
│   ├── validation.py           # Input sanitization, URL validation, defanging, SHA-256 fingerprinting
│   └── security_tests.py       # Automated security tests (XSS, SQLi, 413 limits, privacy, zero-network)
│
├── tests/
│   ├── test_detection.py       # Unit tests for detection logic, boundaries, false positives/negatives
│   └── test_api.py             # FastAPI endpoint & persistence integration tests
│
├── presentation/
│   └── project_details.md      # 10-slide hackathon presentation outline & demo script
│
└── static/
    └── safelink-logo.svg       # Vector brand shield asset
```

---

## Installation & Setup (Windows 11 + VS Code)

### Option A: Using Python 3.14 (`py -3.14` if packages are already available)
1. Open this folder in **Visual Studio Code**.
2. Verify FastAPI & Uvicorn are available:
   ```powershell
   py -3.14 -c "import fastapi, uvicorn; print('Ready')"
   ```
3. Run the application:
   ```powershell
   py -3.14 main.py
   ```
4. Open your browser to `http://127.0.0.1:8000/`.

### Option B: Using a Fresh Virtual Environment
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

### Optional Environment Variables
Copy `.env.example` to `.env` if you want to customize host, port, or request limits:
- `SAFELINK_HOST` (default `127.0.0.1`)
- `SAFELINK_PORT` (default `8000`)
- `SAFELINK_MAX_BODY_BYTES` (default `65536`)
- `AZURE_AI_ENABLED` (default `false` — future Azure AI Foundry adapter remains inactive unless explicitly configured)

---

## Project Workflow

1. **User Input**: User submits an email, SMS, or URL in the web UI (or sends JSON to `/api/analyze/*`).
2. **Validation & Size Guards**: Middleware enforces a 64 KB HTTP body limit; `security/validation.py` rejects null bytes, control characters, empty strings, oversized fields, and unsafe pseudo-URL schemes (`javascript:`, `data:`, `file:`).
3. **Offline Threat Analysis**: `ai/phishing_detector.py` and `ai/url_analyzer.py` compute weighted heuristic signals and defang URLs (`hxxps://...`) without making outbound DNS or HTTP requests.
4. **Scoring & Guidance**: `ai/ai_detector.py` classifies the `0–100` score into Low/Medium/High Risk, constructs a non-sensitive summary, and generates protective next steps.
5. **Privacy-Safe Persistence**: `backend/database.py` writes only anonymized metadata (score, level, indicator count, categories, one-way SHA-256 fingerprint, UTC timestamp) to `safelink.db`.

---

## API Documentation

Interactive Swagger docs are also available locally at `http://127.0.0.1:8000/api/docs`.

| Method | Endpoint | Purpose | Request Body / Query Params |
|---|---|---|---|
| `GET` | `/api/health` | Health check, DB status, and engine transparency flags | None |
| `POST` | `/api/analyze/email` | Analyze email text, optional subject & sender | `{"content": "...", "subject": "...", "sender": "..."}` |
| `POST` | `/api/analyze/sms` | Analyze SMS/smishing text | `{"content": "..."}` |
| `POST` | `/api/analyze/url` | Offline lexical URL threat check | `{"url": "https://..."}` |
| `GET` | `/api/dashboard` | KPI counts, average score, channel breakdown, recent 8 scans | None |
| `GET` | `/api/history` | Filtered anonymized analysis logs | `?limit=50&analysis_type=email&risk_level=High%20Risk` |

### Error Response Format
Validation (`400`), schema (`422`), and oversized body (`413`) errors return consistent JSON without stack traces:
```json
{
  "error": "Validation Error",
  "detail": "Email content cannot be empty or whitespace only.",
  "status_code": 400
}
```

---

## Database Explanation (Privacy-by-Design)

SQLite (`safelink.db`) contains a single `analysis_history` table:
- `id`, `analysis_type`, `risk_score`, `risk_level`, `summary`, `indicator_count`, `categories_json`, `urls_count`, `engine_mode`, `content_fingerprint`, `created_at`

**What is NOT stored:**
- Raw email bodies, SMS contents, sender addresses, passwords, OTP codes, or unmasked URL query parameters are **never** written to SQLite by default.
- `content_fingerprint` stores a truncated one-way SHA-256 prefix plus character length (e.g., `sha256:9f3a1c82d41e (342 chars)`).

---

## Security Controls Implemented

- **Zero-Execution URL Policy**: No `requests`, `httpx`, `urllib.request`, or DNS sockets are ever called during URL or message inspection.
- **DOM XSS Prevention**: `frontend/script.js` strictly uses `document.createElement` and `textContent` (never `innerHTML`) to render API responses and errors.
- **HTTP Security Headers**: Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy`, and `Cache-Control: no-store` on `/api/*`.
- **Parameterized SQL**: All SQLite queries use `?` parameter binding.
- **No Sensitive Logging**: Server logs avoid printing submitted email/SMS payloads or URLs.

---

## Testing Report

Run the complete automated test suite using:
```powershell
py -3.14 -m unittest tests.test_detection tests.test_api security.security_tests -v
```

Test coverage across **26 automated test cases**:
- `tests/test_detection.py` (**14 tests**): Normal emails/SMS, M365 phishing, BEC wire/gift-card scams, subtle phishing (false-negative guard), legitimate bank OTP alerts & casual Gmail messages (false-positive guard), fraudulent URLs (subdomain spoofing, raw IP, `@` trick, Punycode/IDN homographs), shorteners, defanged extraction, and `0–29 / 30–59 / 60–100` classification boundaries.
- `tests/test_api.py` (**5 tests**): Frontend asset serving, `/api/health`, end-to-end `/api/analyze/*`, `/api/dashboard` aggregation, `/api/history` filtering, empty/invalid/malformed JSON handling, and length limits.
- `security/security_tests.py` (**7 tests**): Security headers, `413 Payload Too Large` body enforcement, null-byte rejection, SQL injection resilience, mocked socket verification proving zero network calls, raw SQLite inspection confirming zero stored private text/tokens, and static check ensuring no unsafe `innerHTML` in `script.js`.

---

## Future Scope & Microsoft Ecosystem Roadmap

The following enterprise integrations represent planned future architecture and are **not active in this prototype**:
1. **Azure AI Foundry**: Semantic LLM classification via `AzureAIFoundryAdapter` (configured via environment variables) to enhance multilingual and zero-day social-engineering detection.
2. **Microsoft Graph & Outlook Add-in**: Official OAuth 2.0 delegated permissions with user/admin consent (never asking users for passwords directly) to surface SafeLink risk cards directly in Outlook.
3. **Microsoft Entra ID**: Enterprise SSO and correlation with anomalous sign-in telemetry.
4. **Microsoft Defender for Office 365**: Escalating user-reported threats and anonymized indicators to SOC triage queues.

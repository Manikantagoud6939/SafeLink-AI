# SafeLink — AI-Powered Phishing, Scam, URL & QR Threat Detection Platform

SafeLink is an upgraded full-stack cybersecurity web application combining a **calibrated scikit-learn ML classifier**, **lexical URL threat analysis**, **OpenCV QR-code decoding**, **suspicious keyword highlighting**, **multilingual support (English, Hindi, Telugu)**, and **privacy-first SQLite controls**.

---

## 1. Features Implemented

- **Real ML Phishing Classifier (`ml/`)**: Word + character n-gram TF-IDF + 20 cybersecurity lexical features trained with calibrated `LogisticRegression` (`CalibratedClassifierCV`), saved via `joblib` (`models/phishing_model.joblib`), with automatic heuristic fallback if unavailable.
- **Multi-Channel Scanners**:
  - **Email Scanner**: Detects sender/domain spoofing, `From`/`Reply-To` mismatches, urgency coercion, credential requests, BEC wire/gift-card lures, and embedded URLs.
  - **SMS Scanner**: Detects fake prizes, parcel delivery fees, KYC/banking warnings, OTP theft (while preserving legitimate *"Do NOT share this OTP"* bank alerts), and shortened links.
  - **URL Scanner**: Offline lexical analysis (IP hosts, `@` authority tricks, Punycode/IDN homographs, subdomain spoofing, suspicious TLDs, shorteners, credential paths). Explicitly notes HTTPS encryption alone does not prove site safety.
  - **QR Scanner**: Upload PNG/JPEG/WEBP/BMP/GIF images (`<= 5 MB`), decode embedded QR payloads in memory via OpenCV, inspect extracted destinations safely, and warn users without ever auto-opening links.
- **Risk Score vs. Model Confidence**:
  - **Risk Tiers**: `0–30` Low Risk (`Safe` for trusted allowlisted domains or `Unverified (No Patterns Found)` for unknown URLs), `31–60` Suspicious (Medium Risk), `61–84` High Risk, `85–100` Critical Risk.
  - **Model Confidence**: Calibrated ML probability (`%`) for the predicted label, displayed separately from the operational Risk Score (`0–100`).
- **Suspicious Keyword & URL Highlighting**: Inline `<mark>` highlights for `URGENT`, `VERIFY ACCOUNT`, `CLICK HERE`, `WIN PRIZE`, `OTP`, `PASSWORD`, `ACCOUNT BLOCKED`, `KYC UPDATE`, `CLAIM NOW`, `BANK VERIFICATION`, plus a safeguard preventing single-keyword false positives.
- **Multilingual UI & Verdicts**: Full runtime switching across **English (`en`)**, **Hindi (`hi`)**, and **Telugu (`te`)** for navigation, dashboard labels, severity categories, alerts, recommendations, and error messages.
- **Enterprise UI & Privacy Controls**: Collapsible sidebar, Dark Navy / Light Enterprise themes, Notification Center, Analyst Profile, Global Search, Camera + Upload QR scanning (`<= 5 MB`), interactive charts with hover tooltips, loading skeletons, PDF (`GET /api/reports/pdf`) & JSON report exports, optional `SAFELINK_API_TOKEN` auth guard, rate limiting (`429`), zero raw private message storage, history toggle, and single/bulk deletion.
- **18-Section Cybersecurity Platform**: Overview Dashboard (Status Bar, KPIs & Threat Detection Activity Graph), URL Scanner, Domain Intelligence (lookalikes, entropy, static redirect chains), Email Scanner, Email Authentication (offline SPF/DKIM/DMARC), SMS Scanner, QR Scanner (Upload, Camera & `upi://pay` URIs), Screenshot Analyzer (local Windows 11 OCR), Call Transcript Analyzer (EN/HI/TE + `.txt` upload; NOT live calls), UPI Scam Detection (zero payment execution), Job & Lottery Scams, Threat Intelligence / Analytics (Live vs. Local source breakdown, Confusion Matrix & ML Metrics), Scan History (all 10 channels), Security Reports (Summary PDF, Single-Scan Privacy-Opt-In PDF & Incident Report PDF), Feedback (PII-redacted manual review), Admin Dashboard (optional `SAFELINK_ADMIN_TOKEN`), Settings, and Help & Support.

---

## 2. Features Requiring External Configuration (Optional / Inactive by Default)

These integrations are implemented modularly and safely report `not_configured` / `inactive` until you provide credentials in `.env`:
- **Google Safe Browsing API v4**: Requires `GOOGLE_SAFE_BROWSING_API_KEY`.
- **VirusTotal API v3**: Requires `VIRUSTOTAL_API_KEY`.
- **Microsoft Azure & Azure AI Foundry**: Requires `AZURE_AI_ENABLED=true`, `AZURE_AI_ENDPOINT`, `AZURE_AI_DEPLOYMENT`, `AZURE_AI_API_KEY`.
- **Microsoft Graph / Outlook / Defender / M365**: Requires Azure Entra ID app registration (`MS_GRAPH_TENANT_ID`, `MS_GRAPH_CLIENT_ID`, `MS_DEFENDER_ENABLED`) and official OAuth 2.0 user/admin consent (`Mail.Read`, `ThreatSubmission.ReadWrite`). SafeLink never collects user Microsoft passwords.
- **HTTPS TLS Server Mode**: Requires `SAFELINK_SSL_CERTFILE` and `SAFELINK_SSL_KEYFILE` paths.

---

## 3. Installation & Running Locally (Windows 11 / VS Code)

### Option A: Using Python 3.14 (`py -3.14`)
```powershell
cd "C:\Users\manik\Downloads\SafeLink-AI project folder"
pip install -r requirements.txt   # if packages are not already installed in your Python env
py -3.14 -m ml.train_model        # optional: re-trains ML model & refreshes evaluation_report.json
py -3.14 main.py
```

### Option B: Virtual Environment
```powershell
cd "C:\Users\manik\Downloads\SafeLink-AI project folder"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m ml.train_model
python main.py
```

Open **`http://127.0.0.1:8000/`** on this laptop, or open the printed **Network access** URL (e.g., `http://<your-wifi-ip>:8000/`) from phones, tablets, or other laptops on the same Wi-Fi network. (To restrict access to this machine only, set `SAFELINK_HOST=127.0.0.1` in `.env`.) Interactive Swagger docs are at `/api/docs`.

---

## 4. Dataset & Actual Held-Out Model Evaluation Results

See [data/DATASET.md](data/DATASET.md) for dataset schema and instructions on training with larger corpora.
Training (`data/train_dataset.csv`, 156 rows) and testing (`data/test_dataset.csv`, 52 rows) sets are strictly disjoint (`0` overlapping texts).

**Observed Evaluation Metrics (`models/evaluation_report.json`):**
- **5-Fold Train CV F1 (mean ± std):** `0.9300 ± 0.0505`
- **Held-Out Test Accuracy:** `92.31%` (`0.9231`)
- **Held-Out Precision:** `100.0%` (`1.0000`)
- **Held-Out Recall:** `84.62%` (`0.8462`)
- **Held-Out F1-Score:** `91.67%` (`0.9167`)
- **False-Positive Rate (FPR):** `0.0%` (`0.0000`)
- **Brier Score:** `0.0499`
- **Confusion Matrix (`52` test samples):** `TN = 26`, `FP = 0`, `FN = 4`, `TP = 22`

---

## 5. API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Health, SQLite, rate-limit, and ML model load status |
| `POST` | `/api/analyze/email` | Analyze email content, optional sender/subject, language (`en`/`hi`/`te`) |
| `POST` | `/api/analyze/sms` | Analyze SMS text with KYC/OTP/prize/delivery detection |
| `POST` | `/api/analyze/url` | Static lexical URL analysis + optional Threat Intel API lookup |
| `POST` | `/api/analyze/qr` | Multipart image upload -> OpenCV QR decode -> destination analysis |
| `GET` | `/api/dashboard` | Real SQLite counts (`urls_scanned_count`, `safe_urls_count`, `high_risk_messages_count`, `suspicious_messages_count`, `activity_series`), charts, recent scans (`?days=`) |
| `GET` | `/api/history` | Searchable & filtered anonymized scan history (`limit`, `analysis_type`, `risk_level`, `search`, `days`) |
| `DELETE` | `/api/history/{id}` | Delete a single scan summary record |
| `DELETE` | `/api/history` | Clear all scan history records |
| `GET` | `/api/model/evaluation` | Actual held-out ML metrics & confusion matrix |
| `GET` | `/api/integrations/status` | Microsoft & Threat Intelligence API configuration readiness |
| `GET` / `POST` | `/api/privacy/settings` | Read or toggle anonymized SQLite history logging |
| `GET` | `/api/reports/summary` | Exportable JSON security & telemetry summary |
| `GET` | `/api/reports/pdf` | Downloadable PDF 1.4 security & telemetry report |

---

## 6. Live Demo Instructions (Fictional Sample Data)

1. **Legitimate Email**: Open **Email Scanner** → click **Legitimate Email** → **Analyze Email** → verifies `Low Risk (0–30)`.
2. **Phishing Email**: Click **Phishing Email (M365)** → **Analyze Email** → shows `High Risk`, ML prediction + calibrated confidence, `<mark>` keyword/URL highlights, and defanged URL (`hxxp://micros0ft-login-verify[.]xyz/...`).
3. **Suspicious SMS**: Open **SMS Scanner** → click **KYC / OTP Scam** → **Analyze SMS** → flags KYC/OTP theft and `bit.ly` shortener (`High Risk`).
4. **Legitimate vs. Suspicious URLs**: Open **URL Scanner** → test **Legitimate URL** (`https://learn.microsoft.com/en-us/entra/identity/` → `Low Risk`) and **Suspicious URL** (`http://login.microsoftonline.com.verify-account-auth.xyz/...` → `High Risk`). Never open suspicious URLs in a browser tab.
5. **QR Code Scan**: Open **QR Scanner** → click **Test Phishing QR Image** (`static/demo_qr_phish.png`) → **Decode & Analyze QR** → shows decoded defanged destination (`hxxp://micros0ft-login-verify[.]xyz/oauth2/signin?qr=demo`), `High Risk`, and safety warning.
6. **Multilingual Switch**: Switch the topbar selector between **English**, **हिन्दी (Hindi)**, and **తెలుగు (Telugu)** and re-run a scan to see localized UI, risk levels, and recommendations.

---

## 7. Automated Testing Report

Run the full test suite (51 tests across 6 test modules):
```powershell
py -3.14 -m unittest tests.test_ml tests.test_qr tests.test_detection tests.test_api security.security_tests tests.test_v2_modules -v
```
Covers ML train/test disjointness, heuristic fallback, QR + `upi://pay` decoding, SVG/corrupted image rejection, Windows OCR extraction, EN/HI/TE call transcripts, domain lookalikes/entropy/static redirects, missing-header SPF/DKIM/DMARC honesty, signal deduplication, PII redaction, privacy opt-in single-scan PDF, incident reports, feedback non-auto-retraining, admin token guard, rate limiting (`429`), payload limits (`413`), SQL injection resistance, zero network execution, and raw SQLite privacy inspection.

See [docs/architecture.md](docs/architecture.md), [docs/api_docs.md](docs/api_docs.md), [presentation/demo_script.md](presentation/demo_script.md), and [presentation/project_details.md](presentation/project_details.md).

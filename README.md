# SafeLink AI — AI-Powered Phishing, Scam, URL & QR Threat Detection Platform

SafeLink AI is an upgraded full-stack cybersecurity web application combining a **calibrated scikit-learn ML classifier**, **lexical URL threat analysis**, **OpenCV QR-code decoding**, **suspicious keyword highlighting**, **multilingual support (English, Hindi, Telugu)**, and **privacy-first SQLite controls**.

---

## 1. Features Implemented

- **Real ML Phishing Classifier (`ml/`)**: Word + character n-gram TF-IDF + 20 cybersecurity lexical features trained with calibrated `LogisticRegression` (`CalibratedClassifierCV`), saved via `joblib` (`models/phishing_model.joblib`), with automatic heuristic fallback if unavailable.
- **Multi-Channel Scanners**:
  - **Email Scanner**: Detects sender/domain spoofing, `From`/`Reply-To` mismatches, urgency coercion, credential requests, BEC wire/gift-card lures, and embedded URLs.
  - **SMS Scanner**: Detects fake prizes, parcel delivery fees, KYC/banking warnings, OTP theft (while preserving legitimate *"Do NOT share this OTP"* bank alerts), and shortened links.
  - **URL Scanner**: Offline lexical analysis (IP hosts, `@` authority tricks, Punycode/IDN homographs, subdomain spoofing, suspicious TLDs, shorteners, credential paths). Explicitly notes HTTPS encryption alone does not prove site safety.
  - **QR Scanner**: Upload PNG/JPEG/WEBP/BMP/GIF images (`<= 2 MB`), decode embedded QR payloads in memory via OpenCV, inspect extracted destinations safely, and warn users without ever auto-opening links.
- **Risk Score vs. Model Confidence**:
  - **Risk Categories**: `0–30` Low Risk, `31–60` Medium Risk, `61–100` High Risk.
  - **Model Confidence**: Calibrated ML probability (`%`) for the predicted label, displayed separately from the operational Risk Score (`0–100`).
- **Suspicious Keyword & URL Highlighting**: Inline `<mark>` highlights for `URGENT`, `VERIFY ACCOUNT`, `CLICK HERE`, `WIN PRIZE`, `OTP`, `PASSWORD`, `ACCOUNT BLOCKED`, `KYC UPDATE`, `CLAIM NOW`, `BANK VERIFICATION`, plus a safeguard preventing single-keyword false positives.
- **Multilingual UI & Verdicts**: Full runtime switching across **English (`en`)**, **Hindi (`hi`)**, and **Telugu (`te`)** for navigation, dashboard labels, risk categories, recommendations, and error messages.
- **Security & Privacy Controls**: Per-IP rate limiting (`429`), `64 KB` JSON / `2 MB` QR upload size limits, XSS-safe DOM rendering (zero `innerHTML`), CSP + security headers, optional HTTPS TLS (`SSL_CERTFILE`/`SSL_KEYFILE`), zero raw private message storage, history logging toggle (`POST /api/privacy/settings`), and single/bulk history deletion (`DELETE /api/history`).
- **11-Section Dashboard**: Overview, Email Scanner, SMS Scanner, URL Scanner, QR Scanner, Scan History, Threat Analytics (with live Confusion Matrix), Security Reports (JSON export + Competitor Analysis), Language Settings, Privacy Settings, and About SafeLink AI.

---

## 2. Features Requiring External Configuration (Optional / Inactive by Default)

These integrations are implemented modularly and safely report `not_configured` / `inactive` until you provide credentials in `.env`:
- **Google Safe Browsing API v4**: Requires `GOOGLE_SAFE_BROWSING_API_KEY`.
- **VirusTotal API v3**: Requires `VIRUSTOTAL_API_KEY`.
- **Microsoft Azure & Azure AI Foundry**: Requires `AZURE_AI_ENABLED=true`, `AZURE_AI_ENDPOINT`, `AZURE_AI_DEPLOYMENT`, `AZURE_AI_API_KEY`.
- **Microsoft Graph / Outlook / Defender / M365**: Requires Azure Entra ID app registration (`MS_GRAPH_TENANT_ID`, `MS_GRAPH_CLIENT_ID`, `MS_DEFENDER_ENABLED`) and official OAuth 2.0 user/admin consent (`Mail.Read`, `ThreatSubmission.ReadWrite`). SafeLink AI never collects user Microsoft passwords.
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

Open **`http://127.0.0.1:8000/`** in your browser. Interactive Swagger docs are at `http://127.0.0.1:8000/api/docs`.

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
| `GET` | `/api/dashboard` | Real SQLite counts, channel breakdown, top categories, recent scans |
| `GET` | `/api/history` | Filtered anonymized scan history (`limit`, `analysis_type`, `risk_level`) |
| `DELETE` | `/api/history/{id}` | Delete a single scan summary record |
| `DELETE` | `/api/history` | Clear all scan history records |
| `GET` | `/api/model/evaluation` | Actual held-out ML metrics & confusion matrix |
| `GET` | `/api/integrations/status` | Microsoft & Threat Intelligence API configuration readiness |
| `GET` / `POST` | `/api/privacy/settings` | Read or toggle anonymized SQLite history logging |
| `GET` | `/api/reports/summary` | Exportable JSON security & telemetry summary |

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

Run the full test suite (32 tests across 5 test modules):
```powershell
py -3.14 -m unittest tests.test_ml tests.test_qr tests.test_detection tests.test_api security.security_tests -v
```
Covers ML train/test disjointness, heuristic fallback when model is missing, QR decoding and SVG/corrupted file rejection, single-keyword false-positive guard, Threat Intel API timeout resilience, API endpoints, multilingual responses, privacy toggle/delete, rate limiting (`429`), payload limits (`413`), SQL injection resistance, zero network execution on offline URL/QR scans, and raw SQLite privacy inspection.

See [docs/architecture.md](docs/architecture.md) for the full system architecture diagram and [presentation/project_details.md](presentation/project_details.md) for the hackathon presentation outline.

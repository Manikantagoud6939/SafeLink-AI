# SafeLink 2.0 — Hackathon Live Demo Script & Status Matrix

## 1. Windows 11 PowerShell Launch Commands

```powershell
cd "C:\Users\manik\Downloads\SafeLink-AI project folder"
py -3.14 -m pip install -r requirements.txt   # only if packages are missing
py -3.14 main.py
```

Open `http://127.0.0.1:8000/` in your browser (or the LAN IP printed in the terminal from phones/tablets on the same Wi-Fi).

To run all automated tests (including SafeLink 2.0 modules and security checks):
```powershell
py -3.14 -m unittest tests.test_ml tests.test_qr tests.test_detection tests.test_api security.security_tests tests.test_v2_modules -v
```

---

## 2. 5-Minute Live Demo Flow (All Fictional Data)

1. **Overview & Health (20s)**: Show real SQLite telemetry, dark/light toggle, and switch UI between **English / Hindi / Telugu**.
2. **Domain Intelligence (30s)**: Open **Domain Intelligence** -> click **SBI Lookalike** (`https://onlinesb1-kyc-update.xyz/login`) -> Inspect Domain -> highlight edit-distance lookalike detection and *"Static Redirect Check (NOT followed)"*.
3. **Email Authentication (40s)**: Open **Email Authentication** -> click **Missing Headers** -> Verify Headers (proves SafeLink **never** claims SPF/DKIM/DMARC verified without headers!). Then click **Spoofed Header (Fail)** -> show From/Reply-To mismatch & `SPF=FAIL`, `DMARC=FAIL`.
4. **Smart QR Scanner (30s)**: Open **QR Scanner** -> load **Test Phishing QR Image** -> Decode & Analyze QR -> show defanged link & zero auto-open warning. (Also supports `upi://pay?...` QR images!)
5. **Screenshot OCR Analyzer (40s)**: Open **Screenshot Analyzer** -> upload a PNG/JPG scam SMS screenshot -> **Extract Text & Analyze** -> show offline Windows 11 OCR extraction (`windows_media_ocr`), keyword highlighting, and `"Image NOT saved"` notice.
6. **Call Transcript Analyzer (30s)**: Open **Call Transcripts** -> click **Digital Arrest (EN)**, **Bank OTP Scam (HI)**, or **Bank KYC Scam (TE)** -> show instant multi-language scam detection and `"Not Live Call Interception"` disclaimer.
7. **UPI & Payment Scam Detection (30s)**: Open **UPI Scam Detection** -> click **Fake Refund PIN Trap** or **Suspicious UPI QR URI** -> explain why entering a UPI PIN to receive money is a guaranteed trap (`payment_initiated: false`).
8. **Fake Job & Lottery Scams (20s)**: Open **Job & Lottery Scams** -> click **WFH Task Scam** -> flags daily-pay task lure, WhatsApp/Telegram redirect, and advance registration fee.
9. **Single-Scan PDF, Incident Report & Feedback (30s)**: On any scan result card:
   - Click **Download Scan PDF** (note unchecked privacy toggle: raw text omitted by default).
   - Click **Generate Incident Report** -> show structured report with official `cybercrime.gov.in` / `1930` guidance (`auto_submitted: false`).
   - Click **Flag: Phishing** -> open **Admin Dashboard** -> show aggregated stats, Live vs Local counts, model metrics, and manually **Approve** or **Reject** the feedback (`auto_retrain_enabled: false`).

---

## 3. Feature Implementation Status Matrix

| Feature | Status | Execution Mode |
|---|---|---|
| Calibrated ML Phishing Classifier | Completed | Local offline (`models/phishing_model.joblib`) + fallback |
| Domain Intelligence (lookalikes, entropy, redirect params) | Completed | Local offline (static; DNS/WHOIS age requires external API) |
| Email Header Auth Parser (SPF / DKIM / DMARC) | Completed | Local offline RFC 5322 parser |
| Smart QR Scanner (URLs + `upi://pay`) | Completed | Local in-memory OpenCV + browser camera |
| Screenshot Scam Detection (OCR) | Completed | Local Windows 11 `Windows.Media.Ocr` (Linux uses `pytesseract`) |
| Call Transcript Analyzer (EN / HI / TE + `.txt`) | Completed | Local offline transcript-only (NOT live calls) |
| UPI & Payment Scam Detection | Completed | Local offline (zero payment execution) |
| Fake Job & Lottery Scam Detection | Completed | Local offline |
| Threat Intelligence Dashboard (Live vs Local split) | Completed | Real SQLite telemetry |
| Single-Scan PDF (privacy opt-in) & Incident PDF | Completed | Local zero-dependency PDF 1.4 builder |
| User Feedback & Admin Governance Dashboard | Completed | SQLite + PII redaction + optional `SAFELINK_ADMIN_TOKEN` |
| Google Safe Browsing / VirusTotal APIs | Ready / Optional | Inactive until API keys set in `.env` |
| Microsoft Entra ID / Graph / Outlook / Azure AI / Defender | Blueprint Ready | Inactive until tenant OAuth/MSAL credentials set in `.env` |

## 4. Current Limitations & Future Scope

- **Limitations**: Small benchmark ML dataset (`156` train / `52` test rows, English-heavy); offline analysis cannot perform WHOIS age/live DNS/SSL revocation checks or cryptographic DKIM DNS verification; Windows OCR accuracy depends on screenshot contrast; no live phone audio interception; external Microsoft/TI APIs require user credentials and consent.
- **Future Scope**: Browser extension for hover-time checks; Outlook Office.js add-in using official MS Graph OAuth; Android/iOS companion apps; expanded multilingual transformer model trained on vetted public phishing corpora (UCI/Nazario/PhishTank); optional SIEM/Sentinel alert connector.

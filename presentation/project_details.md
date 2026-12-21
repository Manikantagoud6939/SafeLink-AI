# SafeLink — 10-Slide Hackathon Presentation Outline

**Project Name:** SafeLink v2.0  
**Tagline:** Explainable AI/ML Phishing, SMS, URL & QR Scam Detection Platform  

---

## Slide 1: Project Introduction
- **Title:** SafeLink — AI-Powered Phishing, Scam, URL & QR Threat Detection
- **Problem Hook:** Modern attacks span Outlook phishing, SMS KYC/OTP smishing, lookalike URLs, and malicious QR codes ("quishing").
- **Our Solution:** A privacy-first, multilingual (English, Hindi, Telugu) threat analysis platform combining calibrated machine learning, lexical URL inspection, QR decoding, and explainable risk scoring.

## Slide 2: Problem Statement
- Phishing and social engineering remain the primary entry point for account takeover in Microsoft 365 and consumer banking.
- Users cannot safely inspect suspicious URLs or QR codes without risking exposure, and non-English speakers often lack localized cybersecurity warnings.

## Slide 3: Existing Challenges
- Single-channel tools ignore coordinated email + SMS + QR campaigns.
- Many web checkers offer opaque verdicts without explaining *why*, store pasted private content, or treat HTTPS alone as proof of safety.

## Slide 4: Proposed Solution — SafeLink
- Hybrid **Calibrated ML Classifier** (`scikit-learn` word/char TF-IDF + 20 lexical security features) paired with deterministic rules and offline URL/QR parsers.
- Clear distinction between **Model Confidence (%)** and **Risk Score (`0–30` Low, `31–60` Medium, `61–100` High)**.
- Built-in **Heuristic Fallback** if the ML artifact is unavailable.

## Slide 5: Main Features
1. **Multi-Channel Scanners:** Email, SMS (KYC/OTP/delivery/prize), URL, and QR-code image upload (`OpenCV`).
2. **Suspicious Keyword Highlighting:** Inline `<mark>` highlights (`URGENT`, `VERIFY ACCOUNT`, `OTP`, `KYC UPDATE`, etc.) with a single-keyword false-positive guard.
3. **Multilingual Interface & Verdicts:** Real-time switching across English, Hindi (`हिन्दी`), and Telugu (`తెలుగు`).
4. **Privacy & Security Controls:** Zero raw private text storage, history logging toggle, single/bulk history deletion, rate limiting (`429`), and CSP headers.

## Slide 6: System Architecture
- User → Responsive Dark-Navy Frontend (`EN/HI/TE`) → FastAPI Backend (`Rate Limiter`, `64 KB / 5 MB` Limits, `CSP`) → Validation & Sanitization → Hybrid Detection Engine (`ML Classifier` + `Email/SMS/URL/QR` + `Optional Threat Intel API`) → Risk Scoring (`0–100`) → Privacy-Safe SQLite & Security Reports (`Optional Microsoft Blueprints`).

## Slide 7: Technologies Used
- **Backend & API:** Python 3.14, FastAPI, Uvicorn, Pydantic, `httpx`
- **ML & Vision:** `scikit-learn` (Calibrated Logistic Regression), `joblib`, `numpy`, `scipy`, `opencv-python`, `Pillow`, `qrcode`
- **Frontend:** HTML5, CSS3 (Dark Navy & Fluent Blue), Vanilla JS + Canvas Charts + SVG Gauge
- **Storage & Tests:** SQLite (`sqlite3`), `unittest` + `TestClient` (41 automated functional, ML, QR, and security tests)

## Slide 8: Live Demonstration
1. **Overview Dashboard:** Real SQLite KPIs (`Total Scans`, `Phishing Detected`, `Legitimate Messages`, `High-Risk Threats`, `Medium-Risk Threats`, `Low-Risk Threats`) and interactive charts.
2. **Legitimate vs. Phishing Email:** Show `Low Risk` vs `High Risk`, ML prediction + confidence, keyword highlighting, and defanged URLs.
3. **SMS KYC/OTP Scam & Legitimate Bank OTP:** Show smishing detection vs false-positive resistance on `"Do NOT share this OTP"`.
4. **QR Code Scanner:** Upload `static/demo_qr_phish.png` → inspect decoded defanged link safely without opening.
5. **Multilingual & Analytics:** Switch to Hindi/Telugu and display actual held-out Confusion Matrix (`TN=26, FP=0, FN=4, TP=22`, `92.3%` accuracy) & Competitor Matrix.

## Slide 9: Microsoft Ecosystem Relevance & Competitor Analysis
- **Competitor Comparison:** Transparent comparison against Microsoft Defender, Google Safe Browsing, and VirusTotal across URL, Email, QR, Multilingual, Privacy, and Integrations.
- **Modular Microsoft Roadmap (Inactive Until Configured):** Official OAuth 2.0 / MSAL & Managed Identity blueprints for Microsoft Graph, Outlook Add-in, Defender Threat Submission, Microsoft 365, and Azure AI Foundry.

## Slide 10: Future Scope, Limitations & Conclusion
- **Future Scope:** Browser extension, mobile apps, live Outlook add-in, larger multilingual transformer datasets, and organization-wide SOC analytics.
- **Honest Limitations:** Compact benchmark dataset (`156` train / `52` test), potential false negatives on novel zero-day lures (`84.6%` standalone ML recall), and external API/Microsoft tenant dependencies.
- **Conclusion:** SafeLink empowers users across languages to inspect emails, SMS, URLs, and QR codes safely before clicking.

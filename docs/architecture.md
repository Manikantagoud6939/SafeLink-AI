# SafeLink AI — System Architecture Documentation

## 1. End-to-End Architecture Flow

```text
User
↓
Frontend Dashboard (HTML5 / CSS3 / Vanilla JS • EN / HI / TE)
↓
FastAPI Backend (CORS • CSP • Security Headers • Rate Limiter • 64 KB / 2 MB Limits)
↓
Input Validation & Sanitization (Null-byte, Scheme, Size, Pillow QR Image Verification)
↓
Detection Engine
├── ML Phishing Classifier (Calibrated Logistic Regression: Word+Char TF-IDF + Lexical Features; Heuristic Fallback)
├── Email Analysis (Sender/Header Anomalies, Urgency, BEC, Credential Harvesting, Keyword Highlighting)
├── SMS Analysis (OTP Theft, KYC/Banking Fraud, Fake Prizes, Delivery/Toll Scams, Single-Keyword Guard)
├── URL Threat Analysis (Offline Lexical Parser, IDNA Punycode/Confusables, Shorteners, IP Hosts, HTTPS Check)
├── QR Code Decoder (OpenCV Multi-Pass In-Memory Decode -> Extracted URL/Text Analysis, Zero Auto-Open)
└── Threat Intelligence API (Optional Google Safe Browsing v4 & VirusTotal v3 with 3.5s Timeout)
↓
Risk Scoring Engine (0–30 Low | 31–60 Medium | 61–100 High + Calibrated Model Confidence)
↓
Results and Explanations (Localized EN/HI/TE Verdicts, Highlighted Spans, Defanged URLs, Safety Actions)
↓
Dashboard and Reports (Overview KPIs, Threat Analytics, Confusion Matrix, Exportable Reports)
│
├──► Optional SQLite Database (`safelink.db` — Privacy-Safe Anonymized Summaries + Delete/Toggle Controls)
└──► Optional Microsoft Services Architecture (Defender, Outlook, Microsoft 365, Graph API, Azure — Inactive by Default)
```

---

## 2. Module Responsibilities

- **`ml/`**:
  - `ml/features.py`: `TextSelector`, `LexicalFeatureExtractor` (20 numerical cybersecurity signals), and `build_feature_union()` combining word TF-IDF `(1,2)`, char TF-IDF `(3,5)`, and scaled lexical features.
  - `ml/dataset_builder.py`: Generates strictly disjoint `data/train_dataset.csv` (156 rows) and `data/test_dataset.csv` (52 rows) with zero overlap.
  - `ml/train_model.py`: Performs 5-fold CV on train split, fits `CalibratedClassifierCV(LogisticRegression)`, evaluates strictly on `test_dataset.csv`, and saves `models/phishing_model.joblib` + `models/evaluation_report.json`.
  - `ml/ml_classifier.py`: Runtime inference wrapper returning `prediction`, calibrated `confidence`, `phishing_probability`, per-instance top features, and graceful heuristic fallback if the model artifact is unavailable.
- **`ai/`**:
  - `ai/url_analyzer.py`: Zero-execution lexical URL analyzer (`0–30 / 31–60 / 61–100`), explicitly noting HTTPS alone does not prove safety.
  - `ai/phishing_detector.py`: Email/SMS heuristic detection, character-span keyword & URL highlighting (`extract_keyword_highlights`), and single-keyword false-positive safeguard.
  - `ai/qr_analyzer.py`: OpenCV QR decoder with grayscale/upscale/Otsu passes and zero automatic link opening.
  - `ai/threat_intel.py`: Optional `httpx` client for Google Safe Browsing & VirusTotal when keys are configured.
  - `ai/ai_detector.py`: `ThreatIntelligenceService` unifying ML + heuristics + URL/QR + Threat Intel + `i18n`.
- **`security/`**:
  - `security/validation.py`: Text sanitization, URL scheme/host checks, Pillow image validation (`<= 2 MB`, anti-SVG/decompression-bomb), URL defanging, SHA-256 fingerprinting.
  - `security/rate_limiter.py`: Thread-safe per-IP sliding-window rate limiter (`429 Too Many Requests`).
- **`backend/`**:
  - `backend/database.py`: Privacy-safe SQLite manager with `analysis_history` + `app_settings` (`store_history` toggle) + delete/clear operations.
  - `backend/analyzer.py`: Orchestrates validation, detection, and optional anonymized storage.
  - `backend/api.py`: FastAPI REST & multipart routes, middleware, and localized error handlers.
- **`integrations/` & `i18n/`**:
  - `integrations/microsoft_services.py`: Official OAuth 2.0 / MSAL blueprint and live configuration status for Microsoft Defender, Outlook, M365, Graph API, and Azure.
  - `i18n/translations.py`: Backend translations for English (`en`), Hindi (`hi`), and Telugu (`te`).

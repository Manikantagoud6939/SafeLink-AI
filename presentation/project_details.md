# SafeLink AI — 10-Slide Hackathon Presentation Outline

**Project Name:** SafeLink AI  
**Tagline:** Explainable Phishing, Scam & Cyber Threat Detection for Everyday Users and Microsoft 365 Teams  

---

## Slide 1: Project Introduction
- **Title:** SafeLink AI — AI-Powered Phishing, Scam & Cyber Threat Detection Platform
- **Hook:** One deceptive link or urgent OTP text can compromise an entire Microsoft 365 account in seconds.
- **What We Built:** A full-stack, privacy-first cybersecurity web platform that inspects suspicious emails, SMS messages, and URLs locally, scores threat risk (`0–100`), explains *why* content is risky, and guides protective action.

## Slide 2: Problem Statement
- Phishing emails, SMS smishing (fake bank/parcel alerts), and lookalike URLs remain the #1 initial access vector against individuals and organizations.
- Attackers impersonate trusted ecosystems like Microsoft 365, Outlook, OneDrive, and financial institutions using urgency and deceptive domains.
- Users often lack a fast, safe, educational way to check suspicious content without accidentally clicking a dangerous link.

## Slide 3: Existing Challenges
- **Opaque Security Verdicts:** Traditional tools say "Blocked" or "Safe" without educating the user on *what* made the message suspicious.
- **Unsafe Link Testing:** Clicking or previewing unknown links in live browsers risks malware drive-by downloads or credential leaks.
- **Privacy Concerns:** Pasting confidential emails or SMS OTP messages into random online checkers exposes sensitive personal or corporate data.
- **Cross-Channel Blind Spots:** Many users face coordinated multi-channel scams across Outlook email, mobile SMS, and shortened URLs.

## Slide 4: Proposed Solution — SafeLink AI
- Unified single-pane cybersecurity triage console covering **Email**, **SMS**, and **URLs**.
- **Zero-Execution Static Inspection:** URLs are never opened, fetched, or resolved by the server.
- **Explainable Scoring (`0–100`):** Transparent heuristic breakdown (`Low Risk 0–29`, `Medium Risk 30–59`, `High Risk 60–100`) paired with clear prototype disclaimers.
- **Privacy-by-Design:** SQLite records only anonymized summary metadata and SHA-256 fingerprints—never raw private messages.

## Slide 5: Main Features
1. **Email Phishing Analyzer:** Detects urgency coercion, M365/brand impersonation, `From`/`Reply-To` mismatches, credential requests, and BEC wire/gift-card lures.
2. **SMS & Smishing Analyzer:** Flags OTP theft, fake customs/delivery fees, and prize scams while minimizing false positives on legitimate bank *"Do NOT share this OTP"* alerts.
3. **Offline URL Inspector:** Catches Punycode/IDN homographs (`xn--`), subdomain spoofing (`login.microsoftonline.com.evil.xyz`), IP URLs, `@` tricks, and shorteners (`bit.ly`), displaying links safely defanged (`hxxps://`).
4. **Live Security Dashboard & History:** KPI cards, interactive Canvas charts, filterable privacy-safe history, and actionable safety checklists.

## Slide 6: System Architecture
- **Presentation Tier (`frontend/`):** Responsive dark-navy Microsoft Fluent-inspired HTML/CSS/JS SPA using `fetch` and XSS-safe DOM rendering.
- **API & Security Tier (`backend/api.py`, `security/validation.py`):** FastAPI server enforcing 64 KB body limits, security headers (CSP, `X-Frame-Options: DENY`), strict Pydantic schemas, and safe error handling.
- **Detection Engine (`ai/`):** Modular `ThreatIntelligenceService` combining `phishing_detector.py`, `url_analyzer.py`, and an extensible `AzureAIFoundryAdapter` interface.
- **Persistence Tier (`backend/database.py`):** Local SQLite database storing anonymized analytics only.

## Slide 7: Technologies Used
- **Backend:** Python 3.14, FastAPI, Uvicorn, Pydantic
- **Frontend:** HTML5, CSS3 (Dark Navy & Fluent Blue theme), Vanilla JavaScript + HTML5 Canvas Charts + SVG Risk Gauge
- **Detection & Security:** Deterministic heuristic & regex rules, `urllib.parse` + `unicodedata` IDNA homograph decoding, SHA-256 fingerprinting
- **Database:** SQLite (`sqlite3` with parameterized queries)
- **Testing:** Python `unittest`, FastAPI `TestClient`, automated security & privacy test suite

## Slide 8: Live Demonstration Script
1. **Home Dashboard:** Show clean dark-navy telemetry view, API Online indicator, KPI cards, and charts.
2. **Email Phishing Demo:** Load **M365 Credential Phish** preset → click **Analyze Email** → highlight `High Risk` gauge, 7 explainable detection reasons, defanged URL (`hxxp://micros0ft-login-verify[.]xyz/...`), and recommendations.
3. **SMS Scam Demo:** Load **Bank OTP Scam** → click **Analyze SMS** → show OTP theft + `bit.ly` shortener detection.
4. **False-Positive Resistance Demo:** Inspect **Official Microsoft Docs** URL (`https://learn.microsoft.com/...`) → verify `0/100 Low Risk`.
5. **Privacy Proof:** Open **Analysis History** and show only anonymized summaries are stored—zero raw message text.

## Slide 9: Microsoft Ecosystem Relevance
- Built specifically with **Microsoft 365 security awareness** in mind (catching Outlook, Entra/OAuth, SharePoint, and M365 lookalike phishing).
- **Architectural Integration Roadmap (Planned Future Scope — Not Currently Active):**
  - **Azure AI Foundry:** Optional cloud LLM adapter for multilingual semantic scam reasoning.
  - **Microsoft Graph & Outlook:** Consent-driven OAuth 2.0 add-in (never requesting user passwords) to flag risky emails inline.
  - **Microsoft Entra ID & Defender:** Enterprise SSO and SOC alert escalation for reported phishing messages.

## Slide 10: Future Scope & Conclusion
- **Short-Term Enhancements:** Domain age/WHOIS enrichment via opt-in offline threat feeds, CSV export of anonymized SOC metrics, and localized UI languages.
- **Enterprise Evolution:** Activate Azure AI Foundry hybrid scoring (local rules + cloud semantics) and Microsoft Graph Outlook integration with admin consent.
- **Conclusion:** SafeLink AI demonstrates how fast, explainable, privacy-preserving threat analysis empowers users to pause, verify, and stop phishing before damage occurs.

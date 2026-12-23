/**
 * SafeLink AI 3.0 — Standalone 13-Slide Cinematic Judge Presentation Controller
 * Security: 100% XSS-safe DOM APIs (no unsafe HTML injection or dynamic script execution).
 * Connects directly to real SafeLink FastAPI endpoints for live demos, XAI & evaluation metrics.
 */
(function () {
  "use strict";

  const THEMES = ["dark", "light", "high-contrast"];
  let themeIdx = 0;
  let currentLang = "en";
  let slideIdx = 0;
  const TOTAL_SLIDES = 13;

  let timerRunning = false;
  let timerSeconds = 0;
  let timerHandle = null;
  let notesOpen = false;
  let cachedEval = null;

  const UI_I18N = {
    en: {
      deck_tagline: "Cinematic Judge Presentation Deck",
      btn_theme: "Theme",
      btn_fullscreen: "Fullscreen",
      btn_open_app: "Open SafeLink App",
      btn_prev: "← Prev",
      btn_next: "Next →",
      status_checking: "Checking API...",
      status_online: "Live API Connected",
      status_offline: "API Unreachable",
      footer_keys: "Shortcuts: Left / Right Arrow • N for Notes • F for Fullscreen",
      footer_honesty: "All live demos execute real SafeLink backend analysis; metrics come strictly from models/evaluation_report.json.",
      slide_label: "Slide",
    },
    hi: {
      deck_tagline: "सिनेमैटिक जज प्रस्तुति डेक",
      btn_theme: "थीम",
      btn_fullscreen: "फ़ुलस्क्रीन",
      btn_open_app: "SafeLink ऐप खोलें",
      btn_prev: "← पिछला",
      btn_next: "अगला →",
      status_checking: "API जांच रहे हैं...",
      status_online: "लाइव API जुड़ा है",
      status_offline: "API उपलब्ध नहीं",
      footer_keys: "शॉर्टकट: बायाँ / दायाँ तीर • नोट्स के लिए N • फ़ुलस्क्रीन के लिए F",
      footer_honesty: "सभी लाइव डेमो वास्तविक SafeLink बैकएंड का उपयोग करते हैं; मेट्रिक्स सीधे models/evaluation_report.json से हैं।",
      slide_label: "स्लाइड",
    },
    te: {
      deck_tagline: "సినిమాటిక్ జడ్జ్ ప్రెజెంటేషన్ డెక్",
      btn_theme: "థీమ్",
      btn_fullscreen: "ఫుల్‌స్క్రీన్",
      btn_open_app: "SafeLink యాప్ తెరవండి",
      btn_prev: "← వెనుకకు",
      btn_next: "తదుపరి →",
      status_checking: "API తనిఖీ...",
      status_online: "లైవ్ API కనెక్ట్ అయ్యింది",
      status_offline: "API అందుబాటులో లేదు",
      footer_keys: "షార్ట్‌కట్‌లు: ఎడమ / కుడి బాణం • నోట్స్‌కు N • ఫుల్‌స్క్రీన్‌కు F",
      footer_honesty: "అన్ని లైవ్ డెమోలు నిజమైన SafeLink బ్యాకెండ్‌ను వాడతాయి; మెట్రిక్స్ models/evaluation_report.json నుండి.",
      slide_label: "స్లైడ్",
    },
  };

  const SLIDE_TITLES = [
    "1. SafeLink AI 3.0 — Introduction",
    "2. Problem Statement",
    "3. Proposed Solution",
    "4. System Architecture",
    "5. Live Analysis Demonstration (Real API)",
    "6. Explainable AI Breakdown (Real ML)",
    "7. Risk Score Visualization",
    "8. Security Recommendations & Playbooks",
    "9. Technology Stack",
    "10. Dataset & Actual Evaluation Results",
    "11. Competitor Comparison",
    "12. Current Limitations",
    "13. Future Scope & Conclusion",
  ];

  const PRESENTER_NOTES = [
    "Welcome judges. Highlight the tagline, zero-execution privacy promise, and that this presentation runs separately at /presentation while the SOC dashboard lives at /.",
    "Modern scams are multi-channel: phishing email + SMS link + tampered QR sticker + UPI collect request + fake bank calls.",
    "SafeLink unifies 10 scanner channels with Brand Protection, Threat Relationship Graph, Evidence Locker, Scan Comparison, and PWA installability.",
    "Walk through the flow from User → Strict CSP FastAPI → Validation & Redaction → Hybrid Engine → SQLite (zero raw private content).",
    "Click the live demo buttons — every scan hits the REAL FastAPI backend live on stage.",
    "Emphasize honesty: true linear ML feature contributions (coef × value) are shown strictly separately from rule-based heuristics.",
    "Explain why Model Confidence ≠ Risk Score, and why neutral unknown URLs are labeled Unverified rather than guaranteed Safe.",
    "Show the 5 guided Incident Response playbooks and remind judges SafeLink never auto-contacts banks or police.",
    "Highlight zero paid lock-in: runs on one Windows 11 laptop or as a Docker container on Vercel.",
    "Stress that every percentage is fetched live from models/evaluation_report.json on the disjoint 52-row held-out test split.",
    "Stick strictly to verified factual comparisons — Microsoft Defender, Google Safe Browsing, and VirusTotal excel in enterprise/global feeds.",
    "Acknowledge dataset size, offline DNS/WHOIS limits, and simulated Threat Map clearly — honesty earns judge trust.",
    "Close with browser extension, Outlook Office.js add-in via Microsoft Graph OAuth, and larger multilingual datasets.",
  ];

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function tr(key) {
    return (UI_I18N[currentLang] && UI_I18N[currentLang][key]) || UI_I18N.en[key] || key;
  }
  function toast(msg) {
    const box = $("toast-box");
    if (!box) return;
    const t = el("div", "toast", msg);
    box.appendChild(t);
    window.setTimeout(() => t.remove(), 2600);
  }
  function applyChromeI18n() {
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      node.textContent = tr(node.dataset.i18n);
    });
    updateCounterAndDots();
  }
  function updateCounterAndDots() {
    if ($("slide-counter")) $("slide-counter").textContent = `${tr("slide_label")} ${slideIdx + 1} / ${TOTAL_SLIDES}`;
    if ($("prev-btn")) $("prev-btn").disabled = slideIdx === 0;
    if ($("next-btn")) $("next-btn").disabled = slideIdx === TOTAL_SLIDES - 1;
    if ($("deck-progress-bar")) {
      $("deck-progress-bar").style.width = `${Math.round(((slideIdx + 1) / TOTAL_SLIDES) * 100)}%`;
    }
    if ($("presenter-notes-text")) {
      $("presenter-notes-text").textContent = PRESENTER_NOTES[slideIdx] || "";
    }
    const dots = $("slide-dots");
    if (dots) {
      dots.replaceChildren();
      for (let i = 0; i < TOTAL_SLIDES; i += 1) {
        const d = el("button", `slide-dot${i === slideIdx ? " active" : ""}`);
        d.type = "button";
        d.setAttribute("aria-label", `Go to slide ${i + 1}`);
        d.setAttribute("role", "tab");
        d.setAttribute("aria-selected", i === slideIdx ? "true" : "false");
        d.addEventListener("click", () => { slideIdx = i; renderSlide(); });
        dots.appendChild(d);
      }
    }
  }

  function addCards(stage, cls, items) {
    const grid = el("div", cls);
    items.forEach(([title, body]) => {
      const card = el("div", "mini-card");
      card.appendChild(el("strong", "", title));
      card.appendChild(el("p", "", body));
      grid.appendChild(card);
    });
    stage.appendChild(grid);
  }

  async function runLiveDemo(endpoint, payload, outBox) {
    outBox.replaceChildren(el("p", "slide-lead", "Running real live SafeLink API scan..."));
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "API error");
      outBox.replaceChildren();
      const head = el("div", "live-result-head");
      head.appendChild(el("strong", "", `${(data.analysis_type || "SCAN").toUpperCase()} — ${data.severity_tier || data.risk_level}`));
      const sCls = data.risk_score >= 61 ? "score-high" : (data.risk_score >= 31 ? "score-med" : "score-low");
      head.appendChild(el("span", `score-pill ${sCls}`, `Risk Score: ${data.risk_score} / 100`));
      outBox.appendChild(head);
      outBox.appendChild(el("p", "", data.summary || ""));
      if (data.model_confidence !== null && data.model_confidence !== undefined) {
        outBox.appendChild(el("p", "note-box", `Calibrated ML Model Confidence: ${data.model_confidence}% (separate from combined 0–100 risk score).`));
      }
      const ul = el("ul", "reason-list");
      (data.reasons || []).slice(0, 5).forEach((r) => ul.appendChild(el("li", "", `${r.category}: ${r.title}`)));
      outBox.appendChild(ul);
    } catch (err) {
      outBox.replaceChildren(el("p", "note-box", `Live API error: ${err.message}`));
    }
  }

  async function runLiveXai(outBox) {
    outBox.replaceChildren(el("p", "slide-lead", "Fetching true linear ML feature contributions from /api/xai/inspect..."));
    try {
      const resp = await fetch("/api/xai/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: "email",
          sender: "Microsoft Alert <support@micros0ft-verify.xyz>",
          content: "URGENT: Your account is blocked! Verify your password and OTP immediately at http://micros0ft-verify.xyz/signin",
          language: currentLang,
        }),
      });
      const res = await resp.json();
      if (!resp.ok) throw new Error(res.detail || "XAI error");
      outBox.replaceChildren();
      const ml = res.ml_prediction || {};
      const cols = el("div", "card-grid-2");
      const left = el("div", "mini-card");
      left.appendChild(el("strong", "", `True ML Linear Features (${ml.prediction || "N/A"})`));
      left.appendChild(el("p", "", `Confidence: ${ml.calibrated_confidence_pct ?? "N/A"}% • P(phish)=${ml.phishing_probability ?? "N/A"}`));
      const feats = ml.true_feature_contributions || [];
      const maxMag = Math.max(...feats.map((f) => Math.abs(f.contribution)), 0.01);
      feats.forEach((f) => {
        const row = el("div", "xai-bar-row");
        row.appendChild(el("span", "", f.feature));
        const trk = el("div", "xai-track");
        const bar = el("div", f.contribution >= 0 ? "xai-fill-pos" : "xai-fill-neg");
        bar.style.width = `${Math.round((Math.abs(f.contribution) / maxMag) * 100)}%`;
        trk.appendChild(bar);
        row.appendChild(trk);
        row.appendChild(el("span", "", f.contribution >= 0 ? `+${f.contribution}` : `${f.contribution}`));
        left.appendChild(row);
      });
      const right = el("div", "mini-card");
      right.appendChild(el("strong", "", "Heuristic Rules (Kept Separate)"));
      const ul = el("ul", "reason-list");
      (res.rule_based_findings || []).slice(0, 5).forEach((r) => {
        ul.appendChild(el("li", "", `${r.category}: ${r.title} (+${r.score_impact})`));
      });
      right.appendChild(ul);
      cols.appendChild(left);
      cols.appendChild(right);
      outBox.appendChild(cols);
    } catch (err) {
      outBox.replaceChildren(el("p", "note-box", `XAI API error: ${err.message}`));
    }
  }

  async function renderMetricsSlide(stage) {
    stage.appendChild(el("p", "slide-lead", "Fetched live from /api/model/evaluation — measured strictly on the disjoint held-out test_dataset.csv split."));
    const box = el("div", "card-grid-3");
    box.appendChild(el("div", "mini-card", "Loading real evaluation report..."));
    stage.appendChild(box);
    try {
      if (!cachedEval) {
        const resp = await fetch("/api/model/evaluation");
        cachedEval = await resp.json();
      }
      const m = (cachedEval.report && cachedEval.report.test_metrics) || {};
      const cm = (cachedEval.report && cachedEval.report.confusion_matrix) || {};
      box.replaceChildren();
      [
        ["Accuracy", `${((m.accuracy || 0) * 100).toFixed(2)}%`],
        ["Precision", `${((m.precision || 0) * 100).toFixed(2)}%`],
        ["Recall", `${((m.recall || 0) * 100).toFixed(2)}%`],
        ["F1-Score", `${((m.f1_score || 0) * 100).toFixed(2)}%`],
        ["False Positive Rate", `${((m.false_positive_rate || 0) * 100).toFixed(2)}%`],
        ["Brier Score", `${m.brier_score !== undefined ? m.brier_score : "N/A"}`],
      ].forEach(([lbl, val]) => {
        const card = el("div", "mini-card");
        card.appendChild(el("strong", "", lbl));
        card.appendChild(el("div", "metric-val", val));
        box.appendChild(card);
      });
      stage.appendChild(el("div", "note-box", `Confusion Matrix (test_dataset.csv, 0 train/test overlap): TN=${cm.tn ?? 0}, FP=${cm.fp ?? 0}, FN=${cm.fn ?? 0}, TP=${cm.tp ?? 0}.`));
    } catch (err) {
      box.replaceChildren(el("div", "note-box", `Could not fetch metrics: ${err.message}`));
    }
  }

  function renderSlide() {
    updateCounterAndDots();
    const stage = $("slide-stage");
    if (!stage) return;
    stage.replaceChildren();
    stage.appendChild(el("span", "slide-kicker", `SafeLink AI 3.0 • Slide ${slideIdx + 1} of ${TOTAL_SLIDES}`));
    stage.appendChild(el("h1", "slide-title", SLIDE_TITLES[slideIdx]));

    switch (slideIdx) {
      case 0: {
        const hero = el("div", "intro-shield-stage");
        const orb = el("div", "intro-shield-orb");
        const img = el("img");
        img.src = "/static/safelink-logo.svg?v=12.0.0";
        img.alt = "SafeLink AI Shield";
        orb.appendChild(img);
        const copy = el("div");
        copy.appendChild(el("div", "hero-brand-line", "Intelligent Protection. Safer Digital Life."));
        copy.appendChild(el("p", "slide-lead", "Enterprise-inspired, privacy-first cybersecurity platform combining calibrated ML, offline lexical inspection, Threat Relationship Graphs, Brand Protection, PWA support, and EN/HI/TE localization."));
        hero.appendChild(orb);
        hero.appendChild(copy);
        stage.appendChild(hero);
        addCards(stage, "card-grid-3", [
          ["Zero-Execution Safety", "Suspicious URLs and QR codes are defanged and inspected offline — never visited."],
          ["Explainable Hybrid Engine", "Calibrated scikit-learn ML separated transparently from heuristic rules."],
          ["Privacy by Default", "Raw private emails, SMS texts, and images are never stored in SQLite."],
        ]);
        break;
      }
      case 1:
        stage.appendChild(el("p", "slide-lead", "Modern social engineering attacks span multiple channels simultaneously to bypass user vigilance and traditional single-channel filters."));
        addCards(stage, "card-grid-3", [
          ["Email & Brand Spoofing", "Lookalike domains, Punycode/IDN homographs, Reply-To mismatches, and fake Microsoft 365 alerts."],
          ["UPI, SMS & QR Traps", "Urgent KYC threats, tampered QR stickers ('quishing'), and collect-request refund scams."],
          ["Black-Box Confusion", "Users rarely see WHY a link scored dangerously or what practical step to take next."],
        ]);
        break;
      case 2:
        stage.appendChild(el("p", "slide-lead", "SafeLink AI 3.0 unifies detection, investigation, governance, and education in one cohesive 31-view SOC workspace plus this standalone presentation deck."));
        addCards(stage, "card-grid-3", [
          ["10 Detection Channels", "URL, Domain Intel, Email, Email Auth (SPF/DKIM/DMARC), SMS, QR, Screenshot OCR, Call Transcript, UPI, and Job/Lottery."],
          ["SOC Investigation Suite", "Threat Relationship Graph, Brand Protection, Evidence Locker, Scan Comparison, and Real-Data Heatmap."],
          ["Response & Learning", "5 Incident Response Playbooks, Security Health Awareness Score, Quiz, and Smart Alert Center."],
        ]);
        break;
      case 3: {
        stage.appendChild(el("p", "slide-lead", "Clean modular separation keeps Judge Presentation (/presentation) independent from the Analyst SOC Dashboard (/)."));
        const pre = el("pre", "arch-pre", [
          "Standalone Presentation (/presentation, 13 slides)  ◄── Judge Deck",
          "Main SafeLink SOC Dashboard (/, 31 views, PWA)      ◄── Analyst App",
          "  │  HTTPS / REST (Strict CSP • Rate Limits • Size Caps • Zero API Caching)",
          "  ▼",
          "FastAPI Backend + api_v3 Router + Input Validation + PII Redaction",
          "  ├── Calibrated ML Classifier (TF-IDF + Lexical Features)",
          "  ├── Brand Protection (Substitutions • Homographs • Subdomains)",
          "  ├── Threat Relationship Graph (Single Investigation Only)",
          "  ├── OpenCV (+ArUco) QR Decoder + Offline OCR (Tesseract / Win11)",
          "  └── Email Auth + UPI + Call Transcript + Job/Lottery Modules",
          "  ▼",
          "SQLite (Anonymized Telemetry & Evidence Locker) • Native PDF 1.4 Exports",
        ].join("\n"));
        stage.appendChild(pre);
        break;
      }
      case 4: {
        stage.appendChild(el("p", "slide-lead", "Click any fictional sample below to invoke the REAL SafeLink FastAPI backend live on stage."));
        const row = el("div", "demo-btn-row");
        const out = el("div", "live-result-card");
        out.appendChild(el("p", "slide-lead", "Select a sample above to execute a real backend scan."));
        [
          ["Phishing URL Demo", "/api/analyze/url", { url: "http://login.microsoftonline.com.micros0ft-verify.xyz/signin", check_threat_intel: false }],
          ["UPI Refund Scam Demo", "/api/analyze/upi", { text: "Refund Rs 15,000 ready. Enter your UPI PIN to receive cashback.", upi_id: "refund-help@ybl", amount: "15000", check_threat_intel: false }],
          ["Legitimate Email Demo", "/api/analyze/email", { sender: "Alex <digest@contoso.com>", subject: "Sprint Sync", content: "Team meeting tomorrow at 10 AM. Docs on https://learn.microsoft.com/en-us/azure/", check_threat_intel: false }],
        ].forEach(([lbl, ep, payload]) => {
          const b = el("button", "btn btn-primary btn-sm", lbl);
          b.type = "button";
          b.addEventListener("click", () => runLiveDemo(ep, payload, out));
          row.appendChild(b);
        });
        stage.appendChild(row);
        stage.appendChild(out);
        break;
      }
      case 5: {
        stage.appendChild(el("p", "slide-lead", "True calibrated logistic regression feature contributions (coef × value) are kept strictly separate from rule-based heuristic scores."));
        const btn = el("button", "btn btn-primary btn-sm", "Run Live XAI Inspection");
        btn.type = "button";
        const out = el("div", "live-result-card");
        out.appendChild(el("p", "slide-lead", "Click above to inspect live ML weights vs heuristic rules on a fictional phishing email."));
        btn.addEventListener("click", () => runLiveXai(out));
        stage.appendChild(btn);
        stage.appendChild(el("div", "demo-btn-row"));
        stage.appendChild(out);
        break;
      }
      case 6: {
        stage.appendChild(el("p", "slide-lead", "SafeLink distinguishes calibrated Model Confidence (%) from the combined 0–100 Threat Risk Score."));
        const meter = el("div", "risk-meter-track");
        meter.appendChild(el("div", "rm-low"));
        meter.appendChild(el("div", "rm-med"));
        meter.appendChild(el("div", "rm-high"));
        stage.appendChild(meter);
        const bands = el("div", "risk-band-grid");
        [
          ["band-low", "0–30 • Low Risk", "Known allowlisted domains show Safe. Unknown neutral URLs are explicitly labeled Unverified — never guaranteed Safe."],
          ["band-med", "31–60 • Medium / Suspicious", "Shortened links, mild urgency, or ambiguous brand similarity. Verify independently before clicking."],
          ["band-high", "61–100 • High / Critical", "Strong multi-signal phishing, lookalike spoofing, OTP/UPI PIN demands, or credential theft lures."],
        ].forEach(([cls, t, b]) => {
          const c = el("div", `band-card ${cls}`);
          c.appendChild(el("strong", "", t));
          c.appendChild(el("p", "", b));
          bands.appendChild(c);
        });
        stage.appendChild(bands);
        break;
      }
      case 7:
        stage.appendChild(el("p", "slide-lead", "Every detection pairs clear warnings with actionable guidance and 5 guided Incident Response playbooks."));
        addCards(stage, "card-grid-3", [
          ["OTP & UPI Protection", "Never share OTPs or enter a UPI PIN to receive money — PIN always authorizes debit."],
          ["Verify Independently", "Visit official banking/Microsoft portals via bookmarks rather than urgent email or SMS links."],
          ["Guided Reporting", "5 step-by-step checklists + downloadable PDF reports. Never auto-contacts banks or police (1930 / cybercrime.gov.in in India)."],
        ]);
        break;
      case 8:
        addCards(stage, "card-grid-3", [
          ["Backend & API", "Python 3.12/3.14, FastAPI, Uvicorn, modular api_v3 APIRouter"],
          ["AI / ML Pipeline", "scikit-learn Calibrated Logistic Regression + TF-IDF + Lexical features"],
          ["Vision & OCR", "OpenCV (+QRCodeDetectorAruco) + Tesseract / Windows.Media.Ocr"],
          ["Storage & Privacy", "SQLite (zero raw messages stored; Evidence Locker redacts PII)"],
          ["Frontend & PWA", "HTML5, CSS3, Vanilla JS (zero unsafe HTML sinks), Service Worker"],
          ["Cloud & Security", "Strict CSP, Rate Limits, Docker on Vercel 24/7 + optional MS blueprints"],
        ]);
        break;
      case 9:
        renderMetricsSlide(stage);
        break;
      case 10: {
        stage.appendChild(el("p", "slide-lead", "Factual positioning against established security platforms — no unsupported claims."));
        const wrap = el("div", "deck-table-wrap");
        const tbl = el("table", "deck-table");
        const thead = el("thead");
        const hr = el("tr");
        ["Capability", "SafeLink AI 3.0", "Microsoft Defender", "Google Safe Browsing", "VirusTotal"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);
        const tbody = el("tbody");
        [
          ["Email + SMS + Call + UPI", "Yes (local prototype)", "Enterprise M365 focus", "URL-focused", "Multi-engine file/URL"],
          ["Offline QR + Screenshot OCR", "Yes (OpenCV + OCR)", "Endpoint/tenant tools", "No", "File upload scanning"],
          ["EN / HI / TE UI", "Yes (UI + core replies)", "Global enterprise", "API-level", "Global UI"],
          ["Global Live Threat Feeds", "Offline unless API key set", "Yes (Microsoft cloud)", "Yes (Google cloud)", "Yes (70+ engines)"],
          ["Best Use Case", "Explainable education & triage", "Org-wide protection", "Browser URL blocking", "Deep malware reputation"],
        ].forEach((row) => {
          const trEl = el("tr");
          row.forEach((cell) => trEl.appendChild(el("td", "", cell)));
          tbody.appendChild(trEl);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        stage.appendChild(wrap);
        break;
      }
      case 11:
        addCards(stage, "card-grid-2", [
          ["Model & Dataset Limits", "Compact curated dataset (156 train / 52 test, English-heavy). Rare phrasing, novel zero-day lures, and non-English campaigns can cause false positives or negatives."],
          ["Offline Inspection Limits", "Zero live WHOIS, DNS age, HTTP redirect following, or cryptographic DKIM signature verification unless external APIs are configured."],
          ["Scope Honesty", "No live phone audio interception; Global Threat Map in the main app displays explicitly labeled simulated demo data; Security Health Score measures awareness only."],
          ["Integration & Storage Limits", "External TI keys and Microsoft Graph/Defender/Azure require tenant credentials & OAuth consent. Vercel Hobby /tmp SQLite resets on cold start."],
        ]);
        break;
      case 12:
      default:
        addCards(stage, "card-grid-2", [
          ["Ecosystem Expansion", "Browser hover-protection extension, Android/iOS companion apps wrapping the PWA, and Microsoft Outlook Office.js add-in via official Graph OAuth."],
          ["AI & Data Upgrades", "Larger vetted multilingual phishing corpora (Hindi, Telugu, English) and transformer-backed classifiers evaluated against strict held-out splits."],
          ["Persistent Cloud Telemetry", "Attach managed Postgres/Neon when long-term anonymized history and team RBAC are needed beyond ephemeral container storage."],
          ["Thank You", "SafeLink AI 3.0 proves cybersecurity tools can be explainable, multilingual, privacy-first, and visually compelling — open / to explore all 31 views."],
        ]);
        break;
    }
  }

  function formatTime(sec) {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  async function checkApi() {
    const pill = $("api-pill");
    if (!pill) return;
    try {
      const r = await fetch("/api/health");
      const j = await r.json();
      if (r.ok && j.status === "healthy") {
        pill.className = "badge badge-ok";
        pill.textContent = tr("status_online");
        return;
      }
    } catch (_) { /* fall through */ }
    pill.className = "badge badge-neutral";
    pill.textContent = tr("status_offline");
  }

  function init() {
    $("prev-btn")?.addEventListener("click", () => { if (slideIdx > 0) { slideIdx -= 1; renderSlide(); } });
    $("next-btn")?.addEventListener("click", () => { if (slideIdx < TOTAL_SLIDES - 1) { slideIdx += 1; renderSlide(); } });
    $("lang-select")?.addEventListener("change", (e) => {
      currentLang = e.target.value || "en";
      applyChromeI18n();
      checkApi();
      toast(`Language switched: ${currentLang.toUpperCase()}`);
    });
    $("theme-btn")?.addEventListener("click", () => {
      themeIdx = (themeIdx + 1) % THEMES.length;
      document.documentElement.setAttribute("data-theme", THEMES[themeIdx]);
      toast(`Theme: ${THEMES[themeIdx]}`);
    });
    $("fullscreen-btn")?.addEventListener("click", () => {
      if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen?.().catch(() => {});
      } else {
        document.exitFullscreen?.().catch(() => {});
      }
    });
    $("notes-toggle-btn")?.addEventListener("click", () => {
      notesOpen = !notesOpen;
      if ($("presenter-notes")) $("presenter-notes").hidden = !notesOpen;
    });
    $("timer-toggle-btn")?.addEventListener("click", () => {
      timerRunning = !timerRunning;
      $("timer-toggle-btn").textContent = timerRunning ? "Pause Timer" : "Start Timer";
      if (timerRunning && !timerHandle) {
        timerHandle = window.setInterval(() => {
          if (!timerRunning) return;
          timerSeconds += 1;
          if ($("timer-display")) $("timer-display").textContent = formatTime(timerSeconds);
        }, 1000);
      }
    });
    $("timer-reset-btn")?.addEventListener("click", () => {
      timerSeconds = 0;
      if ($("timer-display")) $("timer-display").textContent = "00:00";
    });
    document.addEventListener("keydown", (e) => {
      if (e.target && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (e.key === "ArrowRight" && slideIdx < TOTAL_SLIDES - 1) { slideIdx += 1; renderSlide(); }
      if (e.key === "ArrowLeft" && slideIdx > 0) { slideIdx -= 1; renderSlide(); }
      if (e.key.toLowerCase() === "f") $("fullscreen-btn")?.click();
      if (e.key.toLowerCase() === "n") $("notes-toggle-btn")?.click();
    });

    applyChromeI18n();
    renderSlide();
    checkApi();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

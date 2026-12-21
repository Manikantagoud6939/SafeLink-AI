/**
 * SafeLink AI — Standalone Judge Presentation Website Controller
 * Security: 100% XSS-safe DOM APIs (no unsafe HTML injection or dynamic script execution).
 * Connects directly to real SafeLink FastAPI endpoints for live demos & evaluation metrics.
 */
(function () {
  "use strict";

  const THEMES = ["dark", "light", "high-contrast"];
  let themeIdx = 0;
  let currentLang = "en";
  let slideIdx = 0;
  const TOTAL_SLIDES = 7;

  const UI_I18N = {
    en: {
      deck_tagline: "Judge Presentation Deck",
      btn_theme: "Theme",
      btn_fullscreen: "Fullscreen",
      btn_open_app: "Open SafeLink App",
      btn_prev: "← Prev",
      btn_next: "Next →",
      status_checking: "Checking API...",
      status_online: "Live API Connected",
      status_offline: "API Unreachable",
      footer_keys: "Shortcuts: Left / Right Arrow to navigate • F for Fullscreen",
      footer_honesty: "All live demos execute real SafeLink backend analysis; metrics come strictly from models/evaluation_report.json.",
      slide_label: "Slide",
      titles: [
        "1. SafeLink AI — Introduction",
        "2. Problem & Multi-Channel Solution",
        "3. Live Fictional Scan Demo (Real Backend API)",
        "4. Architecture & Privacy Guarantees",
        "5. Technology Stack",
        "6. Measured ML Evaluation Metrics (Real Artifact)",
        "7. Honest Limitations & Future Scope",
      ],
      intro_brand: "SafeLink AI — Your Digital World. Protected by AI.",
      intro_body: "A privacy-first, multilingual (English, Hindi, Telugu) cybersecurity platform that detects phishing emails, SMS smishing, malicious URLs, QR codes, screenshots (offline OCR), scam call transcripts, UPI/payment fraud, and advance-fee job/lottery scams.",
      intro_cards: [
        ["Zero-Execution Safety", "Suspicious links are defanged and inspected strictly offline — never opened or fetched."],
        ["Explainable Hybrid Engine", "Calibrated scikit-learn ML + lexical rules + deduplicated 0–100 scoring."],
        ["Privacy by Default", "Raw emails, SMS texts, and images are never stored in SQLite."],
      ],
      prob_lead: "Attackers rarely rely on one channel — modern scams combine urgent emails, SMS links, tampered QR stickers, fake screenshots, and UPI collect requests.",
      prob_cards: [
        ["10 Detection Channels", "URL, Domain Intel, Email, Email Auth (SPF/DKIM/DMARC), SMS, QR, Screenshot OCR, Call Transcript, UPI, and Job/Lottery."],
        ["Visual Evidence & Clarity", "Risk score gauge, confidence vs. risk separation, URL Anatomy port/domain breakdown, and executed Attack Timeline."],
        ["Built for Accessibility", "Dark Navy, Light Enterprise, and High-Contrast themes across desktop and mobile in EN, HI, and TE."],
      ],
      live_lead: "Click any fictional sample below to invoke the REAL SafeLink FastAPI backend and display live analysis results.",
      live_btns: [
        "Run Phishing URL Demo",
        "Run UPI Refund Scam Demo",
        "Run Legitimate Email Demo",
      ],
      live_loading: "Running real live SafeLink API scan...",
      live_conf_lbl: "Model Confidence",
      live_risk_lbl: "Risk Score",
      live_reasons_lbl: "Key Triggered Indicators",
      arch_lead: "The Judge Presentation Deck is hosted separately at /presentation while the main SafeLink AI dashboard runs independently at / (22 views).",
      arch_text:
        "Standalone Judge Deck (/presentation)  ◄── Separate Presentation Website\n" +
        "Main SafeLink Dashboard (/, 22 Views)  ◄── Analyst Command Center\n" +
        "  │  HTTPS / REST (Strict CSP • Rate Limits • Size Caps)\n" +
        "  ▼\n" +
        "FastAPI Backend + Input Validation + PII Redaction\n" +
        "  ▼\n" +
        "Unified 10-Channel Detection Engine\n" +
        "  ├── Calibrated ML Classifier (TF-IDF + Cybersecurity Lexical Features)\n" +
        "  ├── Email Auth (SPF/DKIM/DMARC) + Domain Lookalike/Entropy/Redirect Audit\n" +
        "  ├── OpenCV (+ArUco) QR Decoder + Local Offline OCR (Win11 / Tesseract)\n" +
        "  └── Call Transcript (EN/HI/TE) + UPI Payment + Job/Lottery Modules\n" +
        "  ▼\n" +
        "Anonymized SQLite Telemetry • Native PDF 1.4 Exports • Optional MS Blueprints",
      stack_lead: "Lightweight, transparent, beginner-friendly architecture running on one Windows 11 laptop without paid cloud lock-in.",
      stack_cards: [
        ["Backend", "Python 3.14 + FastAPI + Uvicorn"],
        ["AI / ML", "scikit-learn Calibrated Logistic Regression + TF-IDF"],
        ["QR & OCR", "OpenCV (+QRCodeDetectorAruco) + Windows.Media.Ocr"],
        ["Database", "SQLite (Zero Raw Private Content Stored)"],
        ["Frontend", "HTML5, CSS3, Vanilla JS (Zero innerHTML / eval)"],
        ["Security", "Strict CSP, Rate Limiter, PII Redaction, Token Guards"],
      ],
      metrics_lead: "Fetched live from /api/model/evaluation — measured strictly on the disjoint held-out test_dataset.csv split.",
      metrics_loading: "Loading real evaluation report...",
      metrics_note_prefix: "Confusion Matrix (real test_dataset.csv): ",
      limits_cards: [
        ["Current Limitations", "Compact benchmark dataset (156 train / 52 test, English-heavy); offline checks cannot run live WHOIS/DNS or cryptographic DKIM verification; no live phone audio interception; Threat Map in the main app uses simulated demo data; external Microsoft/TI APIs require tenant credentials."],
        ["Future Scope", "Browser hover extension; Outlook Office.js add-in via official Microsoft Graph OAuth; Android/iOS companion apps; larger vetted multilingual phishing corpora; Unicode TTF PDF export."],
      ],
    },
    hi: {
      deck_tagline: "जज प्रस्तुति डेक",
      btn_theme: "थीम",
      btn_fullscreen: "फ़ुलस्क्रीन",
      btn_open_app: "SafeLink ऐप खोलें",
      btn_prev: "← पिछला",
      btn_next: "अगला →",
      status_checking: "API जांच रहे हैं...",
      status_online: "लाइव API जुड़ा हुआ है",
      status_offline: "API उपलब्ध नहीं",
      footer_keys: "शॉर्टकट: बदलने के लिए बायाँ / दायाँ तीर • फ़ुलस्क्रीन के लिए F",
      footer_honesty: "सभी लाइव डेमो वास्तविक SafeLink बैकएंड का उपयोग करते हैं; मेट्रिक्स सीधे models/evaluation_report.json से आते हैं।",
      slide_label: "स्लाइड",
      titles: [
        "1. SafeLink AI — परिचय",
        "2. समस्या और मल्टी-चैनल समाधान",
        "3. लाइव काल्पनिक स्कैन डेमो (वास्तविक API)",
        "4. आर्किटेक्चर और गोपनीयता गारंटी",
        "5. तकनीकी स्टैक",
        "6. वास्तविक ML मूल्यांकन मेट्रिक्स",
        "7. सीमाएं और भविष्य की योजना",
      ],
      intro_brand: "SafeLink AI — आपकी डिजिटल दुनिया, AI से सुरक्षित।",
      intro_body: "गोपनीयता-प्रथम, बहुभाषी (अंग्रेज़ी, हिंदी, तेलुगु) साइबर सुरक्षा प्लेटफॉर्म जो फ़िशिंग ईमेल, SMS घोटाले, संदिग्ध URL, QR कोड, स्क्रीनशॉट (ऑफ़लाइन OCR), कॉल ट्रांसक्रिप्ट, UPI धोखाधड़ी और नौकरी/लॉटरी स्कैम की पहचान करता है।",
      intro_cards: [
        ["शून्य-निष्पादन सुरक्षा", "संदिग्ध लिंक को बिना खोले पूरी तरह ऑफ़लाइन जांचा जाता है।"],
        ["व्याख्यात्मक हाइब्रिड इंजन", "कैलिब्रेटेड scikit-learn ML + नियम आधारित जांच + 0–100 स्कोर।"],
        ["डिफ़ॉल्ट गोपनीयता", "निजी ईमेल, SMS और इमेज कभी SQLite में सहेजे नहीं जाते।"],
      ],
      prob_lead: "आधुनिक घोटाले एक ही माध्यम तक सीमित नहीं — वे ईमेल, SMS, नकली QR स्टिकर, स्क्रीनशॉट और UPI अनुरोधों को जोड़ते हैं।",
      prob_cards: [
        ["10 पहचान चैनल", "URL, डोमेन इंटेल, ईमेल, ईमेल ऑथ (SPF/DKIM/DMARC), SMS, QR, स्क्रीनशॉट OCR, कॉल ट्रांसक्रिप्ट, UPI और नौकरी/लॉटरी।"],
        ["स्पष्ट साक्ष्य", "रिस्क गेज, कॉन्फिडेंस बनाम रिस्क अंतर, URL पोर्ट/डोमेन संरचना और वास्तविक अटैक टाइमलाइन।"],
        ["सुलभ डिज़ाइन", "डेस्कटॉप और मोबाइल पर डार्क, लाइट और हाई-कंट्रास्ट थीम (EN / HI / TE)।"],
      ],
      live_lead: "वास्तविक SafeLink FastAPI बैकएंड से लाइव जांच चलाने के लिए किसी भी काल्पनिक नमूने पर क्लिक करें।",
      live_btns: [
        "फ़िशिंग URL डेमो चलाएं",
        "UPI रिफंड स्कैम डेमो",
        "सुरक्षित ईमेल डेमो चलाएं",
      ],
      live_loading: "वास्तविक SafeLink API स्कैन चल रहा है...",
      live_conf_lbl: "मॉडल कॉन्फिडेंस",
      live_risk_lbl: "जोखिम स्कोर",
      live_reasons_lbl: "प्रमुख संकेत",
      arch_lead: "जज प्रस्तुति डेक अलग से /presentation पर होस्ट किया गया है जबकि मुख्य SafeLink AI डैशबोर्ड / पर स्वतंत्र रूप से चलता है (22 व्यू)।",
      arch_text:
        "अलग जज डेक वेबसाइट (/presentation)\n" +
        "मुख्य SafeLink डैशबोर्ड (/, 22 व्यू)\n" +
        "  │  HTTPS / REST (कठोर CSP • रेट लिमिट • आकार सीमा)\n" +
        "  ▼\n" +
        "FastAPI बैकएंड + इनपुट सत्यापन + PII रेडैक्शन\n" +
        "  ▼\n" +
        "एकीकृत 10-चैनल पहचान इंजन (ML + नियम + URL/डोमेन + QR + OCR + UPI)\n" +
        "  ▼\n" +
        "गोपनीय SQLite सारांश • PDF 1.4 निर्यात • वैकल्पिक Microsoft ब्लूप्रिंट",
      stack_lead: "बिना किसी भुगतान वाली क्लाउड निर्भरता के एक Windows 11 लैपटॉप पर चलने वाला स्पष्ट और हल्का आर्किटेक्चर।",
      stack_cards: [
        ["बैकएंड", "Python 3.14 + FastAPI + Uvicorn"],
        ["AI / ML", "scikit-learn कैलिब्रेटेड Logistic Regression + TF-IDF"],
        ["QR और OCR", "OpenCV (+ArUco) + Windows.Media.Ocr"],
        ["डेटाबेस", "SQLite (कोई कच्ची निजी सामग्री सहेजी नहीं जाती)"],
        ["फ्रंटएंड", "HTML5, CSS3, Vanilla JS (Zero innerHTML / eval)"],
        ["सुरक्षा", "Strict CSP, रेट लिमिटर, PII रेडैक्शन, टोकन गार्ड"],
      ],
      metrics_lead: "सीधे /api/model/evaluation से लोड — अलग test_dataset.csv पर मापे गए वास्तविक परिणाम।",
      metrics_loading: "वास्तविक मूल्यांकन रिपोर्ट लोड हो रही है...",
      metrics_note_prefix: "कन्फ़्यूज़न मैट्रिक्स (test_dataset.csv): ",
      limits_cards: [
        ["वर्तमान सीमाएं", "छोटा बेंचमार्क डेटासेट (156 train / 52 test); ऑफ़लाइन जांच लाइव WHOIS/DNS या क्रिप्टोग्राफ़िक DKIM सत्यापन नहीं करती; लाइव कॉल ऑडियो मॉनिटरिंग नहीं; बाहरी Microsoft/TI API के लिए क्रेडेंशियल आवश्यक हैं।"],
        ["भविष्य की योजना", "ब्राउज़र होवर एक्सटेंशन; आधिकारिक Microsoft Graph OAuth के साथ Outlook ऐड-इन; Android/iOS ऐप; बड़ा बहुभाषी डेटासेट; यूनिकोड TTF PDF निर्यात।"],
      ],
    },
    te: {
      deck_tagline: "జడ్జ్ ప్రెజెంటేషన్ డెక్",
      btn_theme: "థీమ్",
      btn_fullscreen: "పూర్తి స్క్రీన్",
      btn_open_app: "SafeLink యాప్ తెరవండి",
      btn_prev: "← మునుపటి",
      btn_next: "తదుపరి →",
      status_checking: "API తనిఖీ...",
      status_online: "లైవ్ API కనెక్ట్ చేయబడింది",
      status_offline: "API అందుబాటులో లేదు",
      footer_keys: "షార్ట్‌కట్‌లు: ఎడమ / కుడి బాణం కీలు • పూర్తి స్క్రీన్ కోసం F",
      footer_honesty: "లైవ్ డెమోలన్నీ నిజమైన SafeLink బ్యాకెండ్‌లో నడుస్తాయి; మెట్రిక్స్ models/evaluation_report.json నుండి నేరుగా తీసుకుంటాము.",
      slide_label: "స్లైడ్",
      titles: [
        "1. SafeLink AI — పరిచయం",
        "2. సమస్య & మల్టీ-ఛానెల్ పరిష్కారం",
        "3. లైవ్ కల్పిత స్కాన్ డెమో (నిజమైన API)",
        "4. ఆర్కిటెక్చర్ & గోప్యతా హామీలు",
        "5. టెక్నాలజీ స్టాక్",
        "6. వాస్తవ ML మూల్యాంకన మెట్రిక్స్",
        "7. పరిమితులు & భవిష్యత్తు ప్రణాళిక",
      ],
      intro_brand: "SafeLink AI — మీ డిజిటల్ ప్రపంచం. AI రక్షణలో.",
      intro_body: "ఫిషింగ్ ఇమెయిళ్లు, SMS మోసాలు, హానికరమైన URLలు, QR కోడ్లు, స్క్రీన్‌షాట్లు (ఆఫ్‌లైన్ OCR), కాల్ ట్రాన్స్‌క్రిప్ట్‌లు, UPI మోసాలు మరియు ఉద్యోగ/లాటరీ మోసాలను గుర్తించే గోప్యతా-ప్రధాన, బహుభాషా (EN/HI/TE) సైబర్ భద్రతా వేదిక.",
      intro_cards: [
        ["సున్నా-నిర్వహణ భద్రత", "అనుమానాస్పద లింక్‌లను తెరవకుండా ఆఫ్‌లైన్‌లోనే తనిఖీ చేస్తాము."],
        ["వివరించగల హైబ్రిడ్ ఇంజిన్", "కాలిబ్రేటెడ్ scikit-learn ML + నియమ తనిఖీ + 0–100 స్కోర్."],
        ["డిఫాల్ట్ గోప్యత", "ప్రైవేట్ ఇమెయిళ్లు, SMS మరియు చిత్రాలు SQLite లో నిల్వ కావు."],
      ],
      prob_lead: "ఆధునిక మోసగాళ్లు ఇమెయిల్, SMS, నకిలీ QR స్టిక్కర్లు, స్క్రీన్‌షాట్లు మరియు UPI అభ్యర్థనలను కలిపి వాడుతున్నారు.",
      prob_cards: [
        ["10 గుర్తింపు ఛానెల్స్", "URL, డొమైన్ ఇంటెల్, ఇమెయిల్, ఇమెయిల్ ఆథ్, SMS, QR, OCR, కాల్ ట్రాన్స్‌క్రిప్ట్, UPI మరియు ఉద్యోగం/లాటరీ."],
        ["స్పష్టమైన ఆధారాలు", "రిస్క్ గేజ్, కాన్ఫిడెన్స్ vs రిస్క్ వేరు, URL పోర్ట్/డొమైన్ విభజన మరియు టైమ్‌లైన్."],
        ["అందుబాటులో ఉన్న డిజైన్", "డార్క్, లైట్ మరియు హై-కాంట్రాస్ట్ థీమ్‌లు (EN / HI / TE)."],
      ],
      live_lead: "నిజమైన SafeLink FastAPI బ్యాకెండ్ ద్వారా లైవ్ ఫలితాన్ని చూడటానికి ఏదైనా నమూనాను ఎంచుకోండి.",
      live_btns: [
        "ఫిషింగ్ URL డెమో",
        "UPI రీఫండ్ స్కామ్ డెమో",
        "సురక్షిత ఇమెయిల్ డెమో",
      ],
      live_loading: "నిజమైన SafeLink API స్కాన్ జరుగుతోంది...",
      live_conf_lbl: "మోడల్ కాన్ఫిడెన్స్",
      live_risk_lbl: "రిస్క్ స్కోర్",
      live_reasons_lbl: "ప్రధాన సంకేతాలు",
      arch_lead: "జడ్జ్ ప్రెజెంటేషన్ డెక్ ప్రత్యేకంగా /presentation వద్ద ఉంది; ప్రధాన SafeLink డ్యాష్‌బోర్డ్ / వద్ద స్వతంత్రంగా నడుస్తుంది (22 వ్యూలు).",
      arch_text:
        "ప్రత్యేక జడ్జ్ డెక్ వెబ్‌సైట్ (/presentation)\n" +
        "ప్రధాన SafeLink డ్యాష్‌బోర్డ్ (/, 22 వ్యూలు)\n" +
        "  │  HTTPS / REST (కఠినమైన CSP • రేట్ లిమిట్ • సైజ్ పరిమితి)\n" +
        "  ▼\n" +
        "FastAPI బ్యాకెండ్ + ఇన్‌పుట్ ధృవీకరణ + PII రిడాక్షన్\n" +
        "  ▼\n" +
        "ఏకీకృత 10-ఛానెల్ గుర్తింపు ఇంజిన్ (ML + నియమాలు + URL/డొమైన్ + QR + OCR + UPI)\n" +
        "  ▼\n" +
        "గోప్య SQLite టెలిమెట్రీ • PDF 1.4 ఎగుమతి • ఐచ్ఛిక Microsoft బ్లూప్రింట్లు",
      stack_lead: "చెల్లింపు క్లౌడ్ అవసరం లేకుండా ఒక Windows 11 ల్యాప్‌టాప్‌లో నడిచే సరళమైన మరియు వేగవంతమైన నిర్మాణం.",
      stack_cards: [
        ["బ్యాకెండ్", "Python 3.14 + FastAPI + Uvicorn"],
        ["AI / ML", "scikit-learn Logistic Regression + TF-IDF"],
        ["QR & OCR", "OpenCV (+ArUco) + Windows.Media.Ocr"],
        ["డేటాబేస్", "SQLite (ప్రైవేట్ సందేశాలు నిల్వ కావు)"],
        ["ఫ్రంట్‌ఎండ్", "HTML5, CSS3, Vanilla JS (Zero innerHTML / eval)"],
        ["భద్రత", "Strict CSP, రేట్ లిమిటర్, PII రిడాక్షన్, టోకెన్ గార్డ్"],
      ],
      metrics_lead: "నేరుగా /api/model/evaluation నుండి — ప్రత్యేక test_dataset.csv పై కొలిచిన వాస్తవ ఫలితాలు.",
      metrics_loading: "వాస్తవ మూల్యాంకన నివేదిక లోడ్ అవుతోంది...",
      metrics_note_prefix: "కన్ఫ్యూజన్ మ్యాట్రిక్స్ (test_dataset.csv): ",
      limits_cards: [
        ["ప్రస్తుత పరిమితులు", "చిన్న బెంచ్‌మార్క్ డేటాసెట్ (156 train / 52 test); ఆఫ్‌లైన్ తనిఖీలు లైవ్ WHOIS/DNS లేదా DKIM ధృవీకరణ చేయలేవు; లైవ్ కాల్ ఆడియో తనిఖీ లేదు; బాహ్య Microsoft/TI API లకు అనుమతులు అవసరం."],
        ["భవిష్యత్తు ప్రణాళిక", "బ్రౌజర్ ఎక్స్‌టెన్షన్; Microsoft Graph OAuth తో Outlook యాడ్-ఇన్; Android/iOS యాప్‌లు; పెద్ద బహుభాషా డేటాసెట్; యూనికోడ్ PDF ఎగుమతి."],
      ],
    },
  };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function dict() { return UI_I18N[currentLang] || UI_I18N.en; }

  function toast(msg) {
    const box = $("toast-box");
    if (!box) return;
    const t = el("div", "toast", msg);
    box.appendChild(t);
    window.setTimeout(() => t.remove(), 3200);
  }

  async function api(path, opts) {
    const headers = Object.assign({ "Accept-Language": currentLang }, (opts && opts.headers) || {});
    const res = await fetch(path, Object.assign({}, opts || {}, { headers }));
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (!res.ok) {
      throw new Error((data && (data.detail || data.error)) || `Request failed (${res.status})`);
    }
    return data;
  }

  function applyTranslations() {
    const d = dict();
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.dataset.i18n;
      if (k && d[k]) node.textContent = d[k];
    });
  }

  async function checkApi() {
    const pill = $("api-pill");
    if (!pill) return;
    try {
      const h = await api("/api/health");
      pill.className = "badge badge-ok";
      pill.textContent = `${dict().status_online} (${h.ml_model_loaded ? "ML" : "Fallback"})`;
    } catch (_) {
      pill.className = "badge badge-neutral";
      pill.textContent = dict().status_offline;
    }
  }

  function renderLiveResult(container, res) {
    const d = dict();
    const score = Number(res.risk_score) || 0;
    const pillCls = score >= 61 ? "score-high" : (score >= 31 ? "score-med" : "score-low");
    const card = el("div", "live-result-card");

    const head = el("div", "live-result-head");
    head.appendChild(el("strong", "", `${(res.analysis_type || "").toUpperCase()} — ${res.prediction_label || res.prediction || "-"}`));
    head.appendChild(el("span", `score-pill ${pillCls}`, `${d.live_risk_lbl}: ${score} / 100 (${res.severity_tier || res.risk_level || "-"})`));
    card.appendChild(head);

    card.appendChild(el("div", "", res.summary || "-"));
    if (res.model_confidence != null) {
      card.appendChild(el("div", "note-box", `${d.live_conf_lbl}: ${res.model_confidence}% (calibrated classifier probability — separate from 0–100 Risk Score).`));
    }

    const reasons = (res.reasons || []).slice(0, 5);
    if (reasons.length) {
      const ul = el("ul", "reason-list");
      reasons.forEach((r) => {
        ul.appendChild(el("li", "", `[${r.category}] ${r.title}${r.score_impact ? ` (+${r.score_impact})` : ""}`));
      });
      card.appendChild(ul);
    }
    container.replaceChildren(card);
  }

  async function renderSlide() {
    const d = dict();
    const stage = $("slide-stage");
    const dots = $("slide-dots");
    if (!stage) return;

    if ($("slide-counter")) $("slide-counter").textContent = `${d.slide_label} ${slideIdx + 1} / ${TOTAL_SLIDES}`;
    if ($("prev-btn")) $("prev-btn").disabled = slideIdx === 0;
    if ($("next-btn")) $("next-btn").disabled = slideIdx === TOTAL_SLIDES - 1;

    if (dots) {
      dots.replaceChildren();
      for (let i = 0; i < TOTAL_SLIDES; i++) {
        const dot = el("button", "slide-dot" + (i === slideIdx ? " active" : ""));
        dot.type = "button";
        dot.setAttribute("role", "tab");
        dot.setAttribute("aria-selected", i === slideIdx ? "true" : "false");
        dot.setAttribute("aria-label", d.titles[i]);
        dot.addEventListener("click", () => { slideIdx = i; renderSlide(); });
        dots.appendChild(dot);
      }
    }

    stage.replaceChildren();
    stage.appendChild(el("span", "slide-kicker", `${d.slide_label} ${slideIdx + 1} / ${TOTAL_SLIDES} • ${d.deck_tagline}`));
    stage.appendChild(el("h1", "slide-title", d.titles[slideIdx]));

    if (slideIdx === 0) {
      stage.appendChild(el("div", "hero-brand-line", d.intro_brand));
      stage.appendChild(el("p", "slide-lead", d.intro_body));
      const g = el("div", "card-grid-3");
      d.intro_cards.forEach(([h, p]) => {
        const c = el("div", "mini-card");
        c.appendChild(el("strong", "", h));
        c.appendChild(el("p", "", p));
        g.appendChild(c);
      });
      stage.appendChild(g);
    } else if (slideIdx === 1) {
      stage.appendChild(el("p", "slide-lead", d.prob_lead));
      const g = el("div", "card-grid-3");
      d.prob_cards.forEach(([h, p]) => {
        const c = el("div", "mini-card");
        c.appendChild(el("strong", "", h));
        c.appendChild(el("p", "", p));
        g.appendChild(c);
      });
      stage.appendChild(g);
    } else if (slideIdx === 2) {
      stage.appendChild(el("p", "slide-lead", d.live_lead));
      const row = el("div", "demo-btn-row");
      const out = el("div");
      const samples = [
        () => api("/api/analyze/url", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "http://login.microsoftonline.com.verify-account-auth.xyz/common/oauth2/login", language: currentLang }) }),
        () => api("/api/analyze/upi", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ upi_id: "instant-refund-help@ybl", text: "Enter your UPI PIN to receive Rs 15,000 cashback refund.", language: currentLang }) }),
        () => api("/api/analyze/email", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sender: "Alex <alex@contoso.com>", subject: "Sprint Sync", content: "Review https://learn.microsoft.com/en-us/azure/ before Friday.", language: currentLang }) }),
      ];
      d.live_btns.forEach((label, idx) => {
        const b = el("button", "btn btn-primary btn-sm", label);
        b.type = "button";
        b.addEventListener("click", async () => {
          out.replaceChildren(el("div", "note-box", d.live_loading));
          try {
            const res = await samples[idx]();
            renderLiveResult(out, res);
          } catch (err) {
            out.replaceChildren(el("div", "note-box", err.message));
          }
        });
        row.appendChild(b);
      });
      stage.appendChild(row);
      stage.appendChild(out);
    } else if (slideIdx === 3) {
      stage.appendChild(el("p", "slide-lead", d.arch_lead));
      stage.appendChild(el("pre", "arch-pre", d.arch_text));
    } else if (slideIdx === 4) {
      stage.appendChild(el("p", "slide-lead", d.stack_lead));
      const g = el("div", "card-grid-3");
      d.stack_cards.forEach(([k, v]) => {
        const c = el("div", "mini-card");
        c.appendChild(el("strong", "", k));
        c.appendChild(el("p", "", v));
        g.appendChild(c);
      });
      stage.appendChild(g);
    } else if (slideIdx === 5) {
      stage.appendChild(el("p", "slide-lead", d.metrics_lead));
      const box = el("div", "", d.metrics_loading);
      stage.appendChild(box);
      try {
        const ev = await api("/api/model/evaluation");
        const m = ev.report?.test_metrics || {};
        const ds = ev.report?.dataset || {};
        const cm = ev.report?.confusion_matrix || {};
        const g = el("div", "card-grid-3");
        [
          ["Accuracy", m.accuracy != null ? (m.accuracy * 100).toFixed(2) + "%" : "N/A"],
          ["Precision", m.precision != null ? (m.precision * 100).toFixed(2) + "%" : "N/A"],
          ["Recall", m.recall != null ? (m.recall * 100).toFixed(2) + "%" : "N/A"],
          ["F1-Score", m.f1_score != null ? (m.f1_score * 100).toFixed(2) + "%" : "N/A"],
          ["False Positive Rate", m.false_positive_rate != null ? (m.false_positive_rate * 100).toFixed(2) + "%" : "N/A"],
          ["Train / Test Split", `${ds.train_samples ?? 0} / ${ds.test_samples ?? 0}`],
        ].forEach(([k, v]) => {
          const c = el("div", "mini-card");
          c.appendChild(el("strong", "", k));
          c.appendChild(el("div", "metric-val", v));
          g.appendChild(c);
        });
        box.replaceChildren(
          g,
          el("div", "note-box", `${d.metrics_note_prefix}TN=${cm.tn ?? 0}, FP=${cm.fp ?? 0}, FN=${cm.fn ?? 0}, TP=${cm.tp ?? 0} (Overlap: ${ds.train_test_overlap ?? 0}).`)
        );
      } catch (err) {
        box.textContent = err.message;
      }
    } else if (slideIdx === 6) {
      const g = el("div", "card-grid-2");
      d.limits_cards.forEach(([k, v]) => {
        const c = el("div", "mini-card");
        c.appendChild(el("strong", "", k));
        c.appendChild(el("p", "", v));
        g.appendChild(c);
      });
      stage.appendChild(g);
    }
  }

  function toggleFullscreen() {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => toast("Fullscreen unavailable in this context."));
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  }

  function init() {
    $("prev-btn")?.addEventListener("click", () => {
      if (slideIdx <= 0) return;
      slideIdx -= 1;
      renderSlide();
    });
    $("next-btn")?.addEventListener("click", () => {
      if (slideIdx >= TOTAL_SLIDES - 1) return;
      slideIdx += 1;
      renderSlide();
    });
    $("fullscreen-btn")?.addEventListener("click", toggleFullscreen);
    $("theme-btn")?.addEventListener("click", () => {
      themeIdx = (themeIdx + 1) % THEMES.length;
      document.documentElement.dataset.theme = THEMES[themeIdx];
      toast(`Theme: ${THEMES[themeIdx]}`);
    });
    $("lang-select")?.addEventListener("change", (e) => {
      currentLang = ["en", "hi", "te"].includes(e.target.value) ? e.target.value : "en";
      applyTranslations();
      checkApi();
      renderSlide();
    });
    document.addEventListener("keydown", (e) => {
      if (e.target && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (e.key === "ArrowLeft" && slideIdx > 0) { slideIdx -= 1; renderSlide(); }
      if (e.key === "ArrowRight" && slideIdx < TOTAL_SLIDES - 1) { slideIdx += 1; renderSlide(); }
      if (e.key === "f" || e.key === "F") toggleFullscreen();
    });

    applyTranslations();
    checkApi();
    renderSlide();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

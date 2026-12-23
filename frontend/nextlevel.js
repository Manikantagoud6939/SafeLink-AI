/**
 * SafeLink AI v8.0 — Next-Level Interactive Modules (XSS-Safe, Zero innerHTML / eval)
 * Includes:
 *   1. Simulated Global Cyber Threat Map (explicitly labeled Demonstration Data)
 *   2. AI Brain Neural Network Canvas inside scanning console
 *   3. Threat Investigation Center + Attack Timeline (real executed stages only)
 *   4. Interactive URL Anatomy Visualizer (zero link execution)
 *   5. Digital Safety Center + self-reported Personal Security Checklist
 *   6. Phishing Awareness Training Quiz (fictional examples + badges)
 *   7. Multilingual SafeLink AI Assistant (honest local rule-based engine, EN/HI/TE)
 *   8. First-Time User Onboarding, Confirm Dialog, Keyboard Escape handling & Boot Loader
 * (Judge Presentation Mode is hosted separately at /presentation.)
 */
(function () {
  "use strict";

  let ctx = null;
  let lastScan = null;
  let mapTimer = null;
  let mapPlaying = true;
  let mapFilter = "all";
  let mapRegion = "all";
  let mapHour = 12;
  let selectedIncidentNode = null;
  let brainRaf = null;
  let quizIndex = 0;
  let quizAnswered = false;
  let quizScore = 0;
  let quizBadges = [];
  let confirmCallback = null;

  const SVG_NS = "http://www.w3.org/2000/svg";

  function $(id) {
    return document.getElementById(id);
  }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function svgEl(tag, attrs) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach((k) => n.setAttribute(k, String(attrs[k])));
    return n;
  }
  function readStore(k, fallback) {
    try { return localStorage.getItem(k) || fallback; } catch (_) { return fallback; }
  }
  function writeStore(k, v) {
    try { localStorage.setItem(k, v); } catch (_) { /* ignore */ }
  }
  function getLang() {
    return ctx ? ctx.getLang() : "en";
  }
  function toast(msg, type) {
    if (ctx && ctx.showToast) ctx.showToast(msg, type);
  }

  // -------------------------------------------------------------------------
  // 1. SIMULATED GLOBAL CYBER THREAT MAP (EXPLICITLY DEMO DATA ONLY)
  // -------------------------------------------------------------------------
  const SIM_THREATS = [
    { id: "sim-1", region: "India", cat: "UPI / Payment", x: 676, y: 224, hour: 2, title: "Demo: UPI Collect Trap Cluster", detail: "Simulated pattern modeling fake cashback QR lures requesting PIN approval (no live feed)." },
    { id: "sim-2", region: "North America", cat: "Phishing", x: 205, y: 152, hour: 4, title: "Demo: M365 Credential Lure", detail: "Simulated enterprise email phishing wave impersonating password-expiry alerts." },
    { id: "sim-3", region: "Europe", cat: "Brand Spoof", x: 492, y: 122, hour: 6, title: "Demo: Lookalike Domain Surge", detail: "Simulated IDN homoglyph and typosquatted login domains targeting banking portals." },
    { id: "sim-4", region: "India", cat: "QR Scam", x: 694, y: 248, hour: 8, title: "Demo: Quishing Poster Campaign", detail: "Simulated malicious QR stickers pointing to shortened payment URLs." },
    { id: "sim-5", region: "East Asia", cat: "Malware URL", x: 785, y: 168, hour: 9, title: "Demo: Redirect Chain Distribution", detail: "Simulated multi-hop query redirect URLs hiding suspicious payload hosts." },
    { id: "sim-6", region: "South America", cat: "Phishing", x: 298, y: 312, hour: 10, title: "Demo: Parcel Fee Smishing", detail: "Simulated fake delivery SMS requesting small customs payments." },
    { id: "sim-7", region: "Africa", cat: "Brand Spoof", x: 522, y: 268, hour: 11, title: "Demo: Telecom KYC Impersonation", detail: "Simulated urgent SIM-deactivation scare messages." },
    { id: "sim-8", region: "Australia", cat: "QR Scam", x: 822, y: 340, hour: 12, title: "Demo: Parking Meter QR Spoof", detail: "Simulated fake QR code overlays redirecting to card-harvesting forms." },
    { id: "sim-9", region: "Europe", cat: "Malware URL", x: 538, y: 138, hour: 12, title: "Demo: High-Entropy Drop Domain", detail: "Simulated auto-generated domain names using suspicious TLDs." },
  ];

  const MAP_COLOR = {
    "Phishing": "#F87171",
    "UPI / Payment": "#E5E5E5",
    "QR Scam": "#FACC15",
    "Malware URL": "#FFFFFF",
    "Brand Spoof": "#A3A3A3",
  };

  function renderThreatMap() {
    const svg = $("threat-map-svg");
    if (!svg) return;
    svg.replaceChildren();

    // Subtle lat/lon grid lines
    for (let y = 70; y <= 370; y += 60) {
      svg.appendChild(svgEl("line", { x1: 20, y1: y, x2: 940, y2: y, class: "map-grid-line" }));
    }
    for (let x = 100; x <= 880; x += 130) {
      svg.appendChild(svgEl("line", { x1: x, y1: 25, x2: x, y2: 410, class: "map-grid-line" }));
    }

    // Stylized continents (clean non-overlapping vector world silhouettes)
    const continents = [
      "M82,92 L152,70 L248,68 L302,102 L292,148 L256,174 L232,202 L206,216 L186,204 L148,184 L112,158 L88,128 Z", // North America
      "M250,236 L296,232 L334,264 L350,308 L320,356 L288,392 L262,374 L250,322 L238,274 Z", // South America
      "M444,92 L494,76 L558,82 L574,114 L560,150 L526,158 L484,154 L448,144 L438,118 Z", // Europe (above Mediterranean)
      "M448,176 L512,170 L562,186 L590,224 L596,272 L568,322 L536,360 L498,354 L476,306 L462,256 L440,214 Z", // Africa (clean gap below Europe)
      "M586,84 L718,76 L836,96 L870,136 L852,184 L806,214 L758,208 L724,200 L702,262 L674,268 L652,216 L618,214 L584,174 Z", // Asia + India peninsula
      "M766,302 L836,294 L876,318 L874,362 L828,376 L776,362 L758,332 Z", // Australia
    ];
    continents.forEach((d) => svg.appendChild(svgEl("path", { d, class: "map-land" })));

    const visible = SIM_THREATS.filter((t) => {
      if (t.hour > mapHour) return false;
      if (mapFilter !== "all" && t.cat !== mapFilter) return false;
      if (mapRegion !== "all" && t.region !== mapRegion) return false;
      return true;
    });

    // Animated demo arcs between visible nodes
    for (let i = 0; i < visible.length - 1; i++) {
      const a = visible[i];
      const b = visible[i + 1];
      const mx = (a.x + b.x) / 2;
      const my = Math.min(a.y, b.y) - 42;
      svg.appendChild(
        svgEl("path", {
          d: `M${a.x},${a.y} Q${mx},${my} ${b.x},${b.y}`,
          class: "map-arc",
          stroke: MAP_COLOR[a.cat] || "#E5E5E5",
        })
      );
    }

    visible.forEach((item) => {
      const color = MAP_COLOR[item.cat] || "#E5E5E5";
      const g = svgEl("g", { class: "map-node", tabindex: "0", role: "button", "aria-label": item.title });
      g.appendChild(svgEl("circle", { cx: item.x, cy: item.y, r: 6, fill: "none", stroke: color, "stroke-width": 1.6, class: "map-node-pulse" }));
      g.appendChild(svgEl("circle", { cx: item.x, cy: item.y, r: 6, fill: color, stroke: "#FFFFFF", "stroke-width": 1.3 }));
      const pick = () => { selectedIncidentNode = item; renderMapPopup(); };
      g.addEventListener("click", pick);
      g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); } });
      svg.appendChild(g);
    });

    const cntEl = $("threat-map-count");
    if (cntEl) cntEl.textContent = `${visible.length} simulated markers shown (Hour ${mapHour}:00 UTC)`;
    renderMapPopup();
  }

  function renderMapPopup() {
    const box = $("threat-map-popup");
    if (!box) return;
    if (!selectedIncidentNode) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.replaceChildren();
    box.appendChild(el("strong", "", `${selectedIncidentNode.title} (${selectedIncidentNode.region})`));
    box.appendChild(el("div", "", `Category: ${selectedIncidentNode.cat} • Simulated Demo Marker`));
    box.appendChild(el("p", "mt-10", selectedIncidentNode.detail));
    const closeBtn = el("button", "btn btn-ghost btn-sm", "Dismiss");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", () => { selectedIncidentNode = null; renderMapPopup(); });
    box.appendChild(closeBtn);
  }

  // -------------------------------------------------------------------------
  // 2. AI BRAIN NEURAL-NETWORK CANVAS (HONESTLY ATTACHED TO ACTIVE SCAN CARD)
  // -------------------------------------------------------------------------
  function attachAiBrainCanvas(card) {
    if (!card) return;
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) return;
    if (brainRaf) { window.cancelAnimationFrame(brainRaf); brainRaf = null; }

    const canvas = document.createElement("canvas");
    canvas.className = "ai-brain-canvas";
    canvas.setAttribute("aria-hidden", "true");
    card.prepend(canvas);

    const c = canvas.getContext("2d");
    if (!c) return;
    const nodes = Array.from({ length: 18 }, (_, i) => ({
      x: Math.random(),
      y: Math.random(),
      vx: (Math.random() - 0.5) * 0.004,
      vy: (Math.random() - 0.5) * 0.004,
      color: ["#FFFFFF", "#E5E5E5", "#A3A3A3", "#737373", "#D4D4D4"][i % 5],
    }));

    function draw() {
      if (!card.isConnected) { brainRaf = null; return; }
      const rect = card.getBoundingClientRect();
      const w = Math.max(240, Math.floor(rect.width));
      const h = Math.max(140, Math.floor(rect.height));
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      c.clearRect(0, 0, w, h);

      nodes.forEach((n) => {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0.02 || n.x > 0.98) n.vx *= -1;
        if (n.y < 0.05 || n.y > 0.95) n.vy *= -1;
      });
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const ax = nodes[i].x * w, ay = nodes[i].y * h;
          const bx = nodes[j].x * w, by = nodes[j].y * h;
          const d = Math.hypot(ax - bx, ay - by);
          if (d < 130) {
            c.beginPath(); c.moveTo(ax, ay); c.lineTo(bx, by);
            c.strokeStyle = `rgba(229, 229, 229, ${(1 - d / 130) * 0.28})`;
            c.lineWidth = 1; c.stroke();
          }
        }
      }
      nodes.forEach((n) => {
        c.beginPath(); c.arc(n.x * w, n.y * h, 2.8, 0, Math.PI * 2);
        c.fillStyle = n.color; c.fill();
      });
      brainRaf = window.requestAnimationFrame(draw);
    }
    brainRaf = window.requestAnimationFrame(draw);
  }

  // -------------------------------------------------------------------------
  // 3. INTERACTIVE URL ANATOMY VISUALIZER (ZERO LINK EXECUTION)
  // -------------------------------------------------------------------------
  function buildUrlAnatomyNode(rawUrl) {
    const wrap = el("div");
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) {
      wrap.appendChild(el("div", "optional", "Enter a URL to break down its protocol, subdomain, domain, TLD, path, and query parameters safely."));
      return wrap;
    }
    let parsed;
    try {
      const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : "http://" + trimmed;
      parsed = new URL(candidate);
    } catch (_) {
      wrap.appendChild(el("div", "safety-callout", "Invalid URL syntax — cannot dissect components safely."));
      return wrap;
    }

    const host = (parsed.hostname || "").toLowerCase();
    const parts = host.split(".").filter(Boolean);
    let subdomain = "", mainDomain = host, tld = "";
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
      mainDomain = host;
    } else if (parts.length >= 2) {
      const twoPartSuffix = parts.slice(-2).join(".");
      if (["co.in", "co.uk", "org.uk", "com.au"].includes(twoPartSuffix) && parts.length >= 3) {
        tld = twoPartSuffix;
        mainDomain = parts[parts.length - 3];
        subdomain = parts.slice(0, -3).join(".");
      } else {
        tld = parts[parts.length - 1];
        mainDomain = parts[parts.length - 2];
        subdomain = parts.slice(0, -2).join(".");
      }
    }

    const suspiciousTlds = new Set(["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "icu", "buzz", "work", "support", "cam", "loan", "zip", "mov"]);
    const notes = [];
    const bar = el("div", "url-anatomy-bar");

    const addSeg = (val, lbl, cls, warnNote) => {
      if (!val) return;
      const seg = el("span", "url-seg " + cls + (warnNote ? " seg-warn" : ""), val);
      seg.appendChild(el("small", "", lbl));
      if (warnNote) { seg.title = warnNote; notes.push(warnNote); }
      bar.appendChild(seg);
    };

    const isHttp = parsed.protocol === "http:";
    addSeg(parsed.protocol + "//", "Protocol", "seg-proto", isHttp ? "Unencrypted HTTP (no transport encryption)." : "");
    if (subdomain) {
      const brandSub = /microsoft|login|signin|paypal|sbi|hdfc|paytm|bank|secure|verify/.test(subdomain);
      addSeg(subdomain + ".", "Subdomain", "seg-sub", brandSub ? `Misleading subdomain '${subdomain}' embeds brand/auth terms while true owner is '${mainDomain}.${tld}'.` : "");
    }
    const weirdChars = /[0-9]/.test(mainDomain) && /micros0ft|paypa1|sb1|hdfc1|ic1c1|g00gle|amaz0n|0nline/.test(mainDomain);
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
    addSeg(mainDomain, isIp ? "IP Host" : "Main Domain", "seg-domain",
      isIp ? "Raw IP address hides domain identity." : (weirdChars ? "Possible digit/homoglyph substitution lookalike domain." : (host.includes("xn--") ? "Punycode (xn--) internationalized domain detected." : "")));
    if (tld) {
      addSeg("." + tld, "TLD", "seg-tld", suspiciousTlds.has(tld) ? `Abused/low-reputation top-level domain (.${tld}).` : "");
    }
    if (parsed.port) {
      const nonStdPort = parsed.port !== "80" && parsed.port !== "443";
      addSeg(":" + parsed.port, "Port", "seg-port", nonStdPort ? `Non-standard port :${parsed.port} specified — verify this service is legitimate before entering credentials.` : "");
    }
    if (parsed.pathname && parsed.pathname !== "/") {
      const credPath = /login|signin|verify|otp|kyc|password|oauth|reset|wallet|refund/i.test(parsed.pathname);
      addSeg(parsed.pathname, "Path", "seg-path", credPath ? "Path contains credential/KYC/payment lure keywords." : "");
    }
    if (parsed.search) {
      const hasRedirect = /[?&](?:redirect|url|next|goto|target|dest)=/i.test(parsed.search);
      addSeg(parsed.search, "Query", "seg-query", hasRedirect ? "Query string carries an embedded redirect parameter (NOT followed)." : "");
    }

    wrap.appendChild(bar);
    if (notes.length) {
      const ul = el("ul", "action-list");
      notes.forEach((n) => {
        const li = el("li");
        li.appendChild(el("span", "action-bullet", "!"));
        li.appendChild(el("span", "", n));
        ul.appendChild(li);
      });
      wrap.appendChild(ul);
    } else {
      wrap.appendChild(el("div", "optional", "No structural anomalies flagged by static anatomy breakdown — unknown domains remain unverified offline."));
    }
    return wrap;
  }

  // -------------------------------------------------------------------------
  // 4. THREAT INVESTIGATION CENTER & ATTACK TIMELINE
  // -------------------------------------------------------------------------
  function renderInvestigationCenter() {
    const slot = $("investigation-content");
    if (!slot) return;
    slot.replaceChildren();

    if (!lastScan) {
      const empty = el("article", "card");
      empty.appendChild(el("h2", "", "No Active Scan Loaded"));
      empty.appendChild(el("p", "card-subtitle", "Run any scan (Email, SMS, URL, QR, Screenshot, Call, UPI, Domain) or click a recent history record below to investigate full evidence and the executed Attack Timeline."));
      const btn = el("button", "btn btn-primary btn-sm mt-10", "Go to URL Scanner");
      btn.type = "button";
      btn.addEventListener("click", () => ctx && ctx.switchView("url"));
      empty.appendChild(btn);
      slot.appendChild(empty);
      return;
    }

    const r = lastScan;
    const summaryGrid = el("div", "ml-metrics-grid mb-18");
    [
      ["Analysis ID", r.analysis_id != null ? "#" + r.analysis_id : "In-Memory"],
      ["Submission Type", (r.analysis_type || "-").toUpperCase()],
      ["Risk Score", `${r.risk_score ?? 0} / 100 (${r.severity_tier || r.risk_level || "-"})`],
      ["Detection Method", r.detection_method || "hybrid_ml_nlp_rules"],
      ["Data Source", r.analysis_source === "live_api" ? "Live External API" : "Local / Offline"],
      ["Timestamp (UTC)", (r.analyzed_at || r.created_at || "-").replace("T", " ").slice(0, 19)],
    ].forEach(([lbl, val]) => {
      const c = el("div", "metric-mini-card");
      c.appendChild(el("span", "metric-mini-label", lbl));
      c.appendChild(el("span", "metric-mini-val mono-code", val));
      summaryGrid.appendChild(c);
    });
    slot.appendChild(summaryGrid);

    // Attack Timeline — ONLY stages supported by actual processing fields
    const tlCard = el("article", "card mb-18");
    tlCard.appendChild(el("h2", "", "Attack & Processing Timeline (Executed Stages Only)"));
    tlCard.appendChild(el("p", "card-subtitle", "Reflects strictly the analysis stages completed for this submission."));
    const ol = el("ol", "attack-timeline mt-10");
    const addStep = (title, desc, sev) => {
      const li = el("li", "timeline-step " + (sev ? "sev-" + sev : ""));
      li.appendChild(el("strong", "", title));
      li.appendChild(el("span", "", desc));
      ol.appendChild(li);
    };
    addStep("Input Received & Validated", `Channel '${(r.analysis_type || "").toUpperCase()}' sanitized without opening links or executing payloads.`, "low");
    if (r.ocr_details) {
      addStep("Local OCR Text Extraction", `Engine '${r.ocr_details.ocr_engine}' extracted ${r.ocr_details.char_count} char(s)` + (r.ocr_details.embedded_qr_detected ? " + embedded QR decoded." : "."), "low");
    }
    const kwCount = (r.highlights?.highlighted_keywords || []).length;
    if (r.highlights) {
      addStep("Suspicious Language & Keywords Checked", kwCount > 0 ? `${kwCount} suspicious phrase(s) flagged.` : "No high-risk keyword patterns triggered.", kwCount > 0 ? "high" : "low");
    }
    const urlCount = (r.urls_analyzed || []).length;
    if (urlCount > 0 || r.analysis_type === "url" || r.analysis_type === "domain") {
      addStep("URLs Extracted & Domain Analysis Performed", `${urlCount} URL(s) inspected strictly offline (zero HTTP/DNS calls).`, urlCount > 0 && r.urls_analyzed.some((u) => u.risk_score >= 31) ? "high" : "low");
    }
    if (r.ml_available) {
      addStep("ML Model Evaluation", `Calibrated classifier predicted '${r.prediction}' (${r.model_confidence ?? "N/A"}% confidence).`, r.prediction === "Phishing / Scam" ? "high" : "low");
    }
    addStep("Risk Calculation", `Deduplicated score computed: ${r.risk_score}/100 (${r.severity_tier || r.risk_level}).`, r.risk_score >= 61 ? "high" : "low");
    addStep("Final Security Recommendation", (r.recommendations || [])[0] || "Review guidance before interacting with the source.", r.risk_score >= 61 ? "high" : "low");
    tlCard.appendChild(ol);
    slot.appendChild(tlCard);

    // Interactive Expandable Evidence Panels
    const makeDetails = (title, openDefault, buildFn) => {
      const det = el("details", "evidence-accordion");
      if (openDefault) det.open = true;
      det.appendChild(el("summary", "", title));
      const body = el("div", "evidence-accordion-body");
      buildFn(body);
      det.appendChild(body);
      return det;
    };

    slot.appendChild(makeDetails(`AI Explanation & Triggered Indicators (${(r.reasons || []).length})`, true, (b) => {
      b.appendChild(el("p", "", r.summary || "-"));
      (r.reasons || []).forEach((rs) => {
        b.appendChild(el("div", "spec-item mt-10", `[${rs.category}] ${rs.title} — ${rs.description || ""}`));
      });
    }));

    slot.appendChild(makeDetails(`Suspicious Keywords (${kwCount})`, false, (b) => {
      const list = r.highlights?.highlighted_keywords || [];
      b.appendChild(el("p", "", list.length ? list.map((k) => `${k.keyword} (${k.count})`).join(", ") : "None flagged."));
    }));

    slot.appendChild(makeDetails(`Extracted URLs & Domain Anatomy (${urlCount})`, urlCount > 0, (b) => {
      if (!urlCount) {
        b.appendChild(el("p", "", "No URLs present in this submission."));
        return;
      }
      r.urls_analyzed.forEach((u) => {
        b.appendChild(el("div", "mono-code mt-10", u.defanged_url || u.url || "-"));
        b.appendChild(buildUrlAnatomyNode(u.url || (u.defanged_url || "").replace(/^hxxp/i, "http").replace(/\[\.\]/g, ".")));
      });
    }));

    slot.appendChild(makeDetails(`Safety Recommendations (${(r.recommendations || []).length})`, false, (b) => {
      (r.recommendations || []).forEach((rec) => b.appendChild(el("div", "spec-item mt-10", "• " + rec)));
    }));
  }

  // -------------------------------------------------------------------------
  // 5. DIGITAL SAFETY CENTER + PERSONAL SECURITY CHECKLIST
  // -------------------------------------------------------------------------
  const SAFETY_CHECKLIST = [
    ["chk_mfa", "Turn on Multi-Factor Authentication (MFA / Passkeys) on email and banking apps."],
    ["chk_unique_pw", "Use unique strong passwords (12+ chars) managed by a reputable password manager."],
    ["chk_otp", "Never share OTPs, verification codes, or approve unexpected MFA push prompts."],
    ["chk_upi_pin", "Remember: entering a UPI PIN is ONLY for sending money, never for receiving refunds."],
    ["chk_url_check", "Check the registered main domain before signing in — ignore misleading subdomains."],
    ["chk_qr_inspect", "Inspect QR destination URLs carefully before opening unfamiliar stickers or messages."],
    ["chk_updates", "Keep phone OS, browser, and antivirus/Microsoft Defender updated automatically."],
    ["chk_report", "Know official reporting channels (IT security team, bank helpline, cybercrime.gov.in / 1930)."],
  ];

  function renderSafetyChecklist() {
    const box = $("safety-checklist-box");
    if (!box) return;
    let saved = {};
    try { saved = JSON.parse(readStore("safelink_safety_checklist", "{}")); } catch (_) { saved = {}; }
    box.replaceChildren();
    const updateProgress = () => {
      const done = SAFETY_CHECKLIST.filter(([id]) => Boolean(saved[id])).length;
      const pct = Math.round((done / SAFETY_CHECKLIST.length) * 100);
      if ($("safety-progress-fill")) $("safety-progress-fill").style.width = pct + "%";
      if ($("safety-progress-text")) $("safety-progress-text").textContent = `${done} / ${SAFETY_CHECKLIST.length} self-reported items checked (${pct}%) — self-reported only; does not verify actual device/account protection.`;
    };
    SAFETY_CHECKLIST.forEach(([id, label]) => {
      const row = el("label", "checklist-item");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = Boolean(saved[id]);
      cb.addEventListener("change", () => {
        saved[id] = cb.checked;
        writeStore("safelink_safety_checklist", JSON.stringify(saved));
        updateProgress();
      });
      row.appendChild(cb);
      row.appendChild(el("span", "", label));
      box.appendChild(row);
    });
    updateProgress();
  }

  // -------------------------------------------------------------------------
  // 6. PHISHING AWARENESS TRAINING (FICTIONAL EXAMPLES ONLY)
  // -------------------------------------------------------------------------
  const QUIZ_QUESTIONS = [
    {
      cat: "Email",
      badge: "Phish Hunter",
      prompt: "Fictional Email from 'IT Support <alert@micros0ft-verify-reset.xyz>': 'URGENT: Account blocked in 2 hours. Confirm password now.' What is this?",
      options: ["Legitimate Microsoft alert", "Phishing email impersonating Microsoft"],
      answer: 1,
      explain: "Red flags: misspelled lookalike domain (micros0ft-verify-reset.xyz with digit 0), extreme 2-hour urgency, and direct password demand.",
    },
    {
      cat: "URL",
      badge: "URL Spotter",
      prompt: "Which domain actually owns 'http://login.microsoftonline.com.verify-user.click/auth'?",
      options: ["microsoftonline.com", "verify-user.click"],
      answer: 1,
      explain: "Always read from right to left before the first '/': 'verify-user.click' is the registered domain; 'login.microsoftonline.com' is only a misleading subdomain!",
    },
    {
      cat: "UPI",
      badge: "UPI Defender",
      prompt: "A fictional buyer sends a QR code saying: 'Scan this and enter your UPI PIN to receive Rs 5,000 refund.' What should you do?",
      options: ["Enter UPI PIN to claim money", "Decline immediately — UPI PIN is only for sending money"],
      answer: 1,
      explain: "You NEVER need to enter a UPI PIN or OTP to receive cashback, refunds, or payments.",
    },
    {
      cat: "QR",
      badge: "OTP Guardian",
      prompt: "You see an unfamiliar QR sticker pasted loosely over a parking meter QR code. What is the safest action?",
      options: ["Scan and enter card details directly", "Inspect carefully and use official app / typed website instead"],
      answer: 1,
      explain: "Attackers paste fake QR stickers ('quishing') to hijack payments. Always check for tampering and preview decoded URLs first.",
    },
    {
      cat: "SMS",
      badge: "Grand Sentinel",
      prompt: "Fictional SMS: 'Your code is 492018. Do NOT share this OTP with anyone, including bank staff.' How should you treat it?",
      options: ["Legitimate safety warning (unless you did not request it)", "Confirmed OTP scam message"],
      answer: 0,
      explain: "Banks legitimately send one-time codes warning you NOT to share them. Only treat it as suspicious if someone asks you to read it aloud — or change passwords if unexpected.",
    },
  ];

  function loadQuizState() {
    try {
      const s = JSON.parse(readStore("safelink_quiz_state", "{}"));
      quizScore = Number(s.score) || 0;
      quizBadges = Array.isArray(s.badges) ? s.badges : [];
    } catch (_) {
      quizScore = 0; quizBadges = [];
    }
  }
  function saveQuizState() {
    writeStore("safelink_quiz_state", JSON.stringify({ score: quizScore, badges: quizBadges }));
  }

  function renderQuiz() {
    const box = $("quiz-stage");
    const badgesBox = $("quiz-badges");
    if (!box) return;
    if (badgesBox) {
      badgesBox.replaceChildren();
      ["Phish Hunter", "URL Spotter", "UPI Defender", "OTP Guardian", "Grand Sentinel"].forEach((b) => {
        const unlocked = quizBadges.includes(b);
        badgesBox.appendChild(el("span", "ach-badge" + (unlocked ? " unlocked" : ""), (unlocked ? "Unlocked: " : "Locked: ") + b));
      });
    }
    if ($("quiz-score-label")) $("quiz-score-label").textContent = `Best Score: ${quizScore} / ${QUIZ_QUESTIONS.length}`;

    box.replaceChildren();
    if (quizIndex >= QUIZ_QUESTIONS.length) {
      box.appendChild(el("h3", "", `Training Complete — ${quizScore} / ${QUIZ_QUESTIONS.length} Correct`));
      box.appendChild(el("p", "card-subtitle", "All examples above are fictional training scenarios designed for awareness practice."));
      const resetBtn = el("button", "btn btn-primary btn-sm mt-10", "Restart Challenges");
      resetBtn.type = "button";
      resetBtn.addEventListener("click", () => { quizIndex = 0; quizAnswered = false; renderQuiz(); });
      box.appendChild(resetBtn);
      return;
    }

    const q = QUIZ_QUESTIONS[quizIndex];
    box.appendChild(el("span", "badge badge-info", `Challenge ${quizIndex + 1} of ${QUIZ_QUESTIONS.length} • ${q.cat}`));
    box.appendChild(el("h3", "mt-10", q.prompt));

    const opts = el("div", "quiz-options");
    const expBox = el("div", "disclaimer-box mt-10");
    expBox.hidden = true;
    const nextBtn = el("button", "btn btn-primary btn-sm mt-10", quizIndex === QUIZ_QUESTIONS.length - 1 ? "Finish Training" : "Next Challenge →");
    nextBtn.type = "button";
    nextBtn.hidden = true;
    nextBtn.addEventListener("click", () => { quizIndex += 1; quizAnswered = false; renderQuiz(); });

    q.options.forEach((optText, idx) => {
      const b = el("button", "quiz-option-btn", optText);
      b.type = "button";
      b.addEventListener("click", () => {
        if (quizAnswered) return;
        quizAnswered = true;
        const ok = idx === q.answer;
        b.classList.add(ok ? "correct" : "wrong");
        if (ok) {
          if (!quizBadges.includes(q.badge)) quizBadges.push(q.badge);
          quizScore = Math.max(quizScore, Math.min(QUIZ_QUESTIONS.length, quizBadges.length));
          saveQuizState();
          if (badgesBox) {
            badgesBox.replaceChildren();
            ["Phish Hunter", "URL Spotter", "UPI Defender", "OTP Guardian", "Grand Sentinel"].forEach((bName) => {
              const unlocked = quizBadges.includes(bName);
              badgesBox.appendChild(el("span", "ach-badge" + (unlocked ? " unlocked" : ""), (unlocked ? "Unlocked: " : "Locked: ") + bName));
            });
          }
        }
        expBox.textContent = (ok ? "Correct! " : "Not quite. ") + q.explain;
        expBox.hidden = false;
        nextBtn.hidden = false;
        Array.from(opts.children).forEach((child, cIdx) => {
          child.disabled = true;
          if (cIdx === q.answer) child.classList.add("correct");
        });
        if ($("quiz-score-label")) $("quiz-score-label").textContent = `Best Score: ${quizScore} / ${QUIZ_QUESTIONS.length}`;
      });
      opts.appendChild(b);
    });
    box.appendChild(opts);
    box.appendChild(expBox);
    box.appendChild(nextBtn);
  }

  // -------------------------------------------------------------------------
  // 7. SAFELINK AI ASSISTANT (TRANSPARENT LOCAL RULE-BASED ENGINE, EN/HI/TE)
  // -------------------------------------------------------------------------
  function generateAssistantReply(msg) {
    const q = msg.toLowerCase();
    const lang = getLang();
    const wrapPrefix = {
      en: "[Local Rule-Based Guidance]\n",
      hi: "[स्थानीय नियम-आधारित मार्गदर्शन]\n",
      te: "[స్థానిక నియమ ఆధారిత మార్గదర్శకం]\n",
    }[lang] || "[Local Rule-Based Guidance]\n";

    if (/last|latest|score|result|पिछल|अंतिम|స్కోర్|ఫలితం/.test(q) && lastScan) {
      const tier = lastScan.severity_tier || lastScan.risk_level;
      const tip = (lastScan.recommendations || [])[0] || "";
      if (lang === "hi") return wrapPrefix + `अंतिम स्कैन (${(lastScan.analysis_type || "").toUpperCase()}): जोखिम स्कोर ${lastScan.risk_score}/100 (${tier})। अनुमान: ${lastScan.prediction}। सलाह: ${tip || "सावधान रहें।"}`;
      if (lang === "te") return wrapPrefix + `చివరి స్కాన్ (${(lastScan.analysis_type || "").toUpperCase()}): రిస్క్ స్కోర్ ${lastScan.risk_score}/100 (${tier}). అంచనా: ${lastScan.prediction}. సూచన: ${tip || "జాగ్రత్తగా ఉండండి."}`;
      return wrapPrefix + `Latest scan (${(lastScan.analysis_type || "").toUpperCase()}): Risk Score ${lastScan.risk_score}/100 (${tier}). Prediction: ${lastScan.prediction}. Top advice: ${tip || "Stay cautious."}`;
    }
    if (/otp|pin|password|ओटीपी|पिन|ఓటీపీ|పిన్/.test(q)) {
      if (lang === "hi") return wrapPrefix + "बैंक, पुलिस या UPI रिफंड के लिए कभी भी OTP, पासवर्ड या UPI PIN साझा न करें। PIN केवल पैसे भेजने के लिए होता है, प्राप्त करने के लिए नहीं।";
      if (lang === "te") return wrapPrefix + "బ్యాంక్, పోలీసు లేదా UPI రీఫండ్ కోసం ఎప్పుడూ OTP, పాస్‌వర్డ్ లేదా UPI PIN పంచుకోవద్దు. PIN డబ్బు పంపడానికి మాత్రమే.";
      return wrapPrefix + "Never share OTPs, passwords, or UPI PINs. Receiving money or refunds NEVER requires entering a UPI PIN or approving a collect request.";
    }
    if (/upi|refund|qr|यूपीआई|रिफंड|యూపీఐ|రీఫండ్/.test(q)) {
      if (lang === "hi") return wrapPrefix + "नकली रिफंड/कैशबैक QR से सावधान रहें। अज्ञात QR को सीधे न खोलें और UPI PIN न डालें। धोखाधड़ी पर 1930 या cybercrime.gov.in पर रिपोर्ट करें।";
      if (lang === "te") return wrapPrefix + "నకిలీ రీఫండ్/క్యాష్‌బ్యాక్ QR పట్ల జాగ్రత్త వహించండి. తెలియని QR తెరవకండి మరియు UPI PIN నమోదు చేయవద్దు. మోసం జరిగితే 1930 లేదా cybercrime.gov.in కు నివేదించండి.";
      return wrapPrefix + "Be alert for fake refund/cashback QR codes and collect-request traps. Always inspect decoded URLs/VPAs first, and never install AnyDesk or TeamViewer for 'refund support'.";
    }
    if (/keyword|urgent|block|kyc|शब्द|కీవర్డ్/.test(q)) {
      if (lang === "hi") return wrapPrefix + "घोटालेबाज़ तात्कालिकता (URGENT, ACCOUNT BLOCKED, KYC UPDATE) के साथ OTP/पासवर्ड या नकली लिंक जोड़ते हैं। SafeLink केवल एक शब्द से संदेश को फ़िशिंग नहीं मानता।";
      if (lang === "te") return wrapPrefix + "మోసగాళ్లు అత్యవసర ఒత్తిడి (URGENT, ACCOUNT BLOCKED, KYC UPDATE) తో OTP/పాస్‌వర్డ్ లేదా నకిలీ లింక్‌లను కలుపుతారు. SafeLink ఒక్క పదంతోనే ఫిషింగ్ అని గుర్తించదు.";
      return wrapPrefix + "Scammers combine urgency words (URGENT, ACCOUNT BLOCKED, KYC UPDATE) with credential requests (OTP, PASSWORD) or shortened/lookalike links. SafeLink never flags a message from one isolated keyword alone.";
    }
    if (/risk|0-100|30|60|low|medium|high|जोखिम|ప్రమాదం/.test(q)) {
      if (lang === "hi") return wrapPrefix + "जोखिम स्कोर (0–100): 0–30 कम (सुरक्षित/असत्यापित), 31–60 मध्यम (संदिग्ध), 61–84 उच्च जोखिम, 85–100 गंभीर जोखिम। मॉडल कॉन्फिडेंस सुरक्षा की गारंटी नहीं है।";
      if (lang === "te") return wrapPrefix + "రిస్క్ స్కోర్ (0–100): 0–30 తక్కువ (సురక్షితం/ధృవీకరించబడనిది), 31–60 మధ్యస్థం (అనుమానాస్పదం), 61–84 అధిక ప్రమాదం, 85–100 తీవ్రమైన ప్రమాదం. మోడల్ కాన్ఫిడెన్స్ భద్రతా హామీ కాదు.";
      return wrapPrefix + "Risk Score (0–100): 0–30 Low (Safe allowlist / Unverified unknown), 31–60 Medium (Suspicious), 61–84 High Risk, 85–100 Critical Risk. Model confidence is calibrated probability for the predicted class — not a security guarantee.";
    }
    if (/domain|url|link|short|डोमेन|లింక్/.test(q)) {
      if (lang === "hi") return wrapPrefix + "URL को पहले '/' से ठीक पहले दाएं-से-बाएं पढ़ें। नकली अंकों (micros0ft), संदिग्ध TLD (.xyz, .top), IP होस्ट, शॉर्टनर (bit.ly) और गैर-मानक पोर्ट से सावधान रहें।";
      if (lang === "te") return wrapPrefix + "URL ను మొదటి '/' ముందు కుడి నుండి ఎడమకు చదవండి. నకిలీ అంకెలు (micros0ft), అనుమానాస్పద TLD (.xyz, .top), IP హోస్ట్, షార్టనర్లు (bit.ly) మరియు అసాధారణ పోర్ట్‌లను గమనించండి.";
      return wrapPrefix + "Inspect URLs right-to-left before the first '/'. Watch for lookalike digits (micros0ft), abused TLDs (.xyz, .top, .click), IP hosts, shorteners (bit.ly), non-standard ports, and redirect query parameters. SafeLink inspects URLs purely offline.";
    }
    if (/spf|dkim|dmarc|header/.test(q)) {
      if (lang === "hi") return wrapPrefix + "SPF, DKIM और DMARC जांचते हैं कि मेल सर्वर डोमेन के लिए अधिकृत है या नहीं। हेडर अनुपस्थित होने पर SafeLink कभी उन्हें सत्यापित नहीं बताता।";
      if (lang === "te") return wrapPrefix + "SPF, DKIM మరియు DMARC మెయిల్ సర్వర్ డొమైన్ తరఫున పంపడానికి అధికారం కలిగి ఉందో లేదో తనిఖీ చేస్తాయి. హెడర్లు లేనప్పుడు SafeLink వాటిని ధృవీకరించినట్లు చెప్పదు.";
      return wrapPrefix + "SPF, DKIM, and DMARC verify whether a mail server was authorized to send for a domain. SafeLink parses raw headers offline and NEVER claims checks passed when headers are missing.";
    }
    if (lang === "hi") return wrapPrefix + "आप मुझसे फ़िशिंग जोखिम, OTP/UPI सुरक्षा, संदिग्ध शब्द, URL जांच या अपने अंतिम स्कैन स्कोर के बारे में पूछ सकते हैं।";
    if (lang === "te") return wrapPrefix + "మీరు నన్ను ఫిషింగ్ ప్రమాదాలు, OTP/UPI భద్రత, అనుమానాస్పద పదాలు, URL తనిఖీ లేదా మీ చివరి స్కాన్ స్కోర్ గురించి అడగవచ్చు.";
    return wrapPrefix + "I can explain phishing risks, suspicious keywords, risk scores (0–100), UPI/QR scams, SPF/DKIM/DMARC, or your latest scan result. Ask me a question or tap a chip below!";
  }

  function appendChat(text, who) {
    const list = $("assistant-messages");
    if (!list) return;
    list.appendChild(el("div", "chat-msg " + who, text));
    list.scrollTop = list.scrollHeight;
  }

  // -------------------------------------------------------------------------
  // 8. CONFIRM DIALOG, ONBOARDING, BOOT LOADER & KEYBOARD ACCESSIBILITY
  // -------------------------------------------------------------------------
  function openConfirm(title, message, onConfirm) {
    confirmCallback = onConfirm;
    if ($("confirm-modal-title")) $("confirm-modal-title").textContent = title;
    if ($("confirm-modal-body")) $("confirm-modal-body").textContent = message;
    if ($("confirm-modal-backdrop")) $("confirm-modal-backdrop").hidden = false;
  }

  function closeAllModals() {
    ["incident-modal-backdrop", "confirm-modal-backdrop", "onboarding-modal-backdrop"].forEach((id) => {
      if ($(id)) $(id).hidden = true;
    });
    if ($("ai-assistant-panel")) $("ai-assistant-panel").hidden = true;
  }

  function initBindings() {
    // Boot loader fade-out immediately on load
    const loader = $("boot-loader");
    if (loader) {
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      window.setTimeout(() => loader.classList.add("done"), reduced ? 0 : 280);
    }

    // Threat map controls
    $("map-cat-filter")?.addEventListener("change", (e) => { mapFilter = e.target.value; renderThreatMap(); });
    $("map-region-filter")?.addEventListener("change", (e) => { mapRegion = e.target.value; renderThreatMap(); });
    $("map-timeline-slider")?.addEventListener("input", (e) => { mapHour = parseInt(e.target.value, 10) || 12; renderThreatMap(); });
    $("map-play-btn")?.addEventListener("click", () => {
      mapPlaying = !mapPlaying;
      if ($("map-play-btn")) $("map-play-btn").textContent = mapPlaying ? "Pause Timeline" : "Play Timeline";
    });
    if (!mapTimer) {
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced) {
        mapPlaying = false;
        if ($("map-play-btn")) $("map-play-btn").textContent = "Play Timeline";
      }
      mapTimer = window.setInterval(() => {
        if (!mapPlaying) return;
        const view = $("view-threat-map");
        if (!view || !view.classList.contains("active")) return;
        mapHour = mapHour >= 12 ? 2 : mapHour + 1;
        if ($("map-timeline-slider")) $("map-timeline-slider").value = String(mapHour);
        renderThreatMap();
      }, 2200);
    }

    // Standalone URL Anatomy tool inside Investigation Center
    $("inv-anatomy-btn")?.addEventListener("click", () => {
      const u = ($("inv-anatomy-input")?.value || "").trim();
      const out = $("inv-anatomy-output");
      if (out) out.replaceChildren(buildUrlAnatomyNode(u));
    });

    // Assistant controls
    const panel = $("ai-assistant-panel");
    $("ai-assistant-fab")?.addEventListener("click", () => {
      if (!panel) return;
      panel.hidden = !panel.hidden;
      if (!panel.hidden && $("assistant-messages") && $("assistant-messages").children.length === 0) {
        appendChat(generateAssistantReply("help"), "bot");
      }
      if (!panel.hidden) $("assistant-input")?.focus();
    });
    $("assistant-close-btn")?.addEventListener("click", () => { if (panel) panel.hidden = true; });
    $("assistant-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = $("assistant-input");
      const text = (inp?.value || "").trim();
      if (!text) return;
      appendChat(text, "user");
      if (inp) inp.value = "";
      appendChat(generateAssistantReply(text), "bot");
    });
    document.querySelectorAll("[data-ask-chip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const q = btn.dataset.askChip || "";
        if (q) { appendChat(q, "user"); appendChat(generateAssistantReply(q), "bot"); }
      });
    });

    // Confirm modal
    const closeConfirm = () => { confirmCallback = null; if ($("confirm-modal-backdrop")) $("confirm-modal-backdrop").hidden = true; };
    $("confirm-cancel-btn")?.addEventListener("click", closeConfirm);
    $("confirm-ok-btn")?.addEventListener("click", () => {
      const cb = confirmCallback;
      closeConfirm();
      if (typeof cb === "function") cb();
    });

    // Onboarding modal
    const closeOnb = () => {
      writeStore("safelink_onboarding_done", "1");
      if ($("onboarding-modal-backdrop")) $("onboarding-modal-backdrop").hidden = true;
    };
    $("onboarding-close-btn")?.addEventListener("click", closeOnb);
    $("onboarding-skip-btn")?.addEventListener("click", closeOnb);
    $("onboarding-start-btn")?.addEventListener("click", () => {
      closeOnb();
      ctx && ctx.switchView("url");
    });
    $("open-onboarding-btn")?.addEventListener("click", () => {
      if ($("onboarding-modal-backdrop")) $("onboarding-modal-backdrop").hidden = false;
    });
    if (readStore("safelink_onboarding_done", "0") !== "1" && $("onboarding-modal-backdrop")) {
      window.setTimeout(() => { $("onboarding-modal-backdrop").hidden = false; }, 500);
    }

    // Keyboard Escape closes overlays
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAllModals();
    });
  }

  window.SafeLinkNext = {
    init(context) {
      ctx = context;
      loadQuizState();
      initBindings();
      renderSafetyChecklist();
      renderQuiz();
      renderThreatMap();
      renderInvestigationCenter();
    },
    onViewChange(viewName) {
      if (viewName === "threat-map") renderThreatMap();
      if (viewName === "investigation") renderInvestigationCenter();
      if (viewName === "safety-center") renderSafetyChecklist();
      if (viewName === "training") renderQuiz();
    },
    onLangChange() {
      const list = $("assistant-messages");
      if (list && list.children.length === 1) {
        list.replaceChildren();
        appendChat(generateAssistantReply("help"), "bot");
      }
    },
    attachAiBrainCanvas,
    buildUrlAnatomyNode,
    recordResult(result) {
      lastScan = result;
    },
    buildInvestigateButton(result) {
      const b = el("button", "btn btn-ghost btn-sm", "Investigate & Timeline");
      b.type = "button";
      b.addEventListener("click", () => {
        lastScan = result;
        if (ctx && ctx.switchView) ctx.switchView("investigation");
      });
      return b;
    },
    openConfirm,
  };
})();

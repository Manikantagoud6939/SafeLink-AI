/**
 * SafeLink AI 3.0 — Enterprise SOC Modules Controller
 * Security: 100% XSS-safe DOM APIs (zero unsafe HTML sinks or dynamic script execution).
 * Connects strictly to real SafeLink FastAPI v3 endpoints; never fabricates telemetry.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SAFETY_CHECKLIST_IDS = [
    "chk_mfa", "chk_unique_pw", "chk_otp", "chk_upi_pin",
    "chk_url_check", "chk_qr_inspect", "chk_updates", "chk_report",
  ];
  const QUIZ_TOTAL = 5;
  const SAFETY_LESSONS = [
    ["les_phish", "Spotting Phishing & Lookalike Domains", "Inspect the registered main domain right-to-left before the first slash; ignore urgent threats."],
    ["les_otp", "Protecting OTPs & MFA Prompts", "Banks and IT teams never ask for OTPs, passwords, or blind MFA push approvals."],
    ["les_upi", "UPI Collect & Refund Scam Defense", "Entering a UPI PIN only debits money — never scan QR codes or enter PIN to receive refunds."],
    ["les_headers", "Understanding SPF, DKIM & DMARC", "Authentication-Results headers help spot spoofed senders; missing headers mean unverified."],
    ["les_qr", "QR Code & Screenshot Hygiene", "Always preview decoded QR destinations before visiting; treat unsolicited screenshots skeptically."],
  ];

  const IR_PLAYBOOKS = {
    email: {
      title: "Suspicious Email Received",
      steps: [
        ["ir_em_1", "Do NOT click links, open attachments, or reply to the sender."],
        ["ir_em_2", "Inspect raw email headers in Email Authentication (SPF/DKIM/DMARC) or verify via SafeLink Email Scanner."],
        ["ir_em_3", "Confirm with the supposed sender independently using an official phone number or directory — never the reply address."],
        ["ir_em_4", "Report the message to your IT/security team using your mail provider's official Report Phishing button."],
        ["ir_em_5", "Save an anonymized summary (no raw private body needed) to Digital Evidence Locker or draft an Incident Report."],
      ],
    },
    link: {
      title: "Suspicious Link Clicked",
      steps: [
        ["ir_lk_1", "Close the browser tab immediately and do NOT enter usernames, passwords, OTPs, or card numbers."],
        ["ir_lk_2", "If a file started downloading, do NOT open it — delete it immediately and run Microsoft Defender or antivirus."],
        ["ir_lk_3", "Inspect the defanged URL offline in SafeLink URL Scanner / Brand Protection to record risk indicators."],
        ["ir_lk_4", "Clear browser site data for that tab if you suspect session abuse, and keep OS/browser patches current."],
        ["ir_lk_5", "If you entered any credential on that page, switch to the 'OTP or Password Shared' playbook right away."],
      ],
    },
    creds: {
      title: "OTP or Password Shared",
      steps: [
        ["ir_cr_1", "Immediately change the affected password from a trusted device using a unique strong password (12+ chars)."],
        ["ir_cr_2", "Turn on Multi-Factor Authentication (MFA / Passkeys) and revoke unknown active sessions/devices."],
        ["ir_cr_3", "If the same password was reused on other accounts (email, banking, cloud), change those accounts too."],
        ["ir_cr_4", "Contact your bank or official service provider through their verified website or printed card hotline if financial access was exposed."],
        ["ir_cr_5", "Alert your organization's IT security team immediately if a work or Microsoft 365 account was involved."],
      ],
    },
    upi: {
      title: "UPI Payment Scam",
      steps: [
        ["ir_up_1", "Stop all communication with the scammer immediately — do NOT approve any further collect requests or share OTP/UPI PIN."],
        ["ir_up_2", "Contact your bank or UPI app support ONLY through official in-app help or the verified helpline on your bank card/website to dispute/freeze."],
        ["ir_up_3", "In India, report financial cyber fraud immediately via national helpline 1930 or the official portal cybercrime.gov.in (SafeLink does NOT submit automatically)."],
        ["ir_up_4", "Preserve transaction UTR/reference numbers, screenshots, and defanged handles safely outside public chats."],
        ["ir_up_5", "Reset your UPI PIN and banking password from your official bank app if credentials or screen-share apps were exposed."],
      ],
    },
    account: {
      title: "Suspected Account Compromise",
      steps: [
        ["ir_ac_1", "Disconnect suspicious remote-access apps (if installed under caller pressure) and run a full antivirus/Defender scan."],
        ["ir_ac_2", "Use a clean device to reset passwords, check recovery email/phone numbers, and sign out all active sessions."],
        ["ir_ac_3", "Review mail forwarding rules, inbox filters, and recent third-party app/OAuth permissions (common persistence vectors)."],
        ["ir_ac_4", "Enable hardware/authenticator MFA and generate backup recovery codes stored offline."],
        ["ir_ac_5", "Notify IT security / bank support via official verified channels and generate a SafeLink Incident PDF for records."],
      ],
    },
  };

  let ctx = null;
  let lastScan = null;
  let activeIrTab = "email";
  let alertFilter = "all";
  let systemAlerts = [];
  let deferredInstallPrompt = null;
  let lastGraphData = null;

  function $(id) { return document.getElementById(id); }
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
  function readJsonStore(k, fallback) {
    try { return JSON.parse(readStore(k, "")) || fallback; } catch (_) { return fallback; }
  }
  function toast(msg, type) {
    if (ctx && ctx.showToast) ctx.showToast(msg, type);
  }
  function api(url, opts) {
    return ctx ? ctx.apiRequest(url, opts) : fetch(url, opts).then((r) => r.json());
  }

  // -------------------------------------------------------------------------
  // PART 1: SOC COMMAND CENTER (Real Heatmap + Widget Customization)
  // -------------------------------------------------------------------------
  function applySocCustomization() {
    const prefs = readJsonStore("safelink_soc_prefs", {
      showRadar: true,
      showHeatmap: true,
      showCharts: true,
      showAlerts: true,
    });
    const map = [
      ["soc-opt-radar", "showRadar", ".hero-visual"],
      ["soc-opt-heatmap", "showHeatmap", "#soc-heatmap-card"],
      ["soc-opt-charts", "showCharts", "#soc-charts-primary"],
      ["soc-opt-alerts", "showAlerts", "#soc-alerts-row"],
    ];
    map.forEach(([chkId, key, sel]) => {
      const chk = $(chkId);
      const target = document.querySelector(sel);
      const enabled = prefs[key] !== false;
      if (chk) chk.checked = enabled;
      if (target) target.hidden = !enabled;
    });
  }

  async function loadSocHeatmap() {
    const container = $("soc-heatmap-body");
    if (!container) return;
    try {
      const days = parseInt($("soc-heatmap-days")?.value || "7", 10) || 7;
      const data = await api(`/api/dashboard/heatmap?days=${days}`);
      container.replaceChildren();
      if (!data.cells || data.cells.length === 0) {
        container.appendChild(el("p", "card-subtitle", "No scans recorded in this window yet. Run a scan to populate the real-data threat heatmap."));
        return;
      }
      const lookup = {};
      let maxVal = 1;
      data.cells.forEach((c) => {
        lookup[`${c.channel}::${c.date}`] = c;
        if (c.total > maxVal) maxVal = c.total;
      });
      const table = el("table", "soc-heatmap-table");
      const thead = el("thead");
      const hrow = el("tr");
      hrow.appendChild(el("th", "row-head", "Channel"));
      data.dates.forEach((d) => hrow.appendChild(el("th", "", d.slice(5))));
      thead.appendChild(hrow);
      table.appendChild(thead);

      const tbody = el("tbody");
      data.channels.forEach((ch) => {
        const tr = el("tr");
        tr.appendChild(el("th", "row-head", ch));
        data.dates.forEach((d) => {
          const cell = lookup[`${ch}::${d}`];
          const total = cell ? cell.total : 0;
          const high = cell ? cell.high_risk : 0;
          const lvl = total === 0 ? 0 : Math.min(4, Math.ceil((total / maxVal) * 4));
          const td = el("td", `hm-cell hm-lvl-${lvl}`, total > 0 ? `${total}` : "·");
          td.title = `${ch.toUpperCase()} on ${d}: ${total} scans (${high} High Risk)`;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      container.appendChild(table);
    } catch (err) {
      container.replaceChildren(el("p", "card-subtitle text-danger", err.message || "Could not load heatmap."));
    }
  }

  // -------------------------------------------------------------------------
  // PART 2: THREAT RELATIONSHIP GRAPH (Single Investigation Only)
  // -------------------------------------------------------------------------
  const NODE_COLOR = {
    classification: "#FFFFFF",
    sender: "#E5E5E5",
    url: "#FACC15",
    domain: "#F87171",
    brand: "#A3A3A3",
    keyword: "#737373",
    evidence: "#4ADE80",
  };

  function renderGraphInspector(node) {
    const box = $("graph-node-inspector");
    if (!box) return;
    box.replaceChildren();
    if (!node) {
      box.appendChild(el("p", "card-subtitle", "Select any node in the graph to inspect its real evidence."));
      return;
    }
    const ev = node.evidence || {};
    box.appendChild(el("span", "badge badge-info", node.type.toUpperCase()));
    box.appendChild(el("h3", "mt-10", ev.title || node.full_label));
    if (node.full_label && node.full_label !== ev.title) {
      const lbl = el("p", "mono-wrap card-subtitle", node.full_label);
      box.appendChild(lbl);
    }
    Object.keys(ev).forEach((k) => {
      if (k === "title") return;
      const val = Array.isArray(ev[k]) ? ev[k].join(", ") : String(ev[k]);
      const row = el("div", "spec-item");
      row.appendChild(el("strong", "", k.replace(/_/g, " ")));
      row.appendChild(el("span", "", val));
      box.appendChild(row);
    });
  }

  function renderThreatGraph(graphData, summary) {
    lastGraphData = graphData;
    const svg = $("threat-graph-svg");
    const meta = $("threat-graph-meta");
    if (!svg) return;
    svg.replaceChildren();

    const nodes = (graphData && graphData.nodes) || [];
    const edges = (graphData && graphData.edges) || [];
    if (meta) {
      const sTxt = summary ? `Scan: ${summary.analysis_type.toUpperCase()} (${summary.risk_score}/100, ${summary.risk_level}) • ` : "";
      meta.textContent = `${sTxt}${nodes.length} nodes, ${edges.length} edges — single investigation scope (zero cross-scan links fabricated).`;
    }
    if (!nodes.length) {
      renderGraphInspector(null);
      return;
    }

    const W = 740;
    const H = 420;
    const cx = W / 2;
    const cy = H / 2;
    const pos = {};
    const root = nodes[0];
    pos[root.id] = { x: cx, y: cy };

    const others = nodes.slice(1);
    const ring1 = others.filter((n) => ["sender", "url", "brand", "domain"].includes(n.type));
    const ring2 = others.filter((n) => !ring1.includes(n));

    const placeRing = (arr, rx, ry, offsetAngle) => {
      arr.forEach((n, idx) => {
        const ang = offsetAngle + (Math.PI * 2 * idx) / Math.max(arr.length, 1);
        pos[n.id] = { x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry };
      });
    };
    placeRing(ring1, 145, 110, -Math.PI / 2);
    placeRing(ring2, 295, 168, -Math.PI / 2 + 0.3);

    edges.forEach((edge) => {
      const a = pos[edge.source];
      const b = pos[edge.target];
      if (!a || !b) return;
      svg.appendChild(svgEl("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "graph-edge" }));
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2 - 4;
      const lt = svgEl("text", { x: mx, y: my, class: "graph-edge-label" });
      lt.textContent = edge.relation.replace(/_/g, " ");
      svg.appendChild(lt);
    });

    nodes.forEach((n) => {
      const p = pos[n.id] || { x: cx, y: cy };
      const r = n.type === "classification" ? 28 : 17;
      const color = NODE_COLOR[n.type] || "#367bff";
      const g = svgEl("g", {
        class: "graph-node",
        tabindex: "0",
        role: "button",
        "aria-label": `${n.type}: ${n.full_label}`,
      });
      g.appendChild(svgEl("circle", { cx: p.x, cy: p.y, r, fill: color, stroke: "rgba(255,255,255,0.45)", "stroke-width": 1.6 }));
      const txt = svgEl("text", { x: p.x, y: p.y + r + 14, class: "graph-node-text" });
      txt.textContent = n.label.length > 22 ? `${n.label.slice(0, 20)}..` : n.label;
      g.appendChild(txt);
      const select = () => {
        svg.querySelectorAll(".graph-node.selected").forEach((x) => x.classList.remove("selected"));
        g.classList.add("selected");
        renderGraphInspector(n);
      };
      g.addEventListener("click", select);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          select();
        }
      });
      svg.appendChild(g);
    });

    renderGraphInspector(root);
  }

  async function runThreatGraphFromForm() {
    const atype = $("graph-type-select")?.value || "email";
    const sender = ($("graph-sender-input")?.value || "").trim();
    const content = ($("graph-content-input")?.value || "").trim();
    if (!content) {
      toast("Enter an email, SMS, or URL to generate the relationship graph.", "error");
      return;
    }
    try {
      const res = await api("/api/analyze/graph", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ analysis_type: atype, sender, content, language: ctx.getLang() }),
      });
      renderThreatGraph(res.graph, res.scan_summary);
      toast("Threat relationship graph generated from single scan evidence.", "success");
    } catch (err) {
      toast(err.message || "Failed to generate graph.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // PART 3: BRAND PROTECTION
  // -------------------------------------------------------------------------
  async function loadBrandCatalog() {
    const box = $("brand-catalog-list");
    if (!box) return;
    try {
      const data = await api("/api/brands");
      box.replaceChildren();
      (data.brands || []).forEach((b) => {
        const chip = el("div", "v3-card-compact");
        chip.appendChild(el("strong", "", b.name));
        chip.appendChild(el("div", "card-subtitle", `${b.category} • Official: ${b.official_domains.slice(0, 2).join(", ")}`));
        box.appendChild(chip);
      });
    } catch (_) {
      box.replaceChildren(el("p", "card-subtitle", "Brand catalog unavailable."));
    }
  }

  async function runBrandProtection() {
    const target = ($("brand-input")?.value || "").trim();
    const customRaw = ($("brand-custom-input")?.value || "").trim();
    const out = $("brand-result-box");
    if (!target) {
      toast("Enter a domain or URL to check for brand impersonation.", "error");
      return;
    }
    const customBrands = customRaw ? customRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
    try {
      const res = await api("/api/analyze/brand-protection", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, custom_brands: customBrands }),
      });
      out.replaceChildren();
      const head = el("div", "card-header");
      const hLeft = el("div");
      hLeft.appendChild(el("h3", "", res.assessment));
      hLeft.appendChild(el("p", "card-subtitle mono-wrap", `${res.defanged_input} • Registered domain: ${res.registered_domain}`));
      head.appendChild(hLeft);
      const sevClass = res.risk_score >= 61 ? "badge-danger" : (res.risk_score >= 31 ? "badge-warning" : "badge-success");
      head.appendChild(el("span", `badge ${sevClass}`, `Similarity Score: ${res.risk_score}/100`));
      out.appendChild(head);
      out.appendChild(el("p", "mt-10", res.explanation));

      if (res.matches && res.matches.length > 0) {
        const list = el("div", "v3-list mt-10");
        res.matches.forEach((m) => {
          const item = el("div", "spec-item");
          item.appendChild(el("strong", "", `${m.brand_name} (${m.similarity_percent}% similar)`));
          item.appendChild(el("span", "", `Match: ${m.match_type.replace(/_/g, " ")} in ${m.location.replace(/_/g, " ")} • Edit distance: ${m.edit_distance} • Official: ${m.official_domains.join(", ") || "user-configured"}`));
          list.appendChild(item);
        });
        out.appendChild(list);
      }

      if (res.substitutions && res.substitutions.length > 0) {
        const subBox = el("div", "spec-item mt-10");
        subBox.appendChild(el("strong", "", "Character Substitutions Detected"));
        subBox.appendChild(el("span", "", res.substitutions.join("; ")));
        out.appendChild(subBox);
      }
      if (res.homograph && res.homograph.warning) {
        const hBox = el("div", "spec-item mt-10");
        hBox.appendChild(el("strong", "text-warning", "Homograph / Punycode Warning"));
        hBox.appendChild(el("span", "", res.homograph.warning));
        out.appendChild(hBox);
      }
      out.appendChild(el("p", "card-subtitle mt-10", res.disclaimer));
    } catch (err) {
      toast(err.message || "Brand check failed.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // PART 4: INCIDENT RESPONSE CENTER
  // -------------------------------------------------------------------------
  function renderIncidentPlaybook() {
    const body = $("ir-playbook-body");
    if (!body) return;
    document.querySelectorAll(".ir-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.ir === activeIrTab);
    });
    const pb = IR_PLAYBOOKS[activeIrTab] || IR_PLAYBOOKS.email;
    const saved = readJsonStore("safelink_ir_steps", {});
    body.replaceChildren();
    body.appendChild(el("h3", "", pb.title));
    body.appendChild(el("p", "card-subtitle", "Guidance only — SafeLink NEVER automatically contacts banks, police, or external agencies and NEVER initiates payments."));
    const list = el("div", "ir-step-list mt-10");
    pb.steps.forEach(([id, txt]) => {
      const label = el("label", "ir-step-item");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(saved[id]);
      chk.addEventListener("change", () => {
        saved[id] = chk.checked;
        writeStore("safelink_ir_steps", JSON.stringify(saved));
      });
      label.appendChild(chk);
      label.appendChild(el("span", "", txt));
      list.appendChild(label);
    });
    body.appendChild(list);

    const actions = el("div", "form-actions mt-10");
    const resetBtn = el("button", "btn btn-ghost btn-sm", "Reset Checklist");
    resetBtn.type = "button";
    resetBtn.addEventListener("click", () => {
      pb.steps.forEach(([id]) => { delete saved[id]; });
      writeStore("safelink_ir_steps", JSON.stringify(saved));
      renderIncidentPlaybook();
    });
    const repBtn = el("button", "btn btn-primary btn-sm", "Open Security Reports");
    repBtn.type = "button";
    repBtn.addEventListener("click", () => ctx.switchView("reports"));
    actions.appendChild(resetBtn);
    actions.appendChild(repBtn);
    body.appendChild(actions);
  }

  // -------------------------------------------------------------------------
  // PART 5: SECURITY HEALTH SCORE (Transparent Awareness Score)
  // -------------------------------------------------------------------------
  function renderSecurityHealth() {
    const scoreEl = $("health-score-val");
    const tierEl = $("health-score-tier");
    const breakdownEl = $("health-breakdown-box");
    const lessonsEl = $("health-lessons-box");
    const recEl = $("health-recs-box");
    if (!scoreEl || !breakdownEl) return;

    const chkSaved = readJsonStore("safelink_safety_checklist", {});
    const chkDone = SAFETY_CHECKLIST_IDS.filter((id) => Boolean(chkSaved[id])).length;
    const chkPct = chkDone / SAFETY_CHECKLIST_IDS.length;

    const quizSaved = readJsonStore("safelink_quiz_state", { score: 0 });
    const quizBest = Math.min(QUIZ_TOTAL, Number(quizSaved.score) || 0);
    const quizPct = quizBest / QUIZ_TOTAL;

    const lesSaved = readJsonStore("safelink_lessons_done", {});
    const lesDone = SAFETY_LESSONS.filter(([id]) => Boolean(lesSaved[id])).length;
    const lesPct = lesDone / SAFETY_LESSONS.length;

    const totalScore = Math.round(chkPct * 40 + quizPct * 40 + lesPct * 20);
    scoreEl.textContent = `${totalScore}`;
    const label = totalScore >= 80 ? "Strong Awareness Habits" : (totalScore >= 50 ? "Developing Habits" : "Getting Started");
    if (tierEl) tierEl.textContent = label;

    breakdownEl.replaceChildren();
    [
      ["Safety Checklist (40% weight)", `${chkDone} / ${SAFETY_CHECKLIST_IDS.length} items`, Math.round(chkPct * 100), "fill-safe"],
      ["Phishing Quiz Best Score (40% weight)", `${quizBest} / ${QUIZ_TOTAL} correct`, Math.round(quizPct * 100), "fill-info"],
      ["Awareness Lessons Read (20% weight)", `${lesDone} / ${SAFETY_LESSONS.length} lessons`, Math.round(lesPct * 100), "fill-warn"],
    ].forEach(([title, stat, pct, cls]) => {
      const row = el("div", "v3-card-compact");
      row.appendChild(el("strong", "", `${title}: ${stat}`));
      const meter = el("div", "v3-meter");
      const fill = el("div", `v3-meter-fill ${cls}`);
      fill.style.width = `${pct}%`;
      meter.appendChild(fill);
      row.appendChild(meter);
      breakdownEl.appendChild(row);
    });

    if (lessonsEl) {
      lessonsEl.replaceChildren();
      SAFETY_LESSONS.forEach(([id, title, bodyText]) => {
        const lbl = el("label", "ir-step-item");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.checked = Boolean(lesSaved[id]);
        chk.addEventListener("change", () => {
          lesSaved[id] = chk.checked;
          writeStore("safelink_lessons_done", JSON.stringify(lesSaved));
          renderSecurityHealth();
        });
        const copy = el("div");
        copy.appendChild(el("strong", "", title));
        copy.appendChild(el("div", "card-subtitle", bodyText));
        lbl.appendChild(chk);
        lbl.appendChild(copy);
        lessonsEl.appendChild(lbl);
      });
    }

    if (recEl) {
      recEl.replaceChildren();
      const recs = [];
      if (chkDone < SAFETY_CHECKLIST_IDS.length) recs.push("Complete the remaining habits inside Digital Safety Center to earn up to 40 points.");
      if (quizBest < QUIZ_TOTAL) recs.push("Retake the Phishing Awareness Quiz to strengthen URL, QR, and UPI spotting skills.");
      if (lesDone < SAFETY_LESSONS.length) recs.push("Mark the remaining concise awareness lessons above after reading them.");
      if (!recs.length) recs.push("Great awareness progress! Continue verifying links and sender domains independently.");
      recs.forEach((r) => recEl.appendChild(el("div", "spec-item", r)));
    }
  }

  // -------------------------------------------------------------------------
  // PART 6: SMART ALERT CENTER
  // -------------------------------------------------------------------------
  function getAlertPrefs() {
    return readJsonStore("safelink_alert_prefs", {
      high_risk_scan: true,
      report: true,
      api: true,
      model: true,
      system: true,
    });
  }

  function renderSmartAlerts() {
    const list = $("smart-alerts-list");
    if (!list) return;
    const prefs = getAlertPrefs();
    const readMap = readJsonStore("safelink_alert_read", {});
    const localEvents = readJsonStore("safelink_local_alerts", []);
    const combined = [...localEvents, ...systemAlerts];
    const filtered = combined.filter((a) => {
      if (prefs[a.type] === false) return false;
      if (alertFilter === "unread") return !readMap[a.id];
      if (alertFilter === "high") return a.severity === "high" || a.severity === "critical";
      return true;
    });
    list.replaceChildren();
    if (!filtered.length) {
      list.appendChild(el("p", "card-subtitle", "No matching alerts under your current preferences."));
      return;
    }
    filtered.forEach((a) => {
      const isRead = Boolean(readMap[a.id]);
      const row = el("div", `alert-item-row ${isRead ? "is-read" : "is-unread"}`);
      const left = el("div");
      const sevCls = (a.severity === "high" || a.severity === "critical") ? "badge-danger" : (a.severity === "medium" ? "badge-warning" : "badge-info");
      const top = el("div", "chart-inline-actions");
      top.appendChild(el("span", `badge ${sevCls}`, a.severity.toUpperCase()));
      top.appendChild(el("strong", "", a.title));
      left.appendChild(top);
      left.appendChild(el("p", "card-subtitle mt-10", a.detail || ""));
      if (a.timestamp) left.appendChild(el("small", "card-subtitle", a.timestamp));
      const toggleBtn = el("button", "btn btn-ghost btn-sm", isRead ? "Mark Unread" : "Mark Read");
      toggleBtn.type = "button";
      toggleBtn.addEventListener("click", () => {
        readMap[a.id] = !isRead;
        writeStore("safelink_alert_read", JSON.stringify(readMap));
        renderSmartAlerts();
      });
      row.appendChild(left);
      row.appendChild(toggleBtn);
      list.appendChild(row);
    });
  }

  async function loadSmartAlerts() {
    try {
      const res = await api("/api/alerts/system");
      systemAlerts = res.alerts || [];
    } catch (_) {
      systemAlerts = [{
        id: "sys-api-unreachable",
        type: "api",
        severity: "critical",
        title: "Backend API Unreachable",
        detail: "Could not refresh live alerts from /api/alerts/system.",
      }];
    }
    const prefs = getAlertPrefs();
    [["pref-al-high", "high_risk_scan"], ["pref-al-report", "report"], ["pref-al-api", "api"], ["pref-al-model", "model"]].forEach(([id, key]) => {
      if ($(id)) $(id).checked = prefs[key] !== false;
    });
    renderSmartAlerts();
  }

  // -------------------------------------------------------------------------
  // PART 7: DIGITAL EVIDENCE LOCKER
  // -------------------------------------------------------------------------
  async function loadEvidenceLocker() {
    const tbody = $("evidence-table-body");
    if (!tbody) return;
    try {
      const q = ($("evidence-search-input")?.value || "").trim();
      const url = q ? `/api/evidence?search=${encodeURIComponent(q)}` : "/api/evidence";
      const data = await api(url);
      tbody.replaceChildren();
      if (!data.items || !data.items.length) {
        const tr = el("tr");
        const td = el("td", "card-subtitle", "Evidence locker is empty. Save selected evidence from any scan result.");
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      data.items.forEach((item) => {
        const tr = el("tr");
        tr.appendChild(el("td", "cell-nowrap", item.evidence_ref));
        tr.appendChild(el("td", "cell-nowrap", item.channel.toUpperCase()));
        tr.appendChild(el("td", "cell-nowrap", `${item.risk_score}/100 (${item.severity_tier})`));
        const sumTd = el("td", "cell-summary", item.summary);
        (item.tags || []).forEach((t) => sumTd.appendChild(el("span", "v3-tag-pill", t)));
        tr.appendChild(sumTd);
        tr.appendChild(el("td", "cell-nowrap", (item.created_at || "").replace("T", " ").slice(0, 16)));
        const actTd = el("td", "cell-nowrap");
        const expBtn = el("button", "btn btn-ghost btn-sm", "PDF");
        expBtn.type = "button";
        expBtn.addEventListener("click", () => exportEvidencePdf(item));
        const delBtn = el("button", "btn btn-danger-outline btn-sm", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {
          try {
            await api(`/api/evidence/${item.id}`, { method: "DELETE" });
            toast(`Deleted evidence ${item.evidence_ref}.`, "success");
            loadEvidenceLocker();
          } catch (err) {
            toast(err.message || "Delete failed.", "error");
          }
        });
        actTd.appendChild(expBtn);
        actTd.appendChild(delBtn);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      });
    } catch (err) {
      tbody.replaceChildren();
      const tr = el("tr");
      const td = el("td", "text-danger", err.message || "Could not load evidence locker.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  async function saveEvidenceFromResult(result) {
    try {
      const reasons = (result.reasons || []).slice(0, 8).map((r) => ({
        category: r.category || "Signal",
        title: r.title || "Indicator",
        severity: r.severity || "medium",
        score_impact: r.score_impact || 0,
      }));
      const saved = await api("/api/evidence", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          analysis_id: result.analysis_id || null,
          channel: result.analysis_type || "url",
          risk_score: Number(result.risk_score || 0),
          severity_tier: result.severity_tier || result.risk_level || "Suspicious",
          summary: result.summary || "",
          selected_evidence: reasons,
          tags: [result.analysis_type || "scan", result.risk_level || "Risk"],
        }),
      });
      toast(`Saved ${saved.evidence_ref} to Evidence Locker (zero raw message stored).`, "success");
      loadEvidenceLocker();
    } catch (err) {
      toast(err.message || "Could not save evidence.", "error");
    }
  }

  async function exportEvidencePdf(item) {
    try {
      const resp = await fetch("/api/reports/analysis-pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          analysis_id: item.analysis_id || item.id,
          analysis_type: item.channel,
          risk_score: item.risk_score,
          severity_tier: item.severity_tier,
          summary: `${item.evidence_ref}: ${item.summary}`,
          reasons: item.selected_evidence || [],
          include_raw: false,
        }),
      });
      if (!resp.ok) throw new Error("PDF export failed.");
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${item.evidence_ref}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      toast(`Exported ${item.evidence_ref}.pdf`, "success");
    } catch (err) {
      toast(err.message || "PDF export failed.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // PART 8: SCAN COMPARISON
  // -------------------------------------------------------------------------
  async function loadCompareDropdowns() {
    const selA = $("compare-select-a");
    const selB = $("compare-select-b");
    if (!selA || !selB) return;
    try {
      const data = await api("/api/history?limit=100");
      const items = data.items || [];
      [selA, selB].forEach((sel) => {
        const prev = sel.value;
        sel.replaceChildren();
        items.forEach((row) => {
          const opt = document.createElement("option");
          opt.value = String(row.id);
          opt.textContent = `#${row.id} • ${row.analysis_type.toUpperCase()} • ${row.risk_score}/100 (${row.risk_level})`;
          sel.appendChild(opt);
        });
        if (prev && [...sel.options].some((o) => o.value === prev)) sel.value = prev;
      });
      if (items.length >= 2 && selA.value === selB.value) {
        selB.selectedIndex = 1;
      }
    } catch (_) { /* ignore */ }
  }

  async function runScanComparison() {
    const idA = $("compare-select-a")?.value;
    const idB = $("compare-select-b")?.value;
    const out = $("compare-result-box");
    if (!idA || !idB) {
      toast("Select two stored scans to compare.", "error");
      return;
    }
    try {
      const res = await api(`/api/history/compare?a=${encodeURIComponent(idA)}&b=${encodeURIComponent(idB)}`);
      out.replaceChildren();
      const delta = res.risk_score_delta;
      const dCls = delta > 0 ? "delta-up" : (delta < 0 ? "delta-down" : "delta-flat");
      const dSign = delta > 0 ? `+${delta}` : `${delta}`;

      const top = el("div", "v3-grid-3");
      const cA = el("div", "v3-card-compact");
      cA.appendChild(el("strong", "", `Scan A (#${res.scan_a.id})`));
      cA.appendChild(el("div", "", `${res.scan_a.analysis_type.toUpperCase()} • ${res.scan_a.risk_score}/100 (${res.scan_a.risk_level})`));
      const cD = el("div", "v3-card-compact");
      cD.appendChild(el("strong", "", "Risk Score Delta (B − A)"));
      cD.appendChild(el("div", dCls, `${dSign} pts`));
      const cB = el("div", "v3-card-compact");
      cB.appendChild(el("strong", "", `Scan B (#${res.scan_b.id})`));
      cB.appendChild(el("div", "", `${res.scan_b.analysis_type.toUpperCase()} • ${res.scan_b.risk_score}/100 (${res.scan_b.risk_level})`));
      top.appendChild(cA); top.appendChild(cD); top.appendChild(cB);
      out.appendChild(top);

      const diffs = el("div", "v3-grid-2 mt-10");
      const addList = (title, items, emptyTxt) => {
        const card = el("div", "v3-card-compact");
        card.appendChild(el("strong", "", title));
        if (!items.length) card.appendChild(el("p", "card-subtitle", emptyTxt));
        else {
          const ul = el("ul");
          items.forEach((x) => ul.appendChild(el("li", "", x)));
          card.appendChild(ul);
        }
        return card;
      };
      diffs.appendChild(addList("Newly Detected Categories in B", res.new_in_b || [], "None"));
      diffs.appendChild(addList("Missing Categories (Only in A)", res.missing_in_b || [], "None"));
      out.appendChild(diffs);
      out.appendChild(addList("Different Recommendations Introduced in B", res.new_recommendations_in_b || [], "Same guidance profile for both scans."));
      out.appendChild(el("p", "card-subtitle mt-10", res.note));
    } catch (err) {
      toast(err.message || "Comparison failed.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // PART 9: INTEGRATION CONTROL CENTER
  // -------------------------------------------------------------------------
  async function loadIntegrationsHealth() {
    const grid = $("integrations-health-grid");
    if (!grid) return;
    grid.replaceChildren(el("p", "card-subtitle", "Running live health checks..."));
    try {
      const data = await api("/api/integrations/health");
      grid.replaceChildren();
      (data.services || []).forEach((s) => {
        const card = el("article", "v3-card-compact");
        const head = el("div", "chart-inline-actions");
        const cls = `integ-status-${s.status.replace(/\s+/g, "-")}`;
        head.appendChild(el("strong", "", s.name));
        head.appendChild(el("span", `badge ${cls}`, s.status));
        card.appendChild(head);
        card.appendChild(el("div", "card-subtitle mt-10", `Category: ${s.category}`));
        card.appendChild(el("p", "mt-10", s.detail));
        grid.appendChild(card);
      });
      if ($("integrations-honesty-note")) $("integrations-honesty-note").textContent = data.honesty_note || "";
    } catch (err) {
      grid.replaceChildren(el("p", "text-danger", err.message || "Health check failed."));
    }
  }

  // -------------------------------------------------------------------------
  // PART 10: EXPLAINABLE AI STUDIO
  // -------------------------------------------------------------------------
  async function runXaiStudio() {
    const channel = $("xai-channel-select")?.value || "email";
    const sender = ($("xai-sender-input")?.value || "").trim();
    const content = ($("xai-content-input")?.value || "").trim();
    const out = $("xai-result-box");
    if (!content) {
      toast("Enter text or a URL to inspect in Explainable AI Studio.", "error");
      return;
    }
    try {
      const res = await api("/api/xai/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channel, sender, content, language: ctx.getLang() }),
      });
      out.replaceChildren();
      const ml = res.ml_prediction || {};
      const cols = el("div", "v3-grid-2");

      // True ML panel
      const mlCard = el("div", "v3-card-compact");
      mlCard.appendChild(el("h3", "", "True ML Linear Model Explanation"));
      mlCard.appendChild(el("div", "card-subtitle", ml.ml_available
        ? `Prediction: ${ml.prediction} • Calibrated Confidence: ${ml.calibrated_confidence_pct}% • P(phish)=${ml.phishing_probability}`
        : "ML model unavailable — heuristic fallback active."));
      mlCard.appendChild(el("p", "card-subtitle mt-10", ml.contribution_note || ""));
      const feats = ml.true_feature_contributions || [];
      if (feats.length) {
        const maxMag = Math.max(...feats.map((f) => Math.abs(f.contribution)), 0.01);
        feats.forEach((f) => {
          const row = el("div", "xai-bar-row");
          row.appendChild(el("span", "xai-feature-name", f.feature));
          const m = el("div", "v3-meter");
          const fill = el("div", `v3-meter-fill ${f.contribution >= 0 ? "fill-danger" : "fill-safe"}`);
          fill.style.width = `${Math.round((Math.abs(f.contribution) / maxMag) * 100)}%`;
          m.appendChild(fill);
          row.appendChild(m);
          row.appendChild(el("span", "xai-val", f.contribution >= 0 ? `+${f.contribution}` : `${f.contribution}`));
          mlCard.appendChild(row);
        });
      } else {
        mlCard.appendChild(el("p", "card-subtitle", "No active linear feature contributions returned for this input."));
      }
      cols.appendChild(mlCard);

      // Heuristic Rules panel (clearly separated!)
      const ruleCard = el("div", "v3-card-compact");
      ruleCard.appendChild(el("h3", "", "Rule-Based Heuristic Findings"));
      ruleCard.appendChild(el("p", "card-subtitle mt-10", res.rule_note || ""));
      const rules = res.rule_based_findings || [];
      if (rules.length) {
        rules.forEach((r) => {
          const item = el("div", "spec-item");
          item.appendChild(el("strong", "", `${r.category}: ${r.title}`));
          item.appendChild(el("span", "", `Severity: ${r.severity} • Heuristic Impact: +${r.score_impact}`));
          ruleCard.appendChild(item);
        });
      } else {
        ruleCard.appendChild(el("p", "card-subtitle", "No heuristic rule signals triggered."));
      }
      cols.appendChild(ruleCard);
      out.appendChild(cols);

      const limCard = el("div", "v3-card-compact mt-10");
      limCard.appendChild(el("strong", "", "Uncertainty & Model Limitations"));
      const ul = el("ul");
      (res.uncertainty_and_limitations || []).forEach((u) => ul.appendChild(el("li", "", u)));
      limCard.appendChild(ul);
      out.appendChild(limCard);
    } catch (err) {
      toast(err.message || "XAI inspection failed.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // PART 11: INSTALLABLE PWA (Zero API Caching!)
  // -------------------------------------------------------------------------
  function registerPwa() {
    window.addEventListener("beforeinstallprompt", (ev) => {
      ev.preventDefault();
      deferredInstallPrompt = ev;
      const btn = $("pwa-install-btn");
      if (btn) btn.hidden = false;
    });

    $("pwa-install-btn")?.addEventListener("click", async () => {
      if (!deferredInstallPrompt) return;
      deferredInstallPrompt.prompt();
      try { await deferredInstallPrompt.userChoice; } catch (_) { /* ignore */ }
      deferredInstallPrompt = null;
      if ($("pwa-install-btn")) $("pwa-install-btn").hidden = true;
    });

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).then((reg) => {
        reg.addEventListener("updatefound", () => {
          const nw = reg.installing;
          if (!nw) return;
          nw.addEventListener("statechange", () => {
            if (nw.state === "installed" && navigator.serviceWorker.controller) {
              const banner = $("pwa-update-banner");
              if (banner) {
                banner.hidden = false;
                $("pwa-reload-btn")?.addEventListener("click", () => {
                  nw.postMessage({ type: "SKIP_WAITING" });
                  window.location.reload();
                });
              }
            }
          });
        });
      }).catch(() => { /* SW registration skipped gracefully on unsupported contexts */ });
    }
  }

  // -------------------------------------------------------------------------
  // Bindings & Exports
  // -------------------------------------------------------------------------
  function bindEvents() {
    // Ctrl+K / Cmd+K global search focus
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        $("global-search-input")?.focus();
      }
    });

    // SOC Customization toggles
    [["soc-opt-radar", "showRadar"], ["soc-opt-heatmap", "showHeatmap"], ["soc-opt-charts", "showCharts"], ["soc-opt-alerts", "showAlerts"]].forEach(([id, key]) => {
      $(id)?.addEventListener("change", () => {
        const prefs = readJsonStore("safelink_soc_prefs", { showRadar: true, showHeatmap: true, showCharts: true, showAlerts: true });
        prefs[key] = Boolean($(id).checked);
        writeStore("safelink_soc_prefs", JSON.stringify(prefs));
        applySocCustomization();
      });
    });
    $("soc-heatmap-days")?.addEventListener("change", loadSocHeatmap);

    // Threat graph
    $("graph-build-btn")?.addEventListener("click", runThreatGraphFromForm);
    $("graph-load-last-btn")?.addEventListener("click", () => {
      if (!lastScan) { toast("Run any scan first, or paste content above.", "error"); return; }
      const typeMap = { email: "email", sms: "sms", url: "url", domain: "domain", call: "call", upi: "upi", job_lottery: "job_lottery" };
      let chosenType = typeMap[lastScan.analysis_type] || "email";
      let content = (lastScan.rawText || "").trim();
      if (!content && (chosenType === "url" || chosenType === "domain")) {
        const firstUrl = (lastScan.urls_analyzed || [])[0] || {};
        const fallbackUrl = String(firstUrl.url || firstUrl.defanged_url || "")
          .replace(/^hxxp/i, "http")
          .replace(/\[\.\]/g, ".")
          .trim();
        if (fallbackUrl && !/\s/.test(fallbackUrl)) {
          content = fallbackUrl;
        } else {
          chosenType = "email";
          content = (lastScan.summary || "").trim();
        }
      } else if (!content) {
        content = (lastScan.summary || "").trim();
      }
      if (!content) { toast("No content available from last scan.", "error"); return; }
      if ($("graph-type-select")) $("graph-type-select").value = chosenType;
      if ($("graph-content-input")) $("graph-content-input").value = content;
      runThreatGraphFromForm();
    });

    // Brand protection
    $("brand-check-btn")?.addEventListener("click", runBrandProtection);
    $("brand-sample-btn")?.addEventListener("click", () => {
      if ($("brand-input")) $("brand-input").value = "https://login.microsoftonline.com.micros0ft-verify.xyz/auth";
      runBrandProtection();
    });

    // Incident response tabs
    document.querySelectorAll(".ir-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeIrTab = btn.dataset.ir || "email";
        renderIncidentPlaybook();
      });
    });

    // Smart alerts
    document.querySelectorAll("[data-alert-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        alertFilter = btn.dataset.alertFilter || "all";
        renderSmartAlerts();
      });
    });
    $("alerts-mark-all-read")?.addEventListener("click", () => {
      const readMap = readJsonStore("safelink_alert_read", {});
      const localEvents = readJsonStore("safelink_local_alerts", []);
      [...localEvents, ...systemAlerts].forEach((a) => { readMap[a.id] = true; });
      writeStore("safelink_alert_read", JSON.stringify(readMap));
      renderSmartAlerts();
      toast("All visible alerts marked read.", "success");
    });
    $("alerts-refresh-btn")?.addEventListener("click", loadSmartAlerts);
    [["pref-al-high", "high_risk_scan"], ["pref-al-report", "report"], ["pref-al-api", "api"], ["pref-al-model", "model"]].forEach(([id, key]) => {
      $(id)?.addEventListener("change", () => {
        const prefs = getAlertPrefs();
        prefs[key] = Boolean($(id).checked);
        writeStore("safelink_alert_prefs", JSON.stringify(prefs));
        renderSmartAlerts();
      });
    });

    // Evidence locker
    $("evidence-refresh-btn")?.addEventListener("click", loadEvidenceLocker);
    $("evidence-search-input")?.addEventListener("input", loadEvidenceLocker);
    $("evidence-save-last-btn")?.addEventListener("click", () => {
      if (!lastScan) { toast("Run a scan first to save evidence.", "error"); return; }
      saveEvidenceFromResult(lastScan);
    });

    // Scan comparison
    $("compare-run-btn")?.addEventListener("click", runScanComparison);
    $("compare-refresh-btn")?.addEventListener("click", loadCompareDropdowns);

    // Integrations
    $("integrations-refresh-btn")?.addEventListener("click", loadIntegrationsHealth);

    // XAI Studio
    $("xai-run-btn")?.addEventListener("click", runXaiStudio);
    $("xai-sample-btn")?.addEventListener("click", () => {
      if ($("xai-channel-select")) $("xai-channel-select").value = "email";
      if ($("xai-sender-input")) $("xai-sender-input").value = "Microsoft Alert <support@micros0ft-verify.xyz>";
      if ($("xai-content-input")) $("xai-content-input").value = "URGENT: Your account is blocked! Verify your password and OTP immediately at http://micros0ft-verify.xyz/signin";
      runXaiStudio();
    });
  }

  window.SafeLinkV3 = {
    init(context) {
      ctx = context;
      bindEvents();
      applySocCustomization();
      renderIncidentPlaybook();
      renderSecurityHealth();
      registerPwa();
      loadSocHeatmap();
    },
    onViewChange(viewName) {
      if (viewName === "overview") loadSocHeatmap();
      if (viewName === "brand-protection") loadBrandCatalog();
      if (viewName === "incident-response") renderIncidentPlaybook();
      if (viewName === "security-health") renderSecurityHealth();
      if (viewName === "alerts") loadSmartAlerts();
      if (viewName === "evidence-locker") loadEvidenceLocker();
      if (viewName === "compare") loadCompareDropdowns();
      if (viewName === "integrations") loadIntegrationsHealth();
      if (viewName === "threat-graph" && lastGraphData) renderThreatGraph(lastGraphData);
    },
    recordResult(result, rawText) {
      lastScan = Object.assign({}, result, { rawText: rawText || "" });
      if (result && result.risk_level === "High Risk") {
        const list = readJsonStore("safelink_local_alerts", []);
        list.unshift({
          id: `local-high-${Date.now()}`,
          type: "high_risk_scan",
          severity: result.risk_score >= 85 ? "critical" : "high",
          title: `High-Risk ${(result.analysis_type || "SCAN").toUpperCase()} Detected (${result.risk_score}/100)`,
          detail: result.summary || "",
          timestamp: result.analyzed_at || new Date().toISOString(),
        });
        writeStore("safelink_local_alerts", JSON.stringify(list.slice(0, 20)));
      }
      loadSocHeatmap();
    },
    buildSaveEvidenceButton(result) {
      const b = el("button", "btn btn-ghost btn-sm", "Save to Evidence Locker");
      b.type = "button";
      b.addEventListener("click", () => saveEvidenceFromResult(result));
      return b;
    },
  };
})();

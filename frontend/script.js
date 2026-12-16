/**
 * SafeLink AI Frontend Controller
 * Security Note: All API-derived text is rendered via textContent (never innerHTML)
 * to prevent DOM XSS from untrusted user input or error payloads.
 */

(function () {
  "use strict";

  const VIEW_META = {
    dashboard: {
      title: "Security Operations Dashboard",
      subtitle: "Real-time phishing, SMS scam, and URL inspection workspace",
    },
    email: {
      title: "Email Phishing Analyzer",
      subtitle: "Detect M365 impersonation, urgency lures, and credential harvesting",
    },
    sms: {
      title: "SMS & Smishing Analyzer",
      subtitle: "Inspect text messages for OTP theft, fake offers, and payment scams",
    },
    url: {
      title: "URL Threat Inspector",
      subtitle: "Static domain and link structure inspection (links are never opened)",
    },
    results: {
      title: "Threat Analysis Results",
      subtitle: "Explainable risk score, triggered indicators, and protective actions",
    },
    history: {
      title: "Privacy-Safe Analysis History",
      subtitle: "Anonymized SQLite scan summaries without storing raw private text",
    },
    recommendations: {
      title: "Security Recommendations",
      subtitle: "Actionable guidance for Microsoft 365 and personal cyber hygiene",
    },
    about: {
      title: "About SafeLink AI",
      subtitle: "Architecture transparency and Microsoft ecosystem roadmap",
    },
  };

  const SAMPLE_PRESETS = {
    "email-phish": {
      sender: "Microsoft 365 Security <security-alert@micros0ft-login-verify.xyz>",
      subject: "URGENT: Your Microsoft 365 password expires in 2 hours - Action Required",
      content:
        "Dear User,\n\nWe detected unusual sign-in activity on your Microsoft 365 mailbox. Your account will be suspended within 2 hours unless you verify your password and MFA code immediately.\n\nConfirm your credentials now: http://micros0ft-login-verify.xyz/oauth2/signin?session=8921\n\nFailure to comply will lock Outlook access.\nMicrosoft Account Team",
    },
    "email-bec": {
      sender: "Accounts Payable <billing@vendor-payments-update.top>",
      subject: "Immediate Wire Transfer Update Required Today",
      content:
        "Hi,\n\nI am in a board meeting and cannot take calls. Please process the urgent invoice wire transfer of $14,850 to our updated bank account today before 4 PM. Also purchase 5 Apple gift cards for client appreciation and reply with the codes.\n\nKeep this confidential.\nExecutive Director",
    },
    "email-safe": {
      sender: "Engineering Weekly <digest@contoso.com>",
      subject: "Weekly Project Sync Notes & SharePoint Documentation",
      content:
        "Hello team,\n\nThanks for joining today's sprint planning meeting. Please review the updated architecture guide on our official documentation page: https://learn.microsoft.com/en-us/azure/\n\nLet us know if you have feedback before Friday's standup.\nBest regards,\nAlex",
    },
    "sms-otp": {
      content:
        "ALERT: Unusual bank login detected. Your account is temporarily locked. Reply with your 6-digit OTP verification code or confirm PIN immediately at http://bit.ly/3xVerifyBank to prevent closure.",
    },
    "sms-delivery": {
      content:
        "USPS Parcel Notice: Your package delivery failed due to an unpaid $2.99 customs fee. Update payment details within 12 hours at http://parcel-redelivery-fee.click/pay or item will be returned.",
    },
    "sms-safe": {
      content:
        "Reminder: Your dental checkup at City Health Clinic is scheduled for tomorrow at 10:30 AM. Call our main office if you need to reschedule. Reply STOP to opt out.",
    },
    "url-phish": {
      url: "http://login.microsoftonline.com.verify-account-auth.xyz/common/oauth2/login?redirect=token",
    },
    "url-short": {
      url: "https://bit.ly/4kM365Verify",
    },
    "url-safe": {
      url: "https://learn.microsoft.com/en-us/entra/identity/",
    },
  };

  let latestResult = null;

  // DOM helpers
  function $(id) {
    return document.getElementById(id);
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function riskClass(level) {
    if (level === "High Risk") return "risk-high";
    if (level === "Medium Risk") return "risk-medium";
    return "risk-low";
  }

  function riskColor(score) {
    if (score >= 60) return "#ef4444";
    if (score >= 30) return "#f59e0b";
    return "#10b981";
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "-";
    return isoString.replace("T", " ").slice(0, 19);
  }

  function showToast(message, type) {
    const container = $("toast-container");
    const toast = createEl("div", "toast toast-" + (type || "info"), message);
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  // Navigation
  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;

    document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
    const target = $("view-" + viewName);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });

    $("page-title").textContent = VIEW_META[viewName].title;
    $("page-subtitle").textContent = VIEW_META[viewName].subtitle;

    closeSidebar();

    if (viewName === "dashboard") loadDashboard();
    if (viewName === "history") loadHistory();
  }

  function openSidebar() {
    $("sidebar").classList.add("open");
    $("sidebar-backdrop").classList.add("open");
  }

  function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebar-backdrop").classList.remove("open");
  }

  // Character Counters
  function bindCounter(inputEl, counterEl, maxLen) {
    const update = () => {
      const len = inputEl.value.length;
      counterEl.textContent = len.toLocaleString() + " / " + maxLen.toLocaleString();
    };
    inputEl.addEventListener("input", update);
    update();
  }

  // API Client
  async function apiRequest(url, options) {
    const response = await fetch(url, options);
    let data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      const msg =
        (data && (data.detail || data.error || data.message)) ||
        "Request failed with status " + response.status;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    return data;
  }

  async function checkHealth() {
    const dot = $("api-status-dot");
    const text = $("api-status-text");
    try {
      const data = await apiRequest("/api/health");
      dot.className = "status-dot online";
      text.textContent = "API Online (" + (data.engine_mode || "local") + ")";
    } catch (_) {
      dot.className = "status-dot offline";
      text.textContent = "API Disconnected";
    }
  }

  // Dashboard & Charts
  async function loadDashboard() {
    try {
      const data = await apiRequest("/api/dashboard");
      $("kpi-total").textContent = String(data.total_analyses ?? 0);
      $("kpi-high").textContent = String(data.high_risk_count ?? 0);
      $("kpi-medium").textContent = String(data.medium_risk_count ?? 0);
      $("kpi-low").textContent = String(data.low_risk_count ?? 0);
      $("avg-score-badge").textContent =
        "Avg Score: " + Math.round(data.average_risk_score ?? 0);

      drawDonutChart(
        data.low_risk_count ?? 0,
        data.medium_risk_count ?? 0,
        data.high_risk_count ?? 0
      );
      drawChannelBarChart(data.channel_breakdown || {});
      renderRecentTable($("dashboard-recent-tbody"), data.recent_analyses || [], 5);
    } catch (err) {
      showToast("Failed to load dashboard metrics: " + err.message, "error");
    }
  }

  function drawDonutChart(low, medium, high) {
    const canvas = $("risk-donut-chart");
    const ctx = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    const cx = width / 2;
    const cy = height / 2;
    const radius = 78;
    const lineWidth = 24;

    ctx.clearRect(0, 0, width, height);

    const total = low + medium + high;
    const segments = [
      { label: "Low Risk (0-29)", value: low, color: "#10b981" },
      { label: "Medium Risk (30-59)", value: medium, color: "#f59e0b" },
      { label: "High Risk (60-100)", value: high, color: "#ef4444" },
    ];

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
      ctx.lineWidth = lineWidth;
      ctx.stroke();
    } else {
      let startAngle = -Math.PI / 2;
      segments.forEach((seg) => {
        if (seg.value <= 0) return;
        const slice = (seg.value / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, radius, startAngle, startAngle + slice);
        ctx.strokeStyle = seg.color;
        ctx.lineWidth = lineWidth;
        ctx.stroke();
        startAngle += slice;
      });
    }

    // Center Label
    ctx.fillStyle = "#ffffff";
    ctx.font = "700 28px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy - 8);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 12px Segoe UI, sans-serif";
    ctx.fillText("Total Scans", cx, cy + 16);

    // Legend
    const legend = $("donut-legend");
    legend.replaceChildren();
    segments.forEach((seg) => {
      const row = createEl("div", "legend-item");
      const left = createEl("span", "legend-label");
      const swatch = createEl("span", "legend-swatch");
      swatch.style.backgroundColor = seg.color;
      left.appendChild(swatch);
      left.appendChild(createEl("span", "", seg.label));

      const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
      const right = createEl("strong", "", seg.value + " (" + pct + "%)");
      row.appendChild(left);
      row.appendChild(right);
      legend.appendChild(row);
    });
  }

  function drawChannelBarChart(breakdown) {
    const canvas = $("channel-bar-chart");
    const ctx = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    ctx.clearRect(0, 0, width, height);

    const channels = [
      { key: "email", label: "Email" },
      { key: "sms", label: "SMS" },
      { key: "url", label: "URL" },
    ];

    const padLeft = 42;
    const padRight = 20;
    const padTop = 24;
    const padBottom = 36;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    let maxVal = 1;
    channels.forEach((ch) => {
      const stats = breakdown[ch.key] || { low: 0, medium: 0, high: 0 };
      const sum = (stats.low || 0) + (stats.medium || 0) + (stats.high || 0);
      if (sum > maxVal) maxVal = sum;
    });
    const axisMax = maxVal <= 4 ? 4 : Math.ceil(maxVal / 4) * 4;

    // Horizontal grid lines
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#64748b";
    ctx.font = "11px Segoe UI, sans-serif";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    for (let i = 0; i <= 4; i++) {
      const y = padTop + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(width - padRight, y);
      ctx.stroke();

      const tickVal = Math.round(axisMax * (1 - i / 4));
      ctx.fillText(String(tickVal), padLeft - 8, y);
    }

    const slotW = plotW / channels.length;
    const barW = Math.min(68, slotW * 0.48);

    channels.forEach((ch, idx) => {
      const stats = breakdown[ch.key] || { low: 0, medium: 0, high: 0 };
      const segments = [
        { val: stats.low || 0, color: "#10b981" },
        { val: stats.medium || 0, color: "#f59e0b" },
        { val: stats.high || 0, color: "#ef4444" },
      ];
      const total = segments.reduce((acc, s) => acc + s.val, 0);
      const x = padLeft + idx * slotW + (slotW - barW) / 2;
      let currentY = padTop + plotH;

      segments.forEach((seg) => {
        if (seg.val <= 0) return;
        const segH = (seg.val / axisMax) * plotH;
        currentY -= segH;
        ctx.fillStyle = seg.color;
        ctx.fillRect(x, currentY, barW, segH);
      });

      // Channel label
      ctx.fillStyle = "#cbd5e1";
      ctx.font = "600 12px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.fillText(ch.label, x + barW / 2, padTop + plotH + 10);

      // Total label above bar
      ctx.fillStyle = "#ffffff";
      ctx.font = "600 11px Segoe UI, sans-serif";
      ctx.textBaseline = "bottom";
      ctx.fillText(String(total), x + barW / 2, currentY - 4);
    });
  }

  function renderRecentTable(tbody, rows, cols) {
    tbody.replaceChildren();
    if (!rows || rows.length === 0) {
      const tr = createEl("tr");
      const td = createEl(
        "td",
        "empty-cell",
        "No analyses recorded yet. Run an Email, SMS, or URL scan to populate telemetry."
      );
      td.colSpan = cols;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((item) => {
      const tr = createEl("tr");

      if (cols === 7) {
        tr.appendChild(createEl("td", "", "#" + item.id));
      }

      tr.appendChild(createEl("td", "", formatTimestamp(item.created_at)));

      const chTd = createEl("td");
      chTd.appendChild(createEl("span", "badge badge-neutral", (item.analysis_type || "").toUpperCase()));
      tr.appendChild(chTd);

      const scoreTd = createEl("td");
      const wrap = createEl("div", "score-bar-inline");
      wrap.appendChild(createEl("strong", "", item.risk_score));
      const track = createEl("div", "score-track");
      const fill = createEl("div", "score-fill");
      fill.style.width = Math.min(100, Math.max(0, item.risk_score)) + "%";
      fill.style.backgroundColor = riskColor(item.risk_score);
      track.appendChild(fill);
      wrap.appendChild(track);
      scoreTd.appendChild(wrap);
      tr.appendChild(scoreTd);

      const levelTd = createEl("td");
      levelTd.appendChild(createEl("span", "risk-pill " + riskClass(item.risk_level), item.risk_level));
      tr.appendChild(levelTd);

      if (cols === 7) {
        tr.appendChild(createEl("td", "", item.indicator_count ?? 0));
      }

      tr.appendChild(createEl("td", "", item.summary || "-"));
      tbody.appendChild(tr);
    });
  }

  // History View
  async function loadHistory() {
    const channel = $("history-type-filter").value;
    const riskLevel = $("history-risk-filter").value;
    const params = new URLSearchParams();
    params.set("limit", "50");
    if (channel) params.set("analysis_type", channel);
    if (riskLevel) params.set("risk_level", riskLevel);

    try {
      const data = await apiRequest("/api/history?" + params.toString());
      renderRecentTable($("history-tbody"), data.items || [], 7);
    } catch (err) {
      showToast("Unable to load history: " + err.message, "error");
    }
  }

  // Result Renderer (used both inline and in Threat Results view)
  function buildResultNode(result) {
    const wrapper = createEl("div");

    // Hero Grid: Gauge + Summary
    const hero = createEl("div", "result-hero-grid");

    // Gauge Card
    const gaugeCard = createEl("article", "card gauge-card");
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 180 180");
    svg.setAttribute("class", "gauge-svg");

    const r = 72;
    const circumference = 2 * Math.PI * r;
    const offset = circumference * (1 - Math.min(100, Math.max(0, result.risk_score)) / 100);

    const trackCircle = document.createElementNS(svgNS, "circle");
    trackCircle.setAttribute("cx", "90");
    trackCircle.setAttribute("cy", "90");
    trackCircle.setAttribute("r", String(r));
    trackCircle.setAttribute("class", "gauge-track");

    const progCircle = document.createElementNS(svgNS, "circle");
    progCircle.setAttribute("cx", "90");
    progCircle.setAttribute("cy", "90");
    progCircle.setAttribute("r", String(r));
    progCircle.setAttribute("class", "gauge-progress");
    progCircle.setAttribute("stroke", riskColor(result.risk_score));
    progCircle.setAttribute("stroke-dasharray", String(circumference));
    progCircle.setAttribute("stroke-dashoffset", String(circumference));

    const scoreTxt = document.createElementNS(svgNS, "text");
    scoreTxt.setAttribute("x", "90");
    scoreTxt.setAttribute("y", "86");
    scoreTxt.setAttribute("text-anchor", "middle");
    scoreTxt.setAttribute("class", "gauge-score-text");
    scoreTxt.textContent = String(result.risk_score);

    const subTxt = document.createElementNS(svgNS, "text");
    subTxt.setAttribute("x", "90");
    subTxt.setAttribute("y", "110");
    subTxt.setAttribute("text-anchor", "middle");
    subTxt.setAttribute("class", "gauge-sub-text");
    subTxt.textContent = "RISK SCORE / 100";

    svg.appendChild(trackCircle);
    svg.appendChild(progCircle);
    svg.appendChild(scoreTxt);
    svg.appendChild(subTxt);

    // Trigger smooth animation on next frame
    requestAnimationFrame(() => {
      progCircle.setAttribute("stroke-dashoffset", String(offset));
    });

    gaugeCard.appendChild(svg);
    gaugeCard.appendChild(
      createEl("span", "risk-pill " + riskClass(result.risk_level), result.risk_level)
    );
    hero.appendChild(gaugeCard);

    // Summary Card
    const summaryCard = createEl("article", "card result-summary-card");
    summaryCard.appendChild(
      createEl(
        "h2",
        "",
        (result.analysis_type || "CONTENT").toUpperCase() + " Threat Assessment"
      )
    );

    const metaRow = createEl("div", "result-meta-row");
    metaRow.appendChild(
      createEl(
        "span",
        "risk-pill " + riskClass(result.risk_level),
        result.risk_level + " (" + result.risk_score + "/100)"
      )
    );
    metaRow.appendChild(
      createEl(
        "span",
        "badge badge-info",
        "Engine: " + (result.engine_label || "Local Heuristic & Pattern Engine")
      )
    );
    if (result.urls_analyzed && result.urls_analyzed.length > 0) {
      metaRow.appendChild(
        createEl(
          "span",
          "badge badge-neutral",
          result.urls_analyzed.length + " URL(s) Inspected Offline"
        )
      );
    }
    summaryCard.appendChild(metaRow);
    summaryCard.appendChild(createEl("p", "", result.summary));

    const disclaimer = createEl(
      "div",
      "disclaimer-box",
      result.disclaimer ||
        "Prototype estimate based on heuristic pattern analysis (not a trained ML model or guaranteed security verdict)."
    );
    summaryCard.appendChild(disclaimer);
    hero.appendChild(summaryCard);
    wrapper.appendChild(hero);

    // Columns: Reasons + Recommendations
    const cols = createEl("div", "result-columns");

    // Detection Reasons
    const reasonsCard = createEl("article", "card");
    const reasonsHead = createEl("div", "card-header");
    const rTitleBox = createEl("div");
    rTitleBox.appendChild(createEl("h2", "", "Detection Reasons & Signals"));
    rTitleBox.appendChild(
      createEl(
        "p",
        "card-subtitle",
        "Explainable indicators that contributed to the risk estimate"
      )
    );
    reasonsHead.appendChild(rTitleBox);
    reasonsCard.appendChild(reasonsHead);

    const reasonList = createEl("div", "reason-list");
    const reasons = result.reasons || [];
    if (reasons.length === 0) {
      reasonList.appendChild(
        createEl(
          "div",
          "reason-item sev-low",
          "No suspicious phishing, urgency, or deceptive URL patterns detected by local heuristics."
        )
      );
    } else {
      reasons.forEach((reason) => {
        const sev = (reason.severity || "low").toLowerCase();
        const item = createEl("div", "reason-item sev-" + sev);
        const head = createEl("div", "reason-head");
        head.appendChild(
          createEl(
            "span",
            "reason-title",
            "[" + (reason.category || "Signal") + "] " + (reason.title || "Indicator")
          )
        );
        head.appendChild(
          createEl(
            "span",
            "reason-weight",
            (reason.score_impact > 0 ? "+" + reason.score_impact + " pts • " : "") +
              sev.toUpperCase()
          )
        );
        item.appendChild(head);
        item.appendChild(createEl("p", "reason-desc", reason.description || ""));
        reasonList.appendChild(item);
      });
    }
    reasonsCard.appendChild(reasonList);
    cols.appendChild(reasonsCard);

    // Recommended Actions
    const actionsCard = createEl("article", "card");
    const actionsHead = createEl("div", "card-header");
    const aTitleBox = createEl("div");
    aTitleBox.appendChild(createEl("h2", "", "Recommended Protective Actions"));
    aTitleBox.appendChild(
      createEl("p", "card-subtitle", "Immediate next steps based on detected threat profile")
    );
    actionsHead.appendChild(aTitleBox);
    actionsCard.appendChild(actionsHead);

    const actionList = createEl("ul", "action-list");
    (result.recommendations || []).forEach((rec) => {
      const li = createEl("li");
      li.appendChild(createEl("span", "action-bullet", "✓"));
      li.appendChild(createEl("span", "", rec));
      actionList.appendChild(li);
    });
    actionsCard.appendChild(actionList);
    cols.appendChild(actionsCard);
    wrapper.appendChild(cols);

    // Inspected URLs Table (Defanged)
    if (result.urls_analyzed && result.urls_analyzed.length > 0) {
      const urlCard = createEl("article", "card");
      const urlHead = createEl("div", "card-header");
      const uTitleBox = createEl("div");
      uTitleBox.appendChild(createEl("h2", "", "Extracted & Inspected URLs (Defanged)"));
      uTitleBox.appendChild(
        createEl(
          "p",
          "card-subtitle",
          "URLs are displayed non-clickably (hxxp/hxxps) and were never opened"
        )
      );
      urlHead.appendChild(uTitleBox);
      urlCard.appendChild(urlHead);

      const tableWrap = createEl("div", "table-wrap");
      const table = createEl("table", "data-table");
      const thead = createEl("thead");
      const headTr = createEl("tr");
      ["Defanged URL", "Domain", "HTTPS", "Shortener", "URL Risk", "Findings"].forEach((col) => {
        headTr.appendChild(createEl("th", "", col));
      });
      thead.appendChild(headTr);
      table.appendChild(thead);

      const tbody = createEl("tbody");
      result.urls_analyzed.forEach((u) => {
        const tr = createEl("tr");
        tr.appendChild(createEl("td", "mono-code", u.defanged_url || "-"));
        tr.appendChild(createEl("td", "", u.domain || "-"));
        tr.appendChild(createEl("td", "", u.uses_https ? "Yes" : "No (Insecure)"));
        tr.appendChild(createEl("td", "", u.is_shortened ? "Yes" : "No"));

        const scoreTd = createEl("td");
        scoreTd.appendChild(
          createEl(
            "span",
            "risk-pill " + riskClass(u.risk_level || "Low Risk"),
            (u.risk_score ?? 0) + "/100"
          )
        );
        tr.appendChild(scoreTd);

        tr.appendChild(
          createEl(
            "td",
            "",
            u.flags && u.flags.length ? u.flags.join("; ") : "No lexical anomalies"
          )
        );
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      urlCard.appendChild(tableWrap);
      wrapper.appendChild(urlCard);
    }

    return wrapper;
  }

  function displayAnalysisResult(result, inlineSlotId) {
    latestResult = result;

    // Render in inline slot
    if (inlineSlotId) {
      const slot = $(inlineSlotId);
      slot.replaceChildren(buildResultNode(result));
      slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    // Also update dedicated Results tab
    $("results-empty-state").hidden = true;
    const detailContainer = $("results-detail-container");
    detailContainer.hidden = false;
    detailContainer.replaceChildren(buildResultNode(result));
  }

  function setButtonLoading(btn, isLoading) {
    const spinner = btn.querySelector(".btn-spinner");
    btn.disabled = isLoading;
    if (spinner) spinner.hidden = !isLoading;
  }

  // Form Submissions
  async function handleEmailSubmit(e) {
    e.preventDefault();
    const content = $("email-content").value.trim();
    const subject = $("email-subject").value.trim();
    const sender = $("email-sender").value.trim();

    if (!content) {
      showToast("Please paste email content before analyzing.", "error");
      return;
    }

    const btn = $("email-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, subject, sender }),
      });
      displayAnalysisResult(result, "email-inline-result");
      showToast("Email analysis complete: " + result.risk_level, "success");
      loadDashboard();
    } catch (err) {
      showToast("Email analysis failed: " + err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleSmsSubmit(e) {
    e.preventDefault();
    const content = $("sms-content").value.trim();
    if (!content) {
      showToast("Please paste an SMS message before analyzing.", "error");
      return;
    }

    const btn = $("sms-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/sms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content }),
      });
      displayAnalysisResult(result, "sms-inline-result");
      showToast("SMS analysis complete: " + result.risk_level, "success");
      loadDashboard();
    } catch (err) {
      showToast("SMS analysis failed: " + err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleUrlSubmit(e) {
    e.preventDefault();
    const url = $("url-input").value.trim();
    if (!url) {
      showToast("Please enter a URL to inspect.", "error");
      return;
    }

    const btn = $("url-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      displayAnalysisResult(result, "url-inline-result");
      showToast("URL inspection complete: " + result.risk_level, "success");
      loadDashboard();
    } catch (err) {
      showToast("URL inspection failed: " + err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  function applyPreset(key) {
    const preset = SAMPLE_PRESETS[key];
    if (!preset) return;

    if (key.startsWith("email-")) {
      $("email-sender").value = preset.sender || "";
      $("email-subject").value = preset.subject || "";
      $("email-content").value = preset.content || "";
      $("email-content").dispatchEvent(new Event("input"));
    } else if (key.startsWith("sms-")) {
      $("sms-content").value = preset.content || "";
      $("sms-content").dispatchEvent(new Event("input"));
    } else if (key.startsWith("url-")) {
      $("url-input").value = preset.url || "";
      $("url-input").dispatchEvent(new Event("input"));
    }
    showToast("Sample loaded. Click Analyze to inspect.", "info");
  }

  // Initialization
  function init() {
    // Sidebar & Jump Navigation
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((el) => {
      el.addEventListener("click", () => switchView(el.dataset.jump));
    });

    $("quick-email-btn").addEventListener("click", () => switchView("email"));
    $("open-sidebar-btn").addEventListener("click", openSidebar);
    $("close-sidebar-btn").addEventListener("click", closeSidebar);
    $("sidebar-backdrop").addEventListener("click", closeSidebar);

    // Counters
    bindCounter($("email-content"), $("email-counter"), 20000);
    bindCounter($("sms-content"), $("sms-counter"), 2000);
    bindCounter($("url-input"), $("url-counter"), 2048);

    // Forms
    $("email-form").addEventListener("submit", handleEmailSubmit);
    $("sms-form").addEventListener("submit", handleSmsSubmit);
    $("url-form").addEventListener("submit", handleUrlSubmit);

    // Clear buttons
    $("email-clear-btn").addEventListener("click", () => {
      $("email-sender").value = "";
      $("email-subject").value = "";
      $("email-content").value = "";
      $("email-content").dispatchEvent(new Event("input"));
      $("email-inline-result").replaceChildren();
    });
    $("sms-clear-btn").addEventListener("click", () => {
      $("sms-content").value = "";
      $("sms-content").dispatchEvent(new Event("input"));
      $("sms-inline-result").replaceChildren();
    });
    $("url-clear-btn").addEventListener("click", () => {
      $("url-input").value = "";
      $("url-input").dispatchEvent(new Event("input"));
      $("url-inline-result").replaceChildren();
    });

    // Presets
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
    });

    // Refresh & Filters
    $("refresh-dashboard-btn").addEventListener("click", loadDashboard);
    $("refresh-history-btn").addEventListener("click", loadHistory);
    $("history-type-filter").addEventListener("change", loadHistory);
    $("history-risk-filter").addEventListener("change", loadHistory);

    // Checklist reset
    $("reset-checklist-btn").addEventListener("click", () => {
      document.querySelectorAll("#safety-checklist input[type='checkbox']").forEach((cb) => {
        cb.checked = false;
      });
      showToast("Safety checklist reset.", "info");
    });

    // Boot checks
    checkHealth();
    loadDashboard();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

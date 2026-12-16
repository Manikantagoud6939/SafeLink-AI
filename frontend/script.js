/**
 * SafeLink AI Frontend Controller (v2.0)
 * Security: All API responses and user text are rendered via textContent / TextNodes
 * to prevent DOM XSS. Zero raw HTML interpolation is used.
 */
(function () {
  "use strict";

  const I18N = window.SafeLinkI18N;
  let currentLang = localStorage.getItem("safelink_lang") || "en";
  if (!["en", "hi", "te"].includes(currentLang)) currentLang = "en";

  let currentView = "overview";
  let selectedQrFile = null;

  const VIEW_TITLE_KEYS = {
    overview: ["title_overview", "sub_overview"],
    email: ["title_email", "sub_email"],
    sms: ["title_sms", "sub_sms"],
    url: ["title_url", "sub_url"],
    qr: ["title_qr", "sub_qr"],
    history: ["title_history", "sub_history"],
    analytics: ["title_analytics", "sub_analytics"],
    reports: ["title_reports", "sub_reports"],
    language: ["title_language", "sub_language"],
    privacy: ["title_privacy", "sub_privacy"],
    about: ["title_about", "sub_about"],
  };

  const SAMPLE_PRESETS = {
    "email-phish": {
      sender: "Microsoft 365 Security <alert@micros0ft-login-verify.xyz>",
      subject: "URGENT: Your Microsoft 365 password expires in 2 hours - Verify Account",
      content:
        "Dear User,\n\nURGENT: Unusual sign-in activity detected. Your ACCOUNT BLOCKED notice takes effect in 2 hours unless you VERIFY ACCOUNT and confirm your PASSWORD and OTP immediately.\n\nCLICK HERE: http://micros0ft-login-verify.xyz/oauth2/signin?session=8921\n\nMicrosoft Account Team",
    },
    "email-bec": {
      sender: "Executive Director <director@gmail.com>",
      subject: "Urgent Microsoft Vendor Wire Transfer Today",
      content:
        "Hi,\n\nI am in a board meeting and cannot take calls. Please process an urgent wire transfer of $14,850 to our updated bank account today and buy 5 Apple gift cards. Keep this confidential.",
    },
    "email-safe": {
      sender: "Engineering Weekly <digest@contoso.com>",
      subject: "Weekly Project Sync Notes & Azure Docs",
      content:
        "Hello team,\n\nThanks for joining today's sprint planning meeting. Please review the updated architecture guide on https://learn.microsoft.com/en-us/azure/ before Friday.\n\nBest regards,\nAlex",
    },
    "sms-otp": {
      content:
        "URGENT KYC UPDATE: Your SBI account is ACCOUNT BLOCKED today. Complete BANK VERIFICATION and reply with your 6-digit OTP immediately at http://bit.ly/3xVerifyBank",
    },
    "sms-delivery": {
      content:
        "USPS Parcel Notice: Package delivery failed due to unpaid $2.99 customs fee. Update payment within 12 hours at http://parcel-redelivery-fee.click/pay",
    },
    "sms-prize": {
      content:
        "WINNER! You WON A $1,000 cash reward! CLAIM NOW by confirming your card PIN at http://win-prize-claim.top/bonus",
    },
    "sms-safe": {
      content:
        "Your one-time verification code is 482910 for sign-in. Do NOT share this OTP with anyone, including bank staff.",
    },
    "url-phish": {
      url: "http://login.microsoftonline.com.verify-account-auth.xyz/common/oauth2/login",
    },
    "url-ip": {
      url: "http://198.51.100.42/banking/kyc-update/login",
    },
    "url-short": {
      url: "https://bit.ly/4kM365Verify",
    },
    "url-safe": {
      url: "https://learn.microsoft.com/en-us/entra/identity/",
    },
  };

  function $(id) {
    return document.getElementById(id);
  }

  function t(key) {
    return I18N ? I18N.t(currentLang, key) : key;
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
    if (score >= 61) return "#ef4444";
    if (score >= 31) return "#f59e0b";
    return "#10b981";
  }

  function localizedRiskLabel(level) {
    if (level === "High Risk") return t("risk_high");
    if (level === "Medium Risk") return t("risk_medium");
    return t("risk_low");
  }

  function formatTimestamp(isoString) {
    return isoString ? isoString.replace("T", " ").slice(0, 19) : "-";
  }

  function showToast(message, type) {
    const container = $("toast-container");
    const toast = createEl("div", "toast toast-" + (type || "info"), message);
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4200);
  }

  // Language application
  function applyLanguage(lang, notify) {
    currentLang = ["en", "hi", "te"].includes(lang) ? lang : "en";
    localStorage.setItem("safelink_lang", currentLang);
    $("topbar-lang-select").value = currentLang;

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.dataset.i18n;
      if (key) el.textContent = t(key);
    });

    document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.langChoice === currentLang);
    });

    const metaKeys = VIEW_TITLE_KEYS[currentView];
    if (metaKeys) {
      $("page-title").textContent = t(metaKeys[0]);
      $("page-subtitle").textContent = t(metaKeys[1]);
    }

    if (notify) showToast(t("toast_lang_changed"), "info");
  }

  // Navigation
  function switchView(viewName) {
    if (!VIEW_TITLE_KEYS[viewName]) return;
    currentView = viewName;

    document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
    const target = $("view-" + viewName);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });

    const keys = VIEW_TITLE_KEYS[viewName];
    $("page-title").textContent = t(keys[0]);
    $("page-subtitle").textContent = t(keys[1]);
    closeSidebar();

    if (viewName === "overview") loadDashboard();
    if (viewName === "history") loadHistory();
    if (viewName === "analytics") loadAnalytics();
    if (viewName === "reports") loadReports();
    if (viewName === "privacy") loadPrivacySettings();
    if (viewName === "about") loadIntegrationsStatus();
  }

  function openSidebar() {
    $("sidebar").classList.add("open");
    $("sidebar-backdrop").classList.add("open");
  }

  function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebar-backdrop").classList.remove("open");
  }

  function bindCounter(inputEl, counterEl, maxLen) {
    const update = () => {
      counterEl.textContent = inputEl.value.length.toLocaleString() + " / " + maxLen.toLocaleString();
    };
    inputEl.addEventListener("input", update);
    update();
  }

  async function apiRequest(url, options) {
    const opts = Object.assign({}, options || {});
    opts.headers = Object.assign({ "Accept-Language": currentLang }, opts.headers || {});
    const response = await fetch(url, opts);
    let data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      const msg =
        (data && (data.detail || data.error || data.message)) ||
        "Request failed (" + response.status + ")";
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
      text.textContent = "API Online (" + (data.ml_model_loaded ? "ML Active" : "Fallback") + ")";
    } catch (_) {
      dot.className = "status-dot offline";
      text.textContent = "API Disconnected";
    }
  }

  // Dashboard
  async function loadDashboard() {
    try {
      const data = await apiRequest("/api/dashboard");
      $("kpi-total").textContent = String(data.total_analyses ?? 0);
      $("kpi-phishing").textContent = String(data.phishing_detected ?? 0);
      $("kpi-legit").textContent = String(data.legitimate_messages ?? 0);
      $("kpi-high-urls").textContent = String(data.high_risk_urls ?? 0);
      $("kpi-medium").textContent = String(data.medium_risk_count ?? 0);
      $("kpi-low").textContent = String(data.low_risk_count ?? 0);
      $("avg-score-badge").textContent = "Avg Score: " + Math.round(data.average_risk_score ?? 0);

      drawDonutChart(data.low_risk_count ?? 0, data.medium_risk_count ?? 0, data.high_risk_count ?? 0);
      drawChannelBarChart(data.channel_breakdown || {});
      renderRecentTable($("dashboard-recent-tbody"), data.recent_analyses || [], false);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function drawDonutChart(low, medium, high) {
    const canvas = $("risk-donut-chart");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const r = 74;
    const lw = 22;

    ctx.clearRect(0, 0, w, h);
    const total = low + medium + high;
    const segments = [
      { label: t("risk_low") + " (0-30)", value: low, color: "#10b981" },
      { label: t("risk_medium") + " (31-60)", value: medium, color: "#f59e0b" },
      { label: t("risk_high") + " (61-100)", value: high, color: "#ef4444" },
    ];

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
      ctx.lineWidth = lw;
      ctx.stroke();
    } else {
      let start = -Math.PI / 2;
      segments.forEach((seg) => {
        if (seg.value <= 0) return;
        const slice = (seg.value / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, start + slice);
        ctx.strokeStyle = seg.color;
        ctx.lineWidth = lw;
        ctx.stroke();
        start += slice;
      });
    }

    ctx.fillStyle = "#ffffff";
    ctx.font = "700 26px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy - 8);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 12px Segoe UI, sans-serif";
    ctx.fillText(t("kpi_total"), cx, cy + 16);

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
      row.appendChild(left);
      row.appendChild(createEl("strong", "", seg.value + " (" + pct + "%)"));
      legend.appendChild(row);
    });
  }

  function drawChannelBarChart(breakdown) {
    const canvas = $("channel-bar-chart");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const channels = [
      { key: "email", label: "Email" },
      { key: "sms", label: "SMS" },
      { key: "url", label: "URL" },
      { key: "qr", label: "QR" },
    ];

    const padLeft = 40;
    const padRight = 18;
    const padTop = 24;
    const padBottom = 34;
    const plotW = w - padLeft - padRight;
    const plotH = h - padTop - padBottom;

    let maxVal = 1;
    channels.forEach((ch) => {
      const s = breakdown[ch.key] || { low: 0, medium: 0, high: 0 };
      const sum = (s.low || 0) + (s.medium || 0) + (s.high || 0);
      if (sum > maxVal) maxVal = sum;
    });
    const axisMax = maxVal <= 4 ? 4 : Math.ceil(maxVal / 4) * 4;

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
      ctx.lineTo(w - padRight, y);
      ctx.stroke();
      ctx.fillText(String(Math.round(axisMax * (1 - i / 4))), padLeft - 8, y);
    }

    const slotW = plotW / channels.length;
    const barW = Math.min(54, slotW * 0.48);

    channels.forEach((ch, idx) => {
      const s = breakdown[ch.key] || { low: 0, medium: 0, high: 0 };
      const segments = [
        { val: s.low || 0, color: "#10b981" },
        { val: s.medium || 0, color: "#f59e0b" },
        { val: s.high || 0, color: "#ef4444" },
      ];
      const total = segments.reduce((acc, seg) => acc + seg.val, 0);
      const x = padLeft + idx * slotW + (slotW - barW) / 2;
      let yCur = padTop + plotH;

      segments.forEach((seg) => {
        if (seg.val <= 0) return;
        const segH = (seg.val / axisMax) * plotH;
        yCur -= segH;
        ctx.fillStyle = seg.color;
        ctx.fillRect(x, yCur, barW, segH);
      });

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "600 12px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.fillText(ch.label, x + barW / 2, padTop + plotH + 10);

      ctx.fillStyle = "#ffffff";
      ctx.font = "600 11px Segoe UI, sans-serif";
      ctx.textBaseline = "bottom";
      ctx.fillText(String(total), x + barW / 2, yCur - 4);
    });
  }

  function renderRecentTable(tbody, rows, includeDelete) {
    tbody.replaceChildren();
    const cols = includeDelete ? 8 : 5;
    if (!rows || rows.length === 0) {
      const tr = createEl("tr");
      const td = createEl("td", "empty-cell", "No scans recorded yet.");
      td.colSpan = cols;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((item) => {
      const tr = createEl("tr");
      if (includeDelete) tr.appendChild(createEl("td", "", "#" + item.id));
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
      levelTd.appendChild(createEl("span", "risk-pill " + riskClass(item.risk_level), localizedRiskLabel(item.risk_level)));
      tr.appendChild(levelTd);

      if (includeDelete) tr.appendChild(createEl("td", "", item.indicator_count ?? 0));
      tr.appendChild(createEl("td", "", item.summary || "-"));

      if (includeDelete) {
        const actTd = createEl("td");
        const delBtn = createEl("button", "btn btn-danger-outline btn-sm", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", () => deleteHistoryRow(item.id));
        actTd.appendChild(delBtn);
        tr.appendChild(actTd);
      }

      tbody.appendChild(tr);
    });
  }

  // History & Privacy Actions
  async function loadHistory() {
    const channel = $("history-type-filter").value;
    const riskLevel = $("history-risk-filter").value;
    const params = new URLSearchParams({ limit: "50" });
    if (channel) params.set("analysis_type", channel);
    if (riskLevel) params.set("risk_level", riskLevel);

    try {
      const data = await apiRequest("/api/history?" + params.toString());
      renderRecentTable($("history-tbody"), data.items || [], true);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function deleteHistoryRow(id) {
    try {
      await apiRequest("/api/history/" + id, { method: "DELETE" });
      showToast("Deleted scan #" + id, "info");
      loadHistory();
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function clearAllHistory() {
    try {
      await apiRequest("/api/history", { method: "DELETE" });
      showToast(t("toast_history_cleared"), "success");
      loadHistory();
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Analytics & ML Evaluation
  async function loadAnalytics() {
    try {
      const [dash, evalData] = await Promise.all([
        apiRequest("/api/dashboard"),
        apiRequest("/api/model/evaluation"),
      ]);
      drawCategoryChart(dash.top_categories || []);
      renderMlEvaluation(evalData);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function drawCategoryChart(categories) {
    const canvas = $("category-bar-chart");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    if (!categories || categories.length === 0) {
      ctx.fillStyle = "#64748b";
      ctx.font = "13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Run scans to populate triggered threat category analytics.", w / 2, h / 2);
      return;
    }

    const maxCount = Math.max(1, ...categories.map((c) => c.count));
    const padLeft = 170;
    const padRight = 36;
    const rowH = Math.min(34, (h - 24) / categories.length);

    categories.forEach((item, idx) => {
      const y = 14 + idx * rowH;
      const barMaxW = w - padLeft - padRight;
      const barW = (item.count / maxCount) * barMaxW;

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "12px Segoe UI, sans-serif";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(String(item.category).slice(0, 24), padLeft - 10, y + 11);

      ctx.fillStyle = "#0078d4";
      ctx.fillRect(padLeft, y + 3, barW, 16);

      ctx.fillStyle = "#ffffff";
      ctx.textAlign = "left";
      ctx.fillText(String(item.count), padLeft + barW + 8, y + 11);
    });
  }

  function renderMlEvaluation(evalData) {
    const report = evalData.report || {};
    $("ml-model-name").textContent = report.model_name || "ML Classifier";
    $("ml-status-badge").textContent = evalData.ml_model_loaded ? "ML Active" : "Fallback Active";

    const metrics = report.test_metrics || {};
    const ds = report.dataset || {};
    const grid = $("ml-metrics-grid");
    grid.replaceChildren();

    const cards = [
      ["Accuracy", metrics.accuracy != null ? (metrics.accuracy * 100).toFixed(1) + "%" : "-"],
      ["Precision", metrics.precision != null ? (metrics.precision * 100).toFixed(1) + "%" : "-"],
      ["Recall", metrics.recall != null ? (metrics.recall * 100).toFixed(1) + "%" : "-"],
      ["F1-Score", metrics.f1_score != null ? (metrics.f1_score * 100).toFixed(1) + "%" : "-"],
      ["False Positive Rate", metrics.false_positive_rate != null ? (metrics.false_positive_rate * 100).toFixed(1) + "%" : "-"],
      ["Train / Test Rows", (ds.train_samples || 0) + " / " + (ds.test_samples || 0)],
    ];
    cards.forEach(([label, val]) => {
      const box = createEl("div", "metric-mini-card");
      box.appendChild(createEl("span", "metric-mini-label", label));
      box.appendChild(createEl("span", "metric-mini-val", val));
      grid.appendChild(box);
    });

    const cm = report.confusion_matrix || {};
    const cmBox = $("confusion-matrix-box");
    cmBox.replaceChildren();
    [
      ["True Negatives (Legit -> Legit)", cm.tn ?? "-"],
      ["False Positives (Legit -> Phish)", cm.fp ?? "-"],
      ["False Negatives (Phish -> Legit)", cm.fn ?? "-"],
      ["True Positives (Phish -> Phish)", cm.tp ?? "-"],
    ].forEach(([lbl, val]) => {
      const cell = createEl("div", "cm-cell");
      cell.appendChild(createEl("strong", "", val));
      cell.appendChild(createEl("span", "", lbl));
      cmBox.appendChild(cell);
    });

    const tbody = $("channel-eval-tbody");
    tbody.replaceChildren();
    const perCh = report.per_channel_test_metrics || {};
    Object.keys(perCh).forEach((ch) => {
      const m = perCh[ch];
      const tr = createEl("tr");
      tr.appendChild(createEl("td", "", ch.toUpperCase()));
      tr.appendChild(createEl("td", "", m.samples));
      tr.appendChild(createEl("td", "", (m.accuracy * 100).toFixed(1) + "%"));
      tr.appendChild(createEl("td", "", (m.precision * 100).toFixed(1) + "%"));
      tr.appendChild(createEl("td", "", (m.recall * 100).toFixed(1) + "%"));
      tr.appendChild(createEl("td", "", (m.f1_score * 100).toFixed(1) + "%"));
      tbody.appendChild(tr);
    });
  }

  // Reports, Privacy & Integrations
  async function loadReports() {
    try {
      const report = await apiRequest("/api/reports/summary");
      const tel = report.telemetry || {};
      const box = $("report-summary-cards");
      box.replaceChildren();
      [
        ["Total Telemetry Scans", tel.total_analyses ?? 0],
        ["Phishing Detected", tel.phishing_detected ?? 0],
        ["High-Risk URLs", tel.high_risk_urls ?? 0],
        ["Average Risk Score", tel.average_risk_score ?? 0],
        ["ML Test Accuracy", report.model_evaluation?.test_metrics ? (report.model_evaluation.test_metrics.accuracy * 100).toFixed(1) + "%" : "N/A"],
        ["Active Microsoft Links", "0 (Blueprint Ready)"],
      ].forEach(([lbl, val]) => {
        const c = createEl("div", "metric-mini-card");
        c.appendChild(createEl("span", "metric-mini-label", lbl));
        c.appendChild(createEl("span", "metric-mini-val", val));
        box.appendChild(c);
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function downloadJsonReport() {
    try {
      const data = await apiRequest("/api/reports/summary");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "safelink-ai-security-report.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("Security report downloaded.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function loadPrivacySettings() {
    try {
      const data = await apiRequest("/api/privacy/settings");
      $("privacy-store-toggle").checked = Boolean(data.store_history);
      const list = $("privacy-posture-list");
      list.replaceChildren();
      [
        ["Raw Message Storage", "Disabled — raw emails, SMS texts, and QR images are never saved in SQLite."],
        ["Rate Limiting", (data.rate_limit_enabled ? "Active" : "Disabled") + " (" + data.rate_limit_per_minute + " scan requests / minute / IP)"],
        ["Payload Size Limits", "JSON max " + Math.round(data.max_json_body_bytes / 1024) + " KB • QR image max " + Math.round(data.max_qr_image_bytes / (1024 * 1024)) + " MB"],
        ["Security Headers", "CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer"],
      ].forEach(([title, desc]) => {
        const item = createEl("div", "spec-item");
        item.appendChild(createEl("strong", "", title));
        item.appendChild(createEl("span", "", desc));
        list.appendChild(item);
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function loadIntegrationsStatus() {
    try {
      const data = await apiRequest("/api/integrations/status");
      const list = $("ms-integrations-list");
      list.replaceChildren();
      (data.microsoft?.services || []).forEach((svc) => {
        const row = createEl("div", "roadmap-item");
        row.appendChild(createEl("span", "roadmap-badge", svc.configured ? "Configured" : "Not Configured"));
        const info = createEl("div");
        info.appendChild(createEl("strong", "", svc.name + " (" + (svc.active ? "Active" : "Inactive") + ")"));
        info.appendChild(createEl("p", "", svc.purpose + " Auth: " + svc.auth_method));
        row.appendChild(info);
        list.appendChild(row);
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // XSS-Safe Highlighting Renderer
  function buildHighlightedTextNode(sourceText, highlights) {
    const container = createEl("div", "highlight-preview-box");
    const spans = [];

    (highlights?.keyword_spans || []).forEach((s) => {
      spans.push({ start: s.start, end: s.end, kind: "kw", title: s.category + ": " + s.label });
    });
    (highlights?.highlighted_urls || []).forEach((u) => {
      spans.push({
        start: u.start,
        end: u.end,
        kind: "url",
        defanged: u.defanged_url,
        title: u.risk_level + " (" + u.risk_score + "/100): " + (u.flags || []).slice(0, 2).join("; "),
      });
    });

    spans.sort((a, b) => a.start - b.start);
    let cursor = 0;

    spans.forEach((sp) => {
      if (sp.start < cursor || sp.end > sourceText.length) return;
      if (sp.start > cursor) {
        container.appendChild(document.createTextNode(sourceText.slice(cursor, sp.start)));
      }
      const mark = document.createElement("mark");
      mark.className = sp.kind === "url" ? "hl-url" : "hl-keyword";
      mark.title = sp.title || "";
      mark.textContent = sp.kind === "url" ? (sp.defanged || sourceText.slice(sp.start, sp.end)) : sourceText.slice(sp.start, sp.end);
      container.appendChild(mark);
      cursor = sp.end;
    });

    if (cursor < sourceText.length) {
      container.appendChild(document.createTextNode(sourceText.slice(cursor)));
    }
    return container;
  }

  // Result Builder
  function buildResultNode(result, originalText) {
    const wrapper = createEl("div");
    const hero = createEl("div", "result-hero-grid");

    // Gauge Card
    const gaugeCard = createEl("article", "card gauge-card");
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 180 180");
    svg.setAttribute("class", "gauge-svg");

    const r = 70;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - Math.min(100, Math.max(0, result.risk_score)) / 100);

    const track = document.createElementNS(svgNS, "circle");
    track.setAttribute("cx", "90");
    track.setAttribute("cy", "90");
    track.setAttribute("r", String(r));
    track.setAttribute("class", "gauge-track");

    const prog = document.createElementNS(svgNS, "circle");
    prog.setAttribute("cx", "90");
    prog.setAttribute("cy", "90");
    prog.setAttribute("r", String(r));
    prog.setAttribute("class", "gauge-progress");
    prog.setAttribute("stroke", riskColor(result.risk_score));
    prog.setAttribute("stroke-dasharray", String(circ));
    prog.setAttribute("stroke-dashoffset", String(circ));

    const scoreTxt = document.createElementNS(svgNS, "text");
    scoreTxt.setAttribute("x", "90");
    scoreTxt.setAttribute("y", "85");
    scoreTxt.setAttribute("text-anchor", "middle");
    scoreTxt.setAttribute("class", "gauge-score-text");
    scoreTxt.textContent = String(result.risk_score);

    const subTxt = document.createElementNS(svgNS, "text");
    subTxt.setAttribute("x", "90");
    subTxt.setAttribute("y", "109");
    subTxt.setAttribute("text-anchor", "middle");
    subTxt.setAttribute("class", "gauge-sub-text");
    subTxt.textContent = t("res_risk_score").toUpperCase();

    svg.appendChild(track);
    svg.appendChild(prog);
    svg.appendChild(scoreTxt);
    svg.appendChild(subTxt);
    requestAnimationFrame(() => prog.setAttribute("stroke-dashoffset", String(offset)));

    gaugeCard.appendChild(svg);
    gaugeCard.appendChild(
      createEl("span", "risk-pill " + riskClass(result.risk_level), result.risk_level_label || localizedRiskLabel(result.risk_level))
    );
    hero.appendChild(gaugeCard);

    // Summary Card (Explicitly separating Risk Score vs Model Confidence)
    const summaryCard = createEl("article", "card result-summary-card");
    summaryCard.appendChild(createEl("h2", "", (result.analysis_type || "").toUpperCase() + " — " + (result.prediction_label || result.prediction)));

    const pills = createEl("div", "result-metric-pills");
    const p1 = createEl("div", "metric-mini-card");
    p1.appendChild(createEl("span", "metric-mini-label", t("res_risk_score")));
    p1.appendChild(createEl("span", "metric-mini-val", result.risk_score + " / 100 (" + (result.risk_level_label || result.risk_level) + ")"));
    pills.appendChild(p1);

    const p2 = createEl("div", "metric-mini-card");
    p2.appendChild(createEl("span", "metric-mini-label", t("res_prediction")));
    p2.appendChild(createEl("span", "metric-mini-val", result.prediction_label || result.prediction || "-"));
    pills.appendChild(p2);

    const p3 = createEl("div", "metric-mini-card");
    p3.appendChild(createEl("span", "metric-mini-label", t("res_model_conf")));
    p3.appendChild(createEl("span", "metric-mini-val", result.model_confidence != null ? result.model_confidence + "% (calibrated prob.)" : "Fallback Mode"));
    pills.appendChild(p3);
    summaryCard.appendChild(pills);

    summaryCard.appendChild(createEl("p", "", result.summary));
    summaryCard.appendChild(createEl("div", "disclaimer-box", result.disclaimer));
    hero.appendChild(summaryCard);
    wrapper.appendChild(hero);

    // QR Decoded Destination Banner
    if (result.qr_details) {
      const qrCard = createEl("article", "card", null);
      qrCard.style.marginBottom = "18px";
      qrCard.appendChild(createEl("h2", "", t("res_qr_dest")));
      qrCard.appendChild(createEl("p", "mono-code", result.qr_details.defanged_destination));
      qrCard.appendChild(createEl("div", "safety-callout", result.qr_details.safety_warning));
      wrapper.appendChild(qrCard);
    }

    // Keyword Highlighting Preview
    if (originalText && result.highlights) {
      const hlCard = createEl("article", "card");
      hlCard.style.marginBottom = "18px";
      hlCard.appendChild(createEl("h2", "", t("res_highlights")));

      const chips = createEl("div", "kw-chip-list");
      (result.highlights.highlighted_keywords || []).forEach((kw) => {
        chips.appendChild(createEl("span", "badge badge-neutral", kw.keyword + " (" + kw.count + ")"));
      });
      if ((result.highlights.highlighted_keywords || []).length === 0 && (result.highlights.highlighted_urls || []).length === 0) {
        chips.appendChild(createEl("span", "badge badge-neutral", "No suspicious keywords or URLs flagged"));
      }
      hlCard.appendChild(chips);
      hlCard.appendChild(buildHighlightedTextNode(originalText, result.highlights));
      wrapper.appendChild(hlCard);
    }

    // Reasons + Recommendations
    const cols = createEl("div", "result-columns");
    const reasonsCard = createEl("article", "card");
    reasonsCard.appendChild(createEl("h2", "", t("res_reasons")));
    const rList = createEl("div", "reason-list");
    rList.style.marginTop = "12px";

    (result.reasons || []).forEach((reason) => {
      const sev = (reason.severity || "low").toLowerCase();
      const item = createEl("div", "reason-item sev-" + sev);
      const head = createEl("div", "reason-head");
      head.appendChild(createEl("span", "reason-title", "[" + (reason.category_label || reason.category) + "] " + reason.title));
      head.appendChild(createEl("span", "reason-weight", (reason.score_impact > 0 ? "+" + reason.score_impact + " • " : "") + sev.toUpperCase()));
      item.appendChild(head);
      item.appendChild(createEl("p", "reason-desc", reason.description || ""));
      rList.appendChild(item);
    });
    reasonsCard.appendChild(rList);
    cols.appendChild(reasonsCard);

    const recCard = createEl("article", "card");
    recCard.appendChild(createEl("h2", "", t("res_recommendations")));
    const aList = createEl("ul", "action-list");
    aList.style.marginTop = "12px";
    (result.recommendations || []).forEach((rec) => {
      const li = createEl("li");
      li.appendChild(createEl("span", "action-bullet", "✓"));
      li.appendChild(createEl("span", "", rec));
      aList.appendChild(li);
    });
    recCard.appendChild(aList);
    cols.appendChild(recCard);
    wrapper.appendChild(cols);

    // Extracted URLs Table
    if (result.urls_analyzed && result.urls_analyzed.length > 0) {
      const urlCard = createEl("article", "card");
      urlCard.appendChild(createEl("h2", "", t("res_urls")));
      const tw = createEl("div", "table-wrap");
      const table = createEl("table", "data-table");
      const thead = createEl("thead");
      const htr = createEl("tr");
      ["Defanged URL", "Domain", "HTTPS Note", "Shortener", "Score", "Findings"].forEach((c) => htr.appendChild(createEl("th", "", c)));
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = createEl("tbody");
      result.urls_analyzed.forEach((u) => {
        const tr = createEl("tr");
        tr.appendChild(createEl("td", "mono-code", u.defanged_url || "-"));
        tr.appendChild(createEl("td", "", u.domain || "-"));
        tr.appendChild(createEl("td", "", u.https_note || (u.uses_https ? "HTTPS" : "HTTP")));
        tr.appendChild(createEl("td", "", u.is_shortened ? "Yes" : "No"));
        const sTd = createEl("td");
        sTd.appendChild(createEl("span", "risk-pill " + riskClass(u.risk_level), u.risk_score + "/100"));
        tr.appendChild(sTd);
        tr.appendChild(createEl("td", "", u.flags && u.flags.length ? u.flags.join("; ") : "No anomalies"));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tw.appendChild(table);
      urlCard.appendChild(tw);
      wrapper.appendChild(urlCard);
    }

    return wrapper;
  }

  function setButtonLoading(btn, loading) {
    const spinner = btn.querySelector(".btn-spinner");
    btn.disabled = loading;
    if (spinner) spinner.hidden = !loading;
  }

  // Form Handlers
  async function handleEmailSubmit(e) {
    e.preventDefault();
    const content = $("email-content").value.trim();
    const subject = $("email-subject").value.trim();
    const sender = $("email-sender").value.trim();
    if (!content) return showToast(t("err_empty_email"), "error");

    const btn = $("email-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, subject, sender, language: currentLang }),
      });
      const combinedHighlightText = (subject ? subject + "\n" : "") + content;
      const slot = $("email-inline-result");
      slot.replaceChildren(buildResultNode(result, combinedHighlightText));
      slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast(result.risk_level_label + " (" + result.risk_score + "/100)", "success");
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleSmsSubmit(e) {
    e.preventDefault();
    const content = $("sms-content").value.trim();
    if (!content) return showToast(t("err_empty_sms"), "error");

    const btn = $("sms-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/sms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, language: currentLang }),
      });
      const slot = $("sms-inline-result");
      slot.replaceChildren(buildResultNode(result, content));
      slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast(result.risk_level_label + " (" + result.risk_score + "/100)", "success");
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleUrlSubmit(e) {
    e.preventDefault();
    const url = $("url-input").value.trim();
    if (!url) return showToast(t("err_empty_url"), "error");

    const btn = $("url-submit-btn");
    setButtonLoading(btn, true);
    try {
      const result = await apiRequest("/api/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, language: currentLang }),
      });
      const slot = $("url-inline-result");
      slot.replaceChildren(buildResultNode(result, null));
      slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast(result.risk_level_label + " (" + result.risk_score + "/100)", "success");
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  function selectQrFile(file) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      showToast("QR image exceeds 2 MB size limit.", "error");
      return;
    }
    selectedQrFile = file;
    $("qr-file-meta").textContent = file.name + " (" + Math.round(file.size / 1024) + " KB)";
    const reader = new FileReader();
    reader.onload = (ev) => {
      $("qr-preview-img").src = ev.target.result;
      $("qr-preview-box").hidden = false;
    };
    reader.readAsDataURL(file);
  }

  async function handleQrSubmit(e) {
    e.preventDefault();
    if (!selectedQrFile) return showToast(t("err_no_qr_file"), "error");

    const btn = $("qr-submit-btn");
    setButtonLoading(btn, true);
    try {
      const fd = new FormData();
      fd.append("file", selectedQrFile);
      fd.append("language", currentLang);
      const result = await apiRequest("/api/analyze/qr", { method: "POST", body: fd });
      const slot = $("qr-inline-result");
      slot.replaceChildren(buildResultNode(result, null));
      slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast(result.risk_level_label + " (" + result.risk_score + "/100)", "success");
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function loadSampleQr(assetPath, fileName) {
    try {
      const resp = await fetch(assetPath);
      const blob = await resp.blob();
      const file = new File([blob], fileName, { type: "image/png" });
      selectQrFile(file);
      showToast(t("toast_sample_loaded"), "info");
    } catch (err) {
      showToast("Unable to load sample QR image: " + err.message, "error");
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
    showToast(t("toast_sample_loaded"), "info");
  }

  function init() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((el) => {
      el.addEventListener("click", () => switchView(el.dataset.jump));
    });
    $("quick-scan-btn").addEventListener("click", () => switchView("email"));
    $("open-sidebar-btn").addEventListener("click", openSidebar);
    $("close-sidebar-btn").addEventListener("click", closeSidebar);
    $("sidebar-backdrop").addEventListener("click", closeSidebar);

    // Language controls
    $("topbar-lang-select").addEventListener("change", (e) => applyLanguage(e.target.value, true));
    document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
      btn.addEventListener("click", () => applyLanguage(btn.dataset.langChoice, true));
    });

    // Counters
    bindCounter($("email-content"), $("email-counter"), 20000);
    bindCounter($("sms-content"), $("sms-counter"), 2000);
    bindCounter($("url-input"), $("url-counter"), 2048);

    // Forms
    $("email-form").addEventListener("submit", handleEmailSubmit);
    $("sms-form").addEventListener("submit", handleSmsSubmit);
    $("url-form").addEventListener("submit", handleUrlSubmit);
    $("qr-form").addEventListener("submit", handleQrSubmit);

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
    $("qr-clear-btn").addEventListener("click", () => {
      selectedQrFile = null;
      $("qr-file-input").value = "";
      $("qr-preview-box").hidden = true;
      $("qr-file-meta").textContent = "PNG, JPEG, WEBP, BMP, GIF • Max 2 MB";
      $("qr-inline-result").replaceChildren();
    });

    // QR upload + drag & drop
    $("qr-file-input").addEventListener("change", (e) => selectQrFile(e.target.files[0]));
    const drop = $("qr-dropzone");
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("dragover"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("dragover"));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      drop.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) selectQrFile(e.dataTransfer.files[0]);
    });
    $("demo-qr-phish-btn").addEventListener("click", () => loadSampleQr("/static/demo_qr_phish.png", "demo_qr_phish.png"));
    $("demo-qr-safe-btn").addEventListener("click", () => loadSampleQr("/static/demo_qr_safe.png", "demo_qr_safe.png"));

    // Presets
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
    });

    // History, Reports, Privacy
    $("refresh-dashboard-btn").addEventListener("click", loadDashboard);
    $("refresh-history-btn").addEventListener("click", loadHistory);
    $("history-type-filter").addEventListener("change", loadHistory);
    $("history-risk-filter").addEventListener("change", loadHistory);
    $("clear-history-btn").addEventListener("click", clearAllHistory);
    $("privacy-clear-btn").addEventListener("click", clearAllHistory);
    $("download-report-btn").addEventListener("click", downloadJsonReport);

    $("privacy-store-toggle").addEventListener("change", async (e) => {
      try {
        await apiRequest("/api/privacy/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ store_history: e.target.checked }),
        });
        showToast(t("toast_privacy_saved"), "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    applyLanguage(currentLang, false);
    checkHealth();
    loadDashboard();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

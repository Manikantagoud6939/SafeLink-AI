/**
 * SafeLink Enterprise Cybersecurity Frontend Controller (v5.0)
 * Security: All API responses and user text are strictly rendered via textContent / TextNodes
 * to prevent DOM XSS. Zero innerHTML or eval is used anywhere.
 */
(function () {
  "use strict";

  const I18N = window.SafeLinkI18N;

  function readStorage(key, fallback) {
    try {
      return localStorage.getItem(key) || fallback;
    } catch (_) {
      return fallback;
    }
  }

  function writeStorage(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (_) {
      // Ignore restricted storage environments
    }
  }

  let currentLang = readStorage("safelink_lang", "en");
  if (!["en", "hi", "te"].includes(currentLang)) currentLang = "en";

  let currentTheme = readStorage("safelink_theme", "dark");
  if (!["dark", "light", "high-contrast"].includes(currentTheme)) currentTheme = "dark";

  let currentView = "overview";
  let selectedQrFile = null;
  let cameraStream = null;
  let cameraScanTimer = null;
  let lastDashboardData = null;
  let lastLiveTelemetry = null;
  let lastCategoryData = [];
  let notifications = [];
  let unreadNotifs = 0;

  // Interactive chart hit maps for mouseover tooltips
  let activityHitPoints = [];
  let analyticsActivityHits = [];
  let donutHitSegments = [];
  let analyticsUrlDonutHits = [];
  let dashCategoryHits = [];
  let channelHitBars = [];
  let analyticsChannelHits = [];
  let analyticsMsgHitBars = [];
  let categoryHitBars = [];
  let lastAnalyticsData = null;

  const VIEW_TITLE_KEYS = {
    overview: ["title_overview", "sub_overview"],
    url: ["title_url", "sub_url"],
    email: ["title_email", "sub_email"],
    sms: ["title_sms", "sub_sms"],
    qr: ["title_qr", "sub_qr"],
    analytics: ["title_analytics", "sub_analytics"],
    history: ["title_history", "sub_history"],
    reports: ["title_reports", "sub_reports"],
    settings: ["title_settings", "sub_settings"],
    help: ["title_help", "sub_help"],
    domain: ["title_domain", "sub_domain"],
    "email-auth": ["title_email_auth", "sub_email_auth"],
    screenshot: ["title_screenshot", "sub_screenshot"],
    call: ["title_call", "sub_call"],
    upi: ["title_upi", "sub_upi"],
    "job-lottery": ["title_job_lottery", "sub_job_lottery"],
    feedback: ["title_feedback", "sub_feedback"],
    admin: ["title_admin", "sub_admin"],
    "threat-map": ["title_threat_map", "sub_threat_map"],
    investigation: ["title_investigation", "sub_investigation"],
    "safety-center": ["title_safety_center", "sub_safety_center"],
    training: ["title_training", "sub_training"],
    "threat-graph": ["title_threat_graph", "sub_threat_graph"],
    "brand-protection": ["title_brand_protection", "sub_brand_protection"],
    "incident-response": ["title_incident_response", "sub_incident_response"],
    "security-health": ["title_security_health", "sub_security_health"],
    alerts: ["title_alerts", "sub_alerts"],
    "evidence-locker": ["title_evidence_locker", "sub_evidence_locker"],
    compare: ["title_compare", "sub_compare"],
    integrations: ["title_integrations", "sub_integrations"],
    "xai-studio": ["title_xai_studio", "sub_xai_studio"],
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
        "URGENT KYC UPDATE: Your ACCOUNT BLOCKED warning is active. BANK VERIFICATION required immediately. Share your 6-digit OTP at http://bit.ly/bank-kyc-fix",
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

  function setText(id, value) {
    const el = $(id);
    if (el) el.textContent = String(value);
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

  function severityClass(tierOrLevel, score) {
    if (tierOrLevel === "Critical Risk" || (score != null && score >= 85)) return "risk-critical";
    if (tierOrLevel === "High Risk" || (score != null && score >= 61)) return "risk-high";
    if (tierOrLevel === "Suspicious" || tierOrLevel === "Medium Risk" || (score != null && score >= 31)) {
      return "risk-medium";
    }
    if (tierOrLevel === "Unverified") return "risk-unverified";
    return "risk-low";
  }

  function localizedSeverityLabel(item) {
    if (item && item.risk_classification) return item.risk_classification;
    if (item && item.severity_tier_label) return item.severity_tier_label;
    if (item && item.severity_tier === "Unverified") return "UNVERIFIED";
    const score = item && item.risk_score != null ? Number(item.risk_score) : null;
    if (score != null && score >= 85) return "CRITICAL";
    const lvl = item ? item.risk_level : "";
    if (lvl === "High Risk") return "HIGH RISK";
    if (lvl === "Medium Risk") return "SUSPICIOUS";
    return "VERIFIED SAFE";
  }

  function riskColor(score, severityTier) {
    if (severityTier === "Unverified") return "#A3A3A3";
    if (score >= 85) return "#F87171";
    if (score >= 61) return "#F87171";
    if (score >= 31) return "#FACC15";
    return "#4ADE80";
  }

  function getThemeChartPalette() {
    const styles = getComputedStyle(document.documentElement);
    return {
      grid: styles.getPropertyValue("--chart-grid").trim() || "rgba(148, 163, 184, 0.16)",
      label: styles.getPropertyValue("--chart-label").trim() || "#cbd5e1",
      muted: styles.getPropertyValue("--chart-muted").trim() || "#94a3b8",
      primary: styles.getPropertyValue("--text-primary").trim() || "#ffffff",
    };
  }

  function formatTimestamp(isoString) {
    return isoString ? isoString.replace("T", " ").slice(0, 19) : "-";
  }

  function showToast(message, type) {
    const container = $("toast-container");
    if (!container) return;
    const toast = createEl("div", "toast toast-" + (type || "info"), message);
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4200);
  }

  // Notification Center (Strictly Real Session / SQLite Events)
  function pushNotification(title, body, severity) {
    notifications.unshift({
      title,
      body,
      severity: severity || "info",
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    });
    notifications = notifications.slice(0, 12);
    unreadNotifs += 1;
    renderNotifications();
  }

  function renderNotifications() {
    const badge = $("notif-count-badge");
    const list = $("notif-list");
    if (badge) {
      badge.textContent = String(unreadNotifs);
      badge.hidden = unreadNotifs === 0;
    }
    if (!list) return;
    list.replaceChildren();
    if (notifications.length === 0) {
      list.appendChild(createEl("div", "notif-item", "No threat notifications in this session yet."));
      return;
    }
    notifications.forEach((n) => {
      const box = createEl("div", "notif-item");
      box.appendChild(createEl("strong", "", n.title + " • " + n.time));
      box.appendChild(createEl("span", "", n.body));
      list.appendChild(box);
    });
  }

  // Theme Switching (Dark Navy / Light Enterprise / High Contrast)
  function applyTheme(theme, notify) {
    currentTheme = ["dark", "light", "high-contrast"].includes(theme) ? theme : "dark";
    document.documentElement.dataset.theme = currentTheme;
    writeStorage("safelink_theme", currentTheme);

    const sun = $("theme-icon-sun");
    const moon = $("theme-icon-moon");
    if (sun && moon) {
      sun.hidden = currentTheme === "light";
      moon.hidden = currentTheme !== "light";
    }

    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.themeChoice === currentTheme);
    });

    if (lastDashboardData) redrawOverviewCharts();
    if (currentView === "analytics" && lastAnalyticsData) {
      redrawAnalyticsCharts();
    }
    if (notify) showToast(t("toast_theme_changed"), "info");
  }

  // Language Application
  function applyLanguage(lang, notify) {
    currentLang = ["en", "hi", "te"].includes(lang) ? lang : "en";
    writeStorage("safelink_lang", currentLang);
    const topbarLang = $("topbar-lang-select");
    if (topbarLang) topbarLang.value = currentLang;

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.dataset.i18n;
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.dataset.i18nPlaceholder;
      if (key) el.setAttribute("placeholder", t(key));
    });

    document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.langChoice === currentLang);
    });

    const metaKeys = VIEW_TITLE_KEYS[currentView];
    if (metaKeys) {
      setText("page-title", t(metaKeys[0]));
      setText("page-subtitle", t(metaKeys[1]));
    }

    if (lastDashboardData) {
      redrawOverviewCharts();
      renderDashboardAlerts(lastDashboardData.recent_threats || []);
      renderRecentTable($("dashboard-recent-tbody"), lastDashboardData.recent_analyses || [], false);
    }
    if (currentView === "analytics" && lastAnalyticsData) redrawAnalyticsCharts();
    if (currentView === "history") loadHistory();
    if (currentView === "reports") loadReports();
    if (window.SafeLinkNext && window.SafeLinkNext.onLangChange) window.SafeLinkNext.onLangChange();
    if (notify) showToast(t("toast_lang_changed"), "info");
  }

  // Navigation & Collapsible Sidebar
  function switchView(viewName) {
    if (!VIEW_TITLE_KEYS[viewName]) return;
    if (currentView === "qr" && viewName !== "qr") stopCameraScanner();

    currentView = viewName;
    document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
    const target = $("view-" + viewName);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });

    const keys = VIEW_TITLE_KEYS[viewName];
    setText("page-title", t(keys[0]));
    setText("page-subtitle", t(keys[1]));
    closeSidebar();

    if (viewName === "overview") loadDashboard();
    if (viewName === "analytics") loadAnalytics();
    if (viewName === "history") loadHistory();
    if (viewName === "reports") loadReports();
    if (viewName === "settings") loadPrivacySettings();
    if (viewName === "help") loadHelpSupport();
    if (viewName === "admin" && window.SafeLinkV2) window.SafeLinkV2.loadAdminDashboard();
    if (window.SafeLinkNext && window.SafeLinkNext.onViewChange) window.SafeLinkNext.onViewChange(viewName);
    if (window.SafeLinkV3 && window.SafeLinkV3.onViewChange) window.SafeLinkV3.onViewChange(viewName);
    if (window.SafeLinkHybrid && window.SafeLinkHybrid.onViewChange) window.SafeLinkHybrid.onViewChange(viewName);
    if (window.SafeLinkThreatMap && window.SafeLinkThreatMap.onViewChange) window.SafeLinkThreatMap.onViewChange(viewName);
  }

  function openSidebar() {
    const sb = $("sidebar");
    const bd = $("sidebar-backdrop");
    if (sb) sb.classList.add("open");
    if (bd) bd.classList.add("open");
  }

  function closeSidebar() {
    const sb = $("sidebar");
    const bd = $("sidebar-backdrop");
    if (sb) sb.classList.remove("open");
    if (bd) bd.classList.remove("open");
  }

  function toggleSidebarCollapse() {
    const sb = $("sidebar");
    if (!sb) return;
    const isCollapsed = sb.classList.toggle("collapsed");
    writeStorage("safelink_sidebar_collapsed", isCollapsed ? "1" : "0");
  }

  function bindCounter(inputEl, counterEl, maxLen) {
    if (!inputEl || !counterEl) return;
    const update = () => {
      counterEl.textContent = inputEl.value.length.toLocaleString() + " / " + maxLen.toLocaleString();
    };
    inputEl.addEventListener("input", update);
    update();
  }

  let activeScanStageTimer = null;

  function renderLoadingSkeleton(slot, statusText) {
    if (!slot) return;
    if (activeScanStageTimer) {
      window.clearInterval(activeScanStageTimer);
      activeScanStageTimer = null;
    }

    const stages = [
      "1. Input validation",
      "2. Text and content analysis",
      "3. Suspicious keyword identification",
      "4. URL extraction",
      "5. Domain intelligence checks",
      "6. ML model evaluation",
      "7. Risk score calculation",
      "8. Result generation",
    ];

    const card = createEl("article", "card skeleton-card hp-ai-scanner");
    const particles = createEl("div", "hp-scan-particles");
    particles.setAttribute("aria-hidden", "true");
    ["hp-p1", "hp-p2", "hp-p3", "hp-p4"].forEach((pCls) => particles.appendChild(createEl("span", `hp-particle ${pCls}`)));
    card.appendChild(particles);

    const consoleGrid = createEl("div", "ai-scan-console");

    const ringWrap = createEl("div", "ai-scan-ring-wrap");
    ringWrap.setAttribute("aria-hidden", "true");
    ringWrap.appendChild(createEl("div", "hp-radar-beam"));
    ringWrap.appendChild(createEl("div", "ai-ring ai-ring-outer"));
    ringWrap.appendChild(createEl("div", "ai-ring ai-ring-mid"));
    ringWrap.appendChild(createEl("div", "ai-ring ai-ring-inner"));
    const shieldImg = document.createElement("img");
    shieldImg.src = "/static/safelink-logo.svg?v=12.0.0";
    shieldImg.alt = "";
    shieldImg.className = "hp-scanner-shield";
    ringWrap.appendChild(shieldImg);

    const right = createEl("div");
    const sweepLbl = createEl("div", "scan-sweep-label", statusText || stages[0] + "...");
    right.appendChild(sweepLbl);
    right.appendChild(
      createEl(
        "div",
        "scan-honest-note",
        "Awaiting real backend response — individual stages are queued until the server completes analysis."
      )
    );
    const track = createEl("div", "scan-sweep-track");
    track.appendChild(createEl("div", "scan-sweep-bar"));
    right.appendChild(track);

    const list = createEl("ul", "ai-stages-list");
    const stageNodes = stages.map((label, idx) => {
      const li = createEl("li", "ai-stage-item" + (idx === 0 ? " active" : ""));
      li.appendChild(createEl("span", "ai-stage-dot"));
      li.appendChild(createEl("span", "", label));
      list.appendChild(li);
      return li;
    });
    right.appendChild(list);

    consoleGrid.appendChild(ringWrap);
    consoleGrid.appendChild(right);
    card.appendChild(consoleGrid);
    card.appendChild(createEl("div", "skeleton-line w-70"));
    card.appendChild(createEl("div", "skeleton-line w-100"));
    slot.replaceChildren(card);
    if (window.SafeLinkNext && window.SafeLinkNext.attachAiBrainCanvas) {
      window.SafeLinkNext.attachAiBrainCanvas(card);
    }

    let stageIdx = 0;
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!prefersReduced) {
      activeScanStageTimer = window.setInterval(() => {
        if (!card.isConnected) {
          window.clearInterval(activeScanStageTimer);
          activeScanStageTimer = null;
          return;
        }
        stageIdx = (stageIdx + 1) % stages.length;
        stageNodes.forEach((node, i) => node.classList.toggle("active", i === stageIdx));
        sweepLbl.textContent = stages[stageIdx] + "...";
      }, 650);
    }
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
    const sysDot = $("sys-dot-api");
    const text = $("api-status-text");
    setText("sys-posture-text", "Checking...");
    setText("sys-ai-text", "Initializing...");
    setText("sys-intel-text", "Checking...");

    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timeoutId = controller ? window.setTimeout(() => controller.abort(), 8000) : null;
    try {
      const resp = await fetch("/api/health", controller ? { signal: controller.signal } : undefined);
      if (timeoutId) window.clearTimeout(timeoutId);
      if (!resp.ok) throw new Error("Health HTTP " + resp.status);
      const data = await resp.json();

      const sysStatus = data.system_status || (data.status === "healthy" ? "Online" : "Degraded");
      const dotClass = sysStatus === "Online" ? "status-dot online" : "status-dot degraded";
      if (dot) dot.className = dotClass;
      if (sysDot) sysDot.className = dotClass;
      if (text) text.textContent = sysStatus + " (" + (data.ai_engine_status || (data.ml_model_loaded ? "Ready" : "Rule-Based")) + ")";

      const modelShort = data.model_name ? String(data.model_name).split(" (")[0] : "Heuristic";
      const aiLabel =
        data.ai_engine_status === "Ready"
          ? "Ready • " + modelShort
          : (data.ai_engine_status || (data.ml_model_loaded ? "Ready" : "Rule-Based"));
      setText(
        "hero-engine-badge",
        data.ml_model_loaded
          ? "AI Engine Ready • " + modelShort + " + Heuristic Defense"
          : "Rule-Based Heuristic Defense Active"
      );
      setText("sys-posture-text", sysStatus);
      setText("sys-ai-text", aiLabel);
      setText("sys-intel-text", data.threat_intel_status || (data.threat_intel_configured ? "Connected" : "Offline Lexical Mode"));
      setText("sys-checked-at", data.checked_at ? data.checked_at.replace("T", " ").slice(0, 19) + " UTC" : "Just now");

      try {
        const privStatus = await apiRequest("/api/privacy/settings");
        setText(
          "sys-privacy-text",
          privStatus.store_history ? "Zero Raw Text • SQLite Summaries" : "In-Memory Only (Zero Storage)"
        );
      } catch (_) {
        // Non-fatal privacy label enrichment
      }
    } catch (_) {
      if (timeoutId) window.clearTimeout(timeoutId);
      if (dot) dot.className = "status-dot offline";
      if (sysDot) sysDot.className = "status-dot offline";
      if (text) text.textContent = "Offline";
      setText("hero-engine-badge", "Backend Offline");
      setText("sys-posture-text", "Offline");
      setText("sys-ai-text", "Unavailable");
      setText("sys-intel-text", "Unavailable");
      setText("sys-checked-at", "Unreachable");
    }
  }

  // Dashboard & Interactive Charts
  function redrawOverviewCharts() {
    if (!lastDashboardData) return;
    const liveOk = Boolean(lastLiveTelemetry && lastLiveTelemetry.live_feed_connected);
    const hasPersonal = Number(lastDashboardData.total_analyses || 0) > 0;

    if (!(lastDashboardData.activity_series || []).length && liveOk && (lastLiveTelemetry.timeline || []).length) {
      activityHitPoints = drawActivityLineChartOn(
        "activity-line-chart",
        lastLiveTelemetry.timeline.map((t) => ({ date: String(t.year), total: Number(t.count || 0), threats: Number(t.count || 0) }))
      );
    } else {
      activityHitPoints = drawActivityLineChartOn("activity-line-chart", lastDashboardData.activity_series || []);
    }

    if (!hasPersonal && liveOk) {
      const rw = Number(lastLiveTelemetry.ransomware_linked || 0);
      const totalEv = Number(lastLiveTelemetry.recorded_events || 0);
      const feodoCnt = (lastLiveTelemetry.feeds || []).reduce(
        (acc, f) => acc + (String(f.name || "").includes("Feodo") ? Number(f.count || 0) : 0),
        0
      );
      const otherCve = Math.max(0, totalEv - rw - feodoCnt);
      donutHitSegments = drawDonutChartOn("risk-donut-chart", "donut-legend", [
        { label: "Exploited CVEs", value: otherCve, color: "#FACC15" },
        { label: "Ransomware-Linked", value: rw, color: "#F87171" },
        { label: "Botnet C2 (Feodo)", value: feodoCnt, color: "#22D3EE" },
      ], "Global Live");
    } else {
      donutHitSegments = drawDonutChartOn("risk-donut-chart", "donut-legend", [
        { label: t("risk_low") + " (0-30)", value: lastDashboardData.low_risk_count ?? 0, color: "#4ADE80" },
        { label: t("tier_suspicious") + " (31-60)", value: lastDashboardData.medium_risk_count ?? 0, color: "#FACC15" },
        { label: t("tier_high") + " (61-100)", value: lastDashboardData.high_risk_count ?? 0, color: "#F87171" },
      ], "Total Scans");
    }

    if (!(lastDashboardData.top_categories || []).length && liveOk && (lastLiveTelemetry.top_categories || []).length) {
      dashCategoryHits = drawCategoryChartOn("dashboard-category-chart", lastLiveTelemetry.top_categories);
    } else {
      dashCategoryHits = drawCategoryChartOn("dashboard-category-chart", lastDashboardData.top_categories || []);
    }

    if (!hasPersonal && liveOk && (lastLiveTelemetry.top_countries || []).length) {
      const regBd = {};
      const regMeta = lastLiveTelemetry.top_countries.slice(0, 6).map((c) => {
        const k = String(c.country || "Other").slice(0, 6);
        regBd[k] = { low: 0, medium: 0, high: Number(c.count || 0) };
        return { key: k, label: k };
      });
      channelHitBars = drawChannelBarChartOn("channel-bar-chart", regBd, regMeta);
    } else {
      channelHitBars = drawChannelBarChartOn("channel-bar-chart", lastDashboardData.channel_breakdown || {});
    }

    if (currentView === "analytics" && lastAnalyticsData) redrawAnalyticsCharts();
  }

  function renderDashboardAlerts(threats) {
    const box = $("dashboard-alerts-list");
    if (!box) return;
    box.replaceChildren();
    if (!threats || threats.length === 0) {
      const empty = createEl("div", "spec-item");
      empty.appendChild(createEl("strong", "", "No Active High/Medium Alerts"));
      empty.appendChild(createEl("span", "", "Recent scans are clear. Run a phishing URL, email, SMS, or QR check to inspect live detections."));
      box.appendChild(empty);
      return;
    }
    threats.slice(0, 4).forEach((row) => {
      const item = createEl("div", "alert-feed-item" + (row.risk_level === "Medium Risk" ? " med" : ""));
      const info = createEl("div");
      info.appendChild(createEl("strong", "", "#" + row.id + " " + String(row.analysis_type || "").toUpperCase() + " — " + localizedSeverityLabel(row)));
      info.appendChild(createEl("span", "", row.summary || "-"));
      item.appendChild(info);
      item.appendChild(createEl("span", "risk-pill " + severityClass(row.severity_tier || row.risk_level, row.risk_score), row.risk_score + "/100"));
      box.appendChild(item);
    });
  }

  async function loadDashboard() {
    try {
      const [data, initialTelem] = await Promise.all([
        apiRequest("/api/dashboard"),
        apiRequest("/api/threat-map/telemetry"),
      ]);
      let telem = initialTelem;
      if (!telem || !telem.live_feed_connected) {
        try {
          telem = await apiRequest("/api/threat-map/telemetry?sync=true");
        } catch (_) {
          // Remain graceful if offline
        }
      }
      lastLiveTelemetry = telem || null;
      lastDashboardData = data;
      renderLiveFeedBlock("overview-live-kpis", "overview-live-feeds-strip", "overview-live-sub", telem);
      setText("kpi-urls-scanned", data.urls_scanned_count ?? 0);
      setText("kpi-total-meta", "All-channel telemetry: " + String(data.total_analyses ?? 0) + " scans");
      setText("kpi-safe-urls", data.safe_urls_count ?? 0);
      setText("kpi-phishing", data.phishing_detected ?? 0);
      setText("kpi-high-msgs", data.high_risk_messages_count ?? 0);
      if (window.SafeLinkHybrid && window.SafeLinkHybrid.animateDashboardKpis) {
        window.SafeLinkHybrid.animateDashboardKpis(data);
      }
      setText(
        "kpi-high-meta",
        "High: " + String(data.high_risk_count ?? 0) + " • Critical: " + String(data.critical_risk_count ?? 0)
      );
      setText(
        "kpi-suspicious-meta",
        "Total Flagged Messages (Med+High): " + String(data.suspicious_messages_count ?? 0)
      );
      setText("avg-score-badge", "Avg Score: " + Math.round(data.average_risk_score ?? 0));

      redrawOverviewCharts();
      renderDashboardAlerts(data.recent_threats || []);
      renderRecentTable($("dashboard-recent-tbody"), data.recent_analyses || [], false);

      // Seed Notification Center once from real high/medium rows if empty
      if (notifications.length === 0 && Array.isArray(data.recent_analyses)) {
        const flagged = data.recent_analyses.filter((r) => r.risk_level !== "Low Risk").slice(0, 4);
        flagged.forEach((r) => {
          notifications.push({
            title: "#" + r.id + " " + String(r.analysis_type || "").toUpperCase() + " (" + r.risk_level + ")",
            body: r.summary,
            severity: "high",
            time: formatTimestamp(r.created_at),
          });
        });
        unreadNotifs = notifications.length;
        renderNotifications();
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function drawActivityLineChartOn(canvasId, series) {
    const canvas = $(canvasId);
    if (!canvas) return [];
    const ctx = canvas.getContext("2d");
    const pal = getThemeChartPalette();
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const hits = [];

    if (!series || series.length === 0) {
      ctx.fillStyle = pal.muted;
      ctx.font = "13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("Run scans across URL, Email, SMS, or QR to plot real detection activity.", w / 2, h / 2);
      return hits;
    }

    const padLeft = 44;
    const padRight = 24;
    const padTop = 22;
    const padBottom = 34;
    const plotW = w - padLeft - padRight;
    const plotH = h - padTop - padBottom;

    const maxVal = Math.max(4, ...series.map((s) => Math.max(s.total || 0, s.threats || 0)));
    const axisMax = Math.ceil(maxVal / 4) * 4;

    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    ctx.fillStyle = pal.muted;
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

    // Top-right inline chart legend
    ctx.font = "600 11px Segoe UI, sans-serif";
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    ctx.fillStyle = "#E5E5E5";
    ctx.fillRect(w - 196, 8, 10, 10);
    ctx.fillStyle = pal.label;
    ctx.fillText("Total Scans", w - 181, 13);
    ctx.fillStyle = "#F87171";
    ctx.fillRect(w - 98, 8, 10, 10);
    ctx.fillStyle = pal.label;
    ctx.fillText("Threats", w - 83, 13);

    const ptsTotal = [];
    const ptsThreats = [];
    series.forEach((pt, idx) => {
      const x = series.length === 1 ? padLeft + plotW / 2 : padLeft + (idx / (series.length - 1)) * plotW;
      const yTot = padTop + plotH - ((pt.total || 0) / axisMax) * plotH;
      const yThr = padTop + plotH - ((pt.threats || 0) / axisMax) * plotH;
      ptsTotal.push({ x, y: yTot, data: pt });
      ptsThreats.push({ x, y: yThr, data: pt });
    });

    if (series.length === 1) {
      const p0 = ptsTotal[0];
      const t0 = ptsThreats[0];
      // Vertical guide + twin side-by-side summary bars for clear single-day view
      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = pal.grid;
      ctx.beginPath();
      ctx.moveTo(p0.x, padTop);
      ctx.lineTo(p0.x, padTop + plotH);
      ctx.stroke();
      ctx.restore();

      const barW = 28;
      ctx.fillStyle = "rgba(229, 229, 229, 0.16)";
      ctx.fillRect(p0.x - barW - 4, p0.y, barW, padTop + plotH - p0.y);
      ctx.fillStyle = "rgba(239, 68, 68, 0.28)";
      ctx.fillRect(t0.x + 4, t0.y, barW, padTop + plotH - t0.y);
    } else {
      // Area fill under Total Scans
      ctx.beginPath();
      ptsTotal.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.lineTo(ptsTotal[ptsTotal.length - 1].x, padTop + plotH);
      ctx.lineTo(ptsTotal[0].x, padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = "rgba(229, 229, 229, 0.10)";
      ctx.fill();

      // Line: Total Scans (#E5E5E5)
      ctx.beginPath();
      ptsTotal.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.strokeStyle = "#E5E5E5";
      ctx.lineWidth = 2.5;
      ctx.stroke();

      // Line: Flagged Threats (#F87171)
      ctx.beginPath();
      ptsThreats.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.strokeStyle = "#F87171";
      ctx.lineWidth = 2.5;
      ctx.stroke();
    }

    // Nodes + Dates
    ctx.font = "11px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    ptsTotal.forEach((p, idx) => {
      const tPt = ptsThreats[idx];
      const xTot = series.length === 1 ? p.x - 18 : p.x;
      const xThr = series.length === 1 ? tPt.x + 18 : tPt.x;
      ctx.fillStyle = "#E5E5E5";
      ctx.beginPath();
      ctx.arc(xTot, p.y, 4.6, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#F87171";
      ctx.beginPath();
      ctx.arc(xThr, tPt.y, 4.6, 0, Math.PI * 2);
      ctx.fill();

      if (series.length === 1) {
        ctx.font = "600 11px Segoe UI, sans-serif";
        ctx.textBaseline = "bottom";
        ctx.fillStyle = "#E5E5E5";
        ctx.fillText(String(p.data.total || 0), xTot, p.y - 7);
        ctx.fillStyle = "#F87171";
        ctx.fillText(String(p.data.threats || 0), xThr, tPt.y - 7);
        ctx.font = "11px Segoe UI, sans-serif";
        ctx.textBaseline = "top";
      }

      ctx.fillStyle = pal.label;
      const lbl = p.data.date.length >= 10 ? p.data.date.slice(5) : p.data.date;
      ctx.fillText(lbl, p.x, padTop + plotH + 10);

      hits.push({
        x: xTot,
        y: p.y,
        text: p.data.date + " • Total: " + p.data.total + " • Threats: " + p.data.threats,
      });
    });
    return hits;
  }

  function drawDonutChartOn(canvasId, legendId, segments, centerSubLabel) {
    const canvas = $(canvasId);
    if (!canvas) return [];
    const ctx = canvas.getContext("2d");
    const pal = getThemeChartPalette();
    const w = canvas.width;
    const h = canvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const r = 74;
    const lw = 22;

    ctx.clearRect(0, 0, w, h);
    const hitSegments = [];
    const total = segments.reduce((acc, s) => acc + (s.value || 0), 0);

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = pal.grid;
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
        hitSegments.push({ start, end: start + slice, seg, total });
        start += slice;
      });
    }

    ctx.fillStyle = pal.primary;
    ctx.font = "700 26px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy - 8);
    ctx.fillStyle = pal.muted;
    ctx.font = "500 11px Segoe UI, sans-serif";
    ctx.fillText(centerSubLabel || "Total Scans", cx, cy + 16);

    const legend = $(legendId);
    if (legend) {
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
    return hitSegments;
  }

  function drawChannelBarChartOn(canvasId, breakdown, channelsOverride) {
    const canvas = $(canvasId);
    if (!canvas) return [];
    const ctx = canvas.getContext("2d");
    const pal = getThemeChartPalette();
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const hits = [];

    const channels = channelsOverride || [
      { key: "url", label: "URL" },
      { key: "email", label: "Email" },
      { key: "sms", label: "SMS" },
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

    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    ctx.fillStyle = pal.muted;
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
        { val: s.low || 0, color: "#4ADE80" },
        { val: s.medium || 0, color: "#FACC15" },
        { val: s.high || 0, color: "#F87171" },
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

      hits.push({
        x,
        y: yCur,
        w: barW,
        h: padTop + plotH - yCur,
        text: ch.label + " • Low/Safe: " + (s.low || 0) + " • Suspicious: " + (s.medium || 0) + " • High/Crit: " + (s.high || 0),
      });

      ctx.fillStyle = pal.label;
      ctx.font = "600 12px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.fillText(ch.label, x + barW / 2, padTop + plotH + 10);

      ctx.fillStyle = pal.primary;
      ctx.font = "600 11px Segoe UI, sans-serif";
      ctx.textBaseline = "bottom";
      ctx.fillText(String(total), x + barW / 2, yCur - 4);
    });
    return hits;
  }

  function renderRecentTable(tbody, rows, includeDelete) {
    if (!tbody) return;
    tbody.replaceChildren();
    const cols = includeDelete ? 8 : 5;
    if (!rows || rows.length === 0) {
      const tr = createEl("tr");
      const td = createEl("td", "empty-cell", "No scans match your query yet.");
      td.colSpan = cols;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((item) => {
      const tr = createEl("tr");
      if (includeDelete) tr.appendChild(createEl("td", "cell-nowrap", "#" + item.id));
      tr.appendChild(createEl("td", "cell-nowrap", formatTimestamp(item.created_at)));

      const chTd = createEl("td");
      chTd.appendChild(createEl("span", "badge badge-neutral", (item.analysis_type || "").toUpperCase()));
      tr.appendChild(chTd);

      const scoreTd = createEl("td");
      const wrap = createEl("div", "score-bar-inline");
      wrap.appendChild(createEl("strong", "", item.risk_score));
      const track = createEl("div", "score-track");
      const fill = createEl("div", "score-fill");
      fill.style.width = Math.min(100, Math.max(0, item.risk_score)) + "%";
      fill.style.backgroundColor = riskColor(item.risk_score, item.severity_tier);
      track.appendChild(fill);
      wrap.appendChild(track);
      scoreTd.appendChild(wrap);
      tr.appendChild(scoreTd);

      const levelTd = createEl("td");
      levelTd.appendChild(
        createEl("span", "risk-pill " + severityClass(item.severity_tier || item.risk_level, item.risk_score), localizedSeverityLabel(item))
      );
      tr.appendChild(levelTd);

      if (includeDelete) tr.appendChild(createEl("td", "cell-nowrap", item.indicator_count ?? 0));
      tr.appendChild(createEl("td", "cell-summary", item.summary || "-"));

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

  // History & Search Actions
  async function loadHistory() {
    const channel = $("history-type-filter") ? $("history-type-filter").value : "";
    const riskLevel = $("history-risk-filter") ? $("history-risk-filter").value : "";
    const searchVal = $("history-search-input") ? $("history-search-input").value.trim() : "";

    const params = new URLSearchParams({ limit: "50" });
    if (channel) params.set("analysis_type", channel);
    if (riskLevel) params.set("risk_level", riskLevel);
    if (searchVal) params.set("search", searchVal);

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
    const runDelete = async () => {
      try {
        await apiRequest("/api/history", { method: "DELETE" });
        lastAnalyticsData = null;
        notifications = [];
        unreadNotifs = 0;
        renderNotifications();
        showToast(t("toast_history_cleared"), "success");
        loadHistory();
        loadDashboard();
        if (currentView === "reports") loadReports();
        if (currentView === "analytics") loadAnalytics();
      } catch (err) {
        showToast(err.message, "error");
      }
    };
    if (window.SafeLinkNext && window.SafeLinkNext.openConfirm) {
      window.SafeLinkNext.openConfirm(
        "Clear All Scan History?",
        "This permanently deletes all anonymized scan summary rows stored in SQLite.",
        runDelete
      );
    } else {
      await runDelete();
    }
  }

  // Threat Intelligence Hub
  async function loadHelpSupport() {
    try {
      const [statusData, evalData] = await Promise.all([
        apiRequest("/api/integrations/status"),
        apiRequest("/api/model/evaluation"),
      ]);

      const feedList = $("intel-feeds-list");
      if (feedList) {
        feedList.replaceChildren();
        const ti = statusData.threat_intelligence || {};
        setText("intel-engine-badge", evalData.ml_model_loaded ? "ML + Offline Lexical" : "Heuristic Fallback");
        [
          ["ML Phishing Engine", evalData.ml_model_loaded ? "Active — Calibrated scikit-learn Logistic Regression" : "Heuristic Fallback Active"],
          ["Offline Lexical URL Analyzer", "Active — 100% Zero-Execution (IDN/Punycode, IP, Shortener & Spoofing)"],
          ["Google Safe Browsing API v4", ti.google_safe_browsing_configured ? "Configured via environment variable" : "Not Configured (Offline mode active; configure GOOGLE_SAFE_BROWSING_API_KEY)"],
          ["VirusTotal API v3", ti.virustotal_configured ? "Configured via environment variable" : "Not Configured (Offline mode active; configure VIRUSTOTAL_API_KEY)"],
        ].forEach(([title, desc]) => {
          const item = createEl("div", "spec-item");
          item.appendChild(createEl("strong", "", title));
          item.appendChild(createEl("span", "", desc));
          feedList.appendChild(item);
        });
      }

      const sigGrid = $("intel-signals-grid");
      if (sigGrid) {
        sigGrid.replaceChildren();
        const rep = evalData.report || {};
        const renderGroup = (heading, rows) => {
          const card = createEl("div", "spec-list");
          card.appendChild(createEl("strong", "", heading));
          (rows || []).slice(0, 6).forEach((row) => {
            const item = createEl("div", "spec-item");
            item.appendChild(createEl("strong", "", row.feature));
            item.appendChild(createEl("span", "", "Coefficient Weight: " + row.weight));
            card.appendChild(item);
          });
          sigGrid.appendChild(card);
        };
        renderGroup("Top Phishing Indicators", rep.top_phishing_indicators);
        renderGroup("Top Legitimate Indicators", rep.top_legitimate_indicators);
      }

      const msList = $("ms-integrations-list");
      if (msList) {
        msList.replaceChildren();
        (statusData.microsoft?.services || []).forEach((svc) => {
          const row = createEl("div", "roadmap-item");
          row.appendChild(createEl("span", "roadmap-badge", svc.configured ? "Configured" : "Not Configured"));
          const info = createEl("div");
          info.appendChild(createEl("strong", "", svc.name + " (" + (svc.active ? "Active" : "Inactive") + ")"));
          info.appendChild(createEl("p", "", svc.purpose + " Auth: " + svc.auth_method));
          row.appendChild(info);
          msList.appendChild(row);
        });
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Threat Analytics & Dedicated Reports (Date-Range Filters + Daily/Weekly + PDF/JSON)
  function redrawAnalyticsCharts() {
    if (!lastAnalyticsData) return;
    const cadence = $("analytics-cadence-select")?.value || "daily";
    const series = cadence === "weekly" ? (lastAnalyticsData.weekly_series || []) : (lastAnalyticsData.activity_series || []);
    const liveOk = Boolean(lastLiveTelemetry && lastLiveTelemetry.live_feed_connected);
    const hasPersonalScans = Number(lastAnalyticsData.total_analyses || 0) > 0;

    if (!series.length && liveOk && (lastLiveTelemetry.timeline || []).length) {
      const globalSeries = lastLiveTelemetry.timeline.map((t) => ({
        date: String(t.year),
        total: Number(t.count || 0),
        threats: Number(t.count || 0),
      }));
      analyticsActivityHits = drawActivityLineChartOn("analytics-activity-chart", globalSeries);
    } else {
      analyticsActivityHits = drawActivityLineChartOn("analytics-activity-chart", series);
    }

    const personalCats = lastAnalyticsData.top_categories || [];
    if (!personalCats.length && liveOk && (lastLiveTelemetry.top_categories || []).length) {
      categoryHitBars = drawCategoryChartOn("category-bar-chart", lastLiveTelemetry.top_categories);
    } else {
      categoryHitBars = drawCategoryChartOn("category-bar-chart", personalCats);
    }

    const bd = lastAnalyticsData.channel_breakdown || {};
    const allChMeta = [
      { key: "url", label: "URL" },
      { key: "email", label: "Email" },
      { key: "sms", label: "SMS" },
      { key: "qr", label: "QR" },
      { key: "domain", label: "Dom" },
      { key: "email_auth", label: "Auth" },
      { key: "screenshot", label: "OCR" },
      { key: "call", label: "Call" },
      { key: "upi", label: "UPI" },
      { key: "job_lottery", label: "Job" },
    ];
    const activeChannels = allChMeta.filter((ch, idx) => {
      if (idx < 4) return true;
      const b = bd[ch.key];
      return b && ((b.low || 0) + (b.medium || 0) + (b.high || 0) > 0);
    });
    if (!hasPersonalScans && liveOk && (lastLiveTelemetry.top_countries || []).length) {
      const globalRegionBd = {};
      const regionMeta = lastLiveTelemetry.top_countries.slice(0, 6).map((c) => {
        const key = String(c.country || "Other").slice(0, 6);
        globalRegionBd[key] = { low: 0, medium: 0, high: Number(c.count || 0) };
        return { key, label: key };
      });
      analyticsChannelHits = drawChannelBarChartOn("analytics-channel-chart", globalRegionBd, regionMeta);
    } else {
      analyticsChannelHits = drawChannelBarChartOn("analytics-channel-chart", bd, activeChannels);
    }

    const urlBucket = bd.url || { low: 0, medium: 0, high: 0 };
    const qrBucket = bd.qr || { low: 0, medium: 0, high: 0 };
    const personalUrlTotal =
      (urlBucket.low || 0) + (urlBucket.medium || 0) + (urlBucket.high || 0) +
      (qrBucket.low || 0) + (qrBucket.medium || 0) + (qrBucket.high || 0);
    if (personalUrlTotal === 0 && liveOk) {
      const rw = Number(lastLiveTelemetry.ransomware_linked || 0);
      const totalEv = Number(lastLiveTelemetry.recorded_events || 0);
      const feodoCnt = (lastLiveTelemetry.feeds || []).reduce(
        (acc, f) => acc + (String(f.name || "").includes("Feodo") ? Number(f.count || 0) : 0),
        0
      );
      const otherCve = Math.max(0, totalEv - rw - feodoCnt);
      analyticsUrlDonutHits = drawDonutChartOn("analytics-url-risk-chart", "analytics-url-legend", [
        { label: "Exploited CVEs", value: otherCve, color: "#FACC15" },
        { label: "Ransomware-Linked", value: rw, color: "#F87171" },
        { label: "Botnet C2 (Feodo)", value: feodoCnt, color: "#22D3EE" },
      ], "Global Live");
    } else {
      analyticsUrlDonutHits = drawDonutChartOn("analytics-url-risk-chart", "analytics-url-legend", [
        { label: t("risk_low") + " (0-30)", value: (urlBucket.low || 0) + (qrBucket.low || 0), color: "#4ADE80" },
        { label: t("tier_suspicious") + " (31-60)", value: (urlBucket.medium || 0) + (qrBucket.medium || 0), color: "#FACC15" },
        { label: t("tier_high") + " (61-100)", value: (urlBucket.high || 0) + (qrBucket.high || 0), color: "#F87171" },
      ], "URL + QR");
    }

    const msgTotal =
      (bd.email?.low || 0) + (bd.email?.medium || 0) + (bd.email?.high || 0) +
      (bd.sms?.low || 0) + (bd.sms?.medium || 0) + (bd.sms?.high || 0);
    if (msgTotal === 0 && liveOk && (lastLiveTelemetry.top_vendors || []).length) {
      const vBd = {};
      const vMeta = lastLiveTelemetry.top_vendors.slice(0, 5).map((v) => {
        const k = String(v.name || "Other").slice(0, 6);
        vBd[k] = { low: 0, medium: 0, high: Number(v.count || 0) };
        return { key: k, label: k };
      });
      analyticsMsgHitBars = drawChannelBarChartOn("analytics-msg-chart", vBd, vMeta);
    } else {
      analyticsMsgHitBars = drawChannelBarChartOn("analytics-msg-chart", bd, [
        { key: "email", label: "Email" },
        { key: "sms", label: "SMS" },
      ]);
    }
  }

  function renderLiveFeedBlock(kpiBoxId, stripId, subId, telemetry) {
    const kpiBox = $(kpiBoxId);
    const strip = stripId ? $(stripId) : null;
    const sub = subId ? $(subId) : null;
    const isLive = Boolean(telemetry && telemetry.live_feed_connected);
    if (sub) {
      sub.textContent = isLive
        ? "Synced " + (telemetry.last_synced || "") + " • " + (telemetry.source_summary || "CISA KEV + Feodo Tracker")
        : "Click Sync Live Feeds to fetch verified CISA KEV + abuse.ch Feodo Tracker reports.";
    }
    if (kpiBox) {
      kpiBox.replaceChildren();
      [
        ["Recorded Events", isLive ? Number(telemetry.recorded_events || 0).toLocaleString() : "0"],
        ["Ransomware-Linked", isLive ? Number(telemetry.ransomware_linked || 0).toLocaleString() : "0"],
        ["Active Vendors", isLive ? Number(telemetry.active_vendors || 0).toLocaleString() : "0"],
        ["Mapped HQ Regions", isLive ? Number(telemetry.countries_represented || 0).toLocaleString() : "0"],
        ["Feed Status", isLive ? "LIVE" : "NOT SYNCED"],
      ].forEach(([lbl, val]) => {
        const c = createEl("div", "metric-mini-card");
        c.appendChild(createEl("span", "metric-mini-label", lbl));
        c.appendChild(createEl("span", "metric-mini-val", val));
        kpiBox.appendChild(c);
      });
    }
    if (strip) {
      strip.replaceChildren();
      const feeds = (telemetry && telemetry.feeds) || [];
      if (!feeds.length) {
        strip.appendChild(createEl("span", "badge badge-neutral", "Live Feeds: Not synced yet"));
        return;
      }
      feeds.forEach((f) => {
        const ver = f.version ? " v" + f.version : "";
        const txt = f.status === "live"
          ? f.name + ver + ": " + Number(f.count || 0).toLocaleString() + " live records"
          : f.name + ": unavailable";
        strip.appendChild(createEl("span", f.status === "live" ? "badge risk-low" : "badge risk-high", txt));
      });
    }
  }

  function renderLiveAdvisoriesTable(tbodyId, items) {
    const tbody = $(tbodyId);
    if (!tbody) return;
    tbody.replaceChildren();
    if (!items || !items.length) {
      const tr = document.createElement("tr");
      const td = createEl("td", "empty-cell", "No live advisories synced yet. Click Sync Live Feeds above.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    items.slice(0, 12).forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(createEl("td", "cell-nowrap mono-code", item.incident_id || "-"));
      tr.appendChild(createEl("td", "", item.country || "-"));
      tr.appendChild(createEl("td", "", item.category || "-"));
      const sevTd = document.createElement("td");
      const sev = String(item.severity || "LOW").toUpperCase();
      sevTd.appendChild(createEl("span", "risk-pill " + (sev === "CRITICAL" ? "risk-critical" : sev === "HIGH" ? "risk-high" : sev === "MEDIUM" ? "risk-medium" : "risk-low"), sev));
      tr.appendChild(sevTd);
      tr.appendChild(createEl("td", "cell-nowrap", (item.reported_at || "").slice(0, 10)));
      tr.appendChild(createEl("td", "", item.description || "-"));
      tbody.appendChild(tr);
    });
  }

  async function syncLiveFeedsFromView(btnId, reloadFn) {
    const btn = $(btnId);
    if (btn) { btn.disabled = true; btn.textContent = "Syncing..."; }
    try {
      const res = await fetch("/api/threat-map/sync?force=true", { method: "POST" });
      if (!res.ok) throw new Error("Live feed sync failed (" + res.status + ")");
      const telem = await res.json();
      if (telem.live_feed_connected) {
        showToast("Synced " + Number(telem.recorded_events || 0).toLocaleString() + " real threat advisories.", "success");
      } else {
        showToast("Could not reach public threat feeds (offline or blocked).", "error");
      }
      await reloadFn();
    } catch (err) {
      showToast(err.message || "Live feed sync error.", "error");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Sync Live Feeds"; }
    }
  }

  async function loadAnalytics() {
    const daysVal = $("analytics-days-filter")?.value || "";
    const qs = daysVal ? "?days=" + encodeURIComponent(daysVal) : "";
    try {
      const [dash, evalData, initialTelem] = await Promise.all([
        apiRequest("/api/dashboard" + qs),
        apiRequest("/api/model/evaluation"),
        apiRequest("/api/threat-map/telemetry"),
      ]);
      let telem = initialTelem;
      if (!telem || !telem.live_feed_connected) {
        try {
          telem = await apiRequest("/api/threat-map/telemetry?sync=true");
        } catch (_) {
          // Stay graceful offline if external feeds cannot be reached
        }
      }
      lastLiveTelemetry = telem || null;
      lastAnalyticsData = dash;
      lastCategoryData = dash.top_categories || [];
      redrawAnalyticsCharts();
      if (window.SafeLinkV2 && window.SafeLinkV2.updateAnalyticsSourceStrip) {
        window.SafeLinkV2.updateAnalyticsSourceStrip(dash);
      }
      if (window.SafeLinkV2 && window.SafeLinkV2.loadAnalyticsAvailability) {
        window.SafeLinkV2.loadAnalyticsAvailability();
      }
      renderMlEvaluation(evalData);
      renderRecentTable($("analytics-threats-tbody"), dash.recent_threats || [], false);
      renderLiveFeedBlock("analytics-live-kpis", "analytics-live-feeds-strip", "analytics-live-sub", telem);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function loadReports() {
    const daysVal = $("reports-days-filter")?.value || "";
    const qs = daysVal ? "?days=" + encodeURIComponent(daysVal) : "";
    try {
      const [reportSummary, dash, initialTelem, initialRecent] = await Promise.all([
        apiRequest("/api/reports/summary" + qs),
        apiRequest("/api/dashboard" + qs),
        apiRequest("/api/threat-map/telemetry"),
        apiRequest("/api/threat-map/recent?mode=live&limit=12"),
      ]);
      let telem = initialTelem;
      let liveRecent = initialRecent;
      if (!telem || !telem.live_feed_connected) {
        try {
          telem = await apiRequest("/api/threat-map/telemetry?sync=true");
          liveRecent = await apiRequest("/api/threat-map/recent?mode=live&limit=12");
        } catch (_) {
          // Remain graceful offline if external feeds cannot be reached
        }
      }
      lastLiveTelemetry = telem || null;
      renderReportSummary(reportSummary, telem);
      renderRecentTable($("reports-threats-tbody"), dash.recent_threats || [], false);
      renderLiveFeedBlock("reports-live-kpis", null, "reports-live-sub", telem);
      renderLiveAdvisoriesTable("reports-live-tbody", liveRecent.items || []);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderReportSummary(report, liveTelem) {
    const tel = report.telemetry || {};
    const liveOk = Boolean(liveTelem && liveTelem.live_feed_connected);
    const box = $("report-summary-cards");
    if (!box) return;
    box.replaceChildren();
    [
      [t("kpi_total"), tel.total_analyses ?? 0],
      ["Global Live Events", liveOk ? Number(liveTelem.recorded_events || 0).toLocaleString() : "0"],
      ["Ransomware-Linked", liveOk ? Number(liveTelem.ransomware_linked || 0).toLocaleString() : "0"],
      ["Active Vendors", liveOk ? Number(liveTelem.active_vendors || 0).toLocaleString() : "0"],
      ["Mapped HQ Regions", liveOk ? Number(liveTelem.countries_represented || 0).toLocaleString() : "0"],
      ["ML Test Accuracy", report.model_evaluation?.test_metrics ? (report.model_evaluation.test_metrics.accuracy * 100).toFixed(1) + "%" : "N/A"],
    ].forEach(([lbl, val]) => {
      const c = createEl("div", "metric-mini-card");
      c.appendChild(createEl("span", "metric-mini-label", lbl));
      c.appendChild(createEl("span", "metric-mini-val", val));
      box.appendChild(c);
    });
  }

  function drawCategoryChartOn(canvasId, categories) {
    const canvas = $(canvasId);
    if (!canvas) return [];
    const ctx = canvas.getContext("2d");
    const pal = getThemeChartPalette();
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const hits = [];

    if (!categories || categories.length === 0) {
      ctx.fillStyle = pal.muted;
      ctx.font = "13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("Run scans to populate triggered threat category analytics.", w / 2, h / 2);
      return hits;
    }

    const maxCount = Math.max(1, ...categories.map((c) => c.count));
    const padLeft = 175;
    const padRight = 36;
    const rowH = Math.min(34, (h - 24) / categories.length);

    categories.forEach((item, idx) => {
      const y = 14 + idx * rowH;
      const barMaxW = w - padLeft - padRight;
      const barW = (item.count / maxCount) * barMaxW;

      ctx.fillStyle = pal.label;
      ctx.font = "12px Segoe UI, sans-serif";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(String(item.category).slice(0, 24), padLeft - 10, y + 11);

      ctx.fillStyle = "#E5E5E5";
      ctx.fillRect(padLeft, y + 3, barW, 16);

      hits.push({
        x: padLeft,
        y: y + 3,
        w: Math.max(barW, 20),
        h: 18,
        text: item.category + ": " + item.count + " triggers",
      });

      ctx.fillStyle = pal.primary;
      ctx.textAlign = "left";
      ctx.fillText(String(item.count), padLeft + barW + 8, y + 11);
    });
    return hits;
  }

  function renderMlEvaluation(evalData) {
    const report = evalData.report || {};
    setText("ml-model-name", report.model_name || "ML Classifier");
    setText("ml-status-badge", evalData.ml_model_loaded ? "ML Active" : "Fallback Active");

    const metrics = report.test_metrics || {};
    const cm = report.confusion_matrix || {};
    const ds = report.dataset || {};
    const fnRate = cm.fn != null && cm.tp != null && (cm.fn + cm.tp) > 0
      ? ((cm.fn / (cm.fn + cm.tp)) * 100).toFixed(1) + "%"
      : "-";
    const grid = $("ml-metrics-grid");
    if (grid) {
      grid.replaceChildren();
      [
        ["Accuracy", metrics.accuracy != null ? (metrics.accuracy * 100).toFixed(1) + "%" : "-"],
        ["Precision", metrics.precision != null ? (metrics.precision * 100).toFixed(1) + "%" : "-"],
        ["Recall", metrics.recall != null ? (metrics.recall * 100).toFixed(1) + "%" : "-"],
        ["F1-Score", metrics.f1_score != null ? (metrics.f1_score * 100).toFixed(1) + "%" : "-"],
        ["False Positive Rate", metrics.false_positive_rate != null ? (metrics.false_positive_rate * 100).toFixed(1) + "%" : "-"],
        ["False Negative Rate", fnRate],
        ["Train / Test Rows", (ds.train_samples || 0) + " / " + (ds.test_samples || 0)],
      ].forEach(([label, val]) => {
        const box = createEl("div", "metric-mini-card");
        box.appendChild(createEl("span", "metric-mini-label", label));
        box.appendChild(createEl("span", "metric-mini-val", val));
        grid.appendChild(box);
      });
    }

    const cmBox = $("confusion-matrix-box");
    if (cmBox) {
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
    }

    const tbody = $("channel-eval-tbody");
    if (tbody) {
      tbody.replaceChildren();
      const perCh = report.per_channel_test_metrics || {};
      Object.keys(perCh).forEach((ch) => {
        const m = perCh[ch] || {};
        const tr = createEl("tr");
        tr.appendChild(createEl("td", "", ch.toUpperCase()));
        tr.appendChild(createEl("td", "", m.samples ?? "-"));
        tr.appendChild(createEl("td", "", m.accuracy != null ? (m.accuracy * 100).toFixed(1) + "%" : "-"));
        tr.appendChild(createEl("td", "", m.precision != null ? (m.precision * 100).toFixed(1) + "%" : "-"));
        tr.appendChild(createEl("td", "", m.recall != null ? (m.recall * 100).toFixed(1) + "%" : "-"));
        tr.appendChild(createEl("td", "", m.f1_score != null ? (m.f1_score * 100).toFixed(1) + "%" : "-"));
        tbody.appendChild(tr);
      });
    }
  }

  function activeReportDaysQuery() {
    if (currentView === "reports") {
      const val = $("reports-days-filter")?.value || "";
      return val ? "?days=" + encodeURIComponent(val) : "";
    }
    if (currentView === "analytics") {
      const val = $("analytics-days-filter")?.value || "";
      return val ? "?days=" + encodeURIComponent(val) : "";
    }
    return "";
  }

  async function downloadJsonReport() {
    const qs = activeReportDaysQuery();
    try {
      const data = await apiRequest("/api/reports/summary" + qs);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "safelink-security-report.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("Security JSON report downloaded.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function downloadPdfReport() {
    const qs = activeReportDaysQuery();
    try {
      const resp = await fetch("/api/reports/pdf" + qs, {
        headers: { "Accept-Language": currentLang },
      });
      if (!resp.ok) throw new Error("Failed to export PDF (" + resp.status + ")");
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "safelink-security-report.pdf";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(t("toast_pdf_downloaded"), "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Privacy & Integrations
  async function loadPrivacySettings() {
    try {
      const data = await apiRequest("/api/privacy/settings");
      const toggle = $("privacy-store-toggle");
      if (toggle) toggle.checked = Boolean(data.store_history);
      setText("profile-auth-state", "API Auth: " + (data.api_auth_enabled ? "Token Required" : "Open Local Demo"));
      setText(
        "sys-privacy-text",
        data.store_history ? "Zero Raw Text • SQLite Summaries" : "In-Memory Only (Zero Storage)"
      );

      const list = $("privacy-posture-list");
      if (!list) return;
      list.replaceChildren();
      [
        ["Raw Message Storage", "Disabled — raw emails, SMS texts, and QR images are never saved in SQLite."],
        ["Rate Limiting", (data.rate_limit_enabled ? "Active" : "Disabled") + " (" + data.rate_limit_per_minute + " scan requests / minute / IP)"],
        ["Payload Size Limits", "JSON max " + Math.round(data.max_json_body_bytes / 1024) + " KB • QR image max " + Math.round(data.max_qr_image_bytes / (1024 * 1024)) + " MB"],
        ["API Key Authentication", data.api_auth_enabled ? "Protected via SAFELINK_API_TOKEN (X-API-Key / Bearer)" : "Local Zero-Friction Mode (Configure SAFELINK_API_TOKEN in .env for token auth)"],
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

    spans.sort((a, b) => a.start - b.start || (a.kind === "url" ? -1 : 1));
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

  // Threat Analysis Result Builder
  function buildResultNode(result, originalText) {
    if (activeScanStageTimer) {
      window.clearInterval(activeScanStageTimer);
      activeScanStageTimer = null;
    }
    if (window.SafeLinkNext && window.SafeLinkNext.recordResult) {
      window.SafeLinkNext.recordResult(result, originalText);
    }
    if (window.SafeLinkV3 && window.SafeLinkV3.recordResult) {
      window.SafeLinkV3.recordResult(result, originalText);
    }
    if (window.SafeLinkHybrid && window.SafeLinkHybrid.recordResult) {
      window.SafeLinkHybrid.recordResult(result);
    }
    const wrapper = createEl("div");
    const hero = createEl("div", "result-hero-grid");
    const sevCls = severityClass(result.severity_tier || result.risk_level, result.risk_score);
    const sevLabel = localizedSeverityLabel(result);

    // Circular Gauge Card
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
    prog.setAttribute("stroke", riskColor(result.risk_score, result.severity_tier));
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

    const targetScore = Math.max(0, Math.min(100, Number(result.risk_score) || 0));
    const reducedMotion =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reducedMotion || targetScore === 0) {
      prog.setAttribute("stroke-dashoffset", String(offset));
      scoreTxt.textContent = String(targetScore);
    } else {
      scoreTxt.textContent = "0";
      const startTs = performance.now();
      const durationMs = 680;
      const animateGauge = (now) => {
        const progress = Math.min(1, (now - startTs) / durationMs);
        const eased = 1 - Math.pow(1 - progress, 3);
        scoreTxt.textContent = String(Math.round(targetScore * eased));
        if (progress < 1) requestAnimationFrame(animateGauge);
      };
      requestAnimationFrame(() => {
        prog.setAttribute("stroke-dashoffset", String(offset));
        requestAnimationFrame(animateGauge);
      });
    }

    gaugeCard.appendChild(svg);
    gaugeCard.appendChild(createEl("span", "risk-pill " + sevCls, sevLabel));
    if (result.scan_id) {
      gaugeCard.appendChild(createEl("div", "optional mono-code", "Scan ID: " + result.scan_id));
    }
    if (result.scan_timestamp || result.analyzed_at) {
      gaugeCard.appendChild(createEl("div", "optional", t("res_timestamp") + ": " + formatTimestamp(result.scan_timestamp || result.analyzed_at)));
    }
    const exportBtn = createEl("button", "btn btn-ghost btn-sm", t("btn_export_pdf"));
    exportBtn.type = "button";
    exportBtn.addEventListener("click", downloadPdfReport);
    gaugeCard.appendChild(exportBtn);
    hero.appendChild(gaugeCard);

    // Summary Card + 3-Column Evidence Source Separation
    const summaryCard = createEl("article", "card result-summary-card");
    summaryCard.appendChild(createEl("h2", "", (result.analysis_type || "").toUpperCase() + " — " + (result.prediction_label || result.prediction)));

    const pills = createEl("div", "result-metric-pills");
    const p1 = createEl("div", "metric-mini-card");
    p1.appendChild(createEl("span", "metric-mini-label", t("res_risk_score")));
    p1.appendChild(createEl("span", "metric-mini-val", result.risk_score + " / 100 (" + sevLabel + ")"));
    pills.appendChild(p1);

    const p2 = createEl("div", "metric-mini-card");
    p2.appendChild(createEl("span", "metric-mini-label", t("res_prediction")));
    p2.appendChild(createEl("span", "metric-mini-val", result.prediction_label || result.prediction || "-"));
    pills.appendChild(p2);

    const p3 = createEl("div", "metric-mini-card");
    p3.appendChild(createEl("span", "metric-mini-label", t("res_model_conf")));
    p3.appendChild(createEl("span", "metric-mini-val", result.model_confidence != null ? result.model_confidence + "% (calibrated)" : "Heuristic Fallback"));
    pills.appendChild(p3);
    summaryCard.appendChild(pills);

    // Explicitly separate ML model prediction, Lexical rules, and External Threat Intel
    const ruleSignalsCount = (result.reasons || []).filter((r) => (r.category || "").indexOf("ML") === -1).length;
    const ti = result.threat_intel || {};
    const sourceGrid = createEl("div", "source-grid-3");

    const sMl = createEl("div", "metric-mini-card");
    sMl.appendChild(createEl("span", "metric-mini-label", t("res_source_ml")));
    sMl.appendChild(createEl("span", "metric-mini-val", result.ml_available && result.model_confidence != null ? result.model_confidence + "% (" + (result.prediction_label || result.prediction) + ")" : "Unavailable / Fallback"));
    sourceGrid.appendChild(sMl);

    const sRules = createEl("div", "metric-mini-card");
    sRules.appendChild(createEl("span", "metric-mini-label", t("res_source_rules")));
    sRules.appendChild(createEl("span", "metric-mini-val", ruleSignalsCount + " indicator(s) triggered"));
    sourceGrid.appendChild(sRules);

    const sIntel = createEl("div", "metric-mini-card");
    sIntel.appendChild(createEl("span", "metric-mini-label", t("res_source_intel")));
    sIntel.appendChild(createEl("span", "metric-mini-val", ti.enabled ? (ti.status || "Checked") + (ti.malicious_hits ? " (" + ti.malicious_hits + " hits)" : "") : "Offline (Not Configured)"));
    sourceGrid.appendChild(sIntel);
    summaryCard.appendChild(sourceGrid);

    if (result.detection_method) {
      const mRow = createEl("div", "evidence-badges-row");
      mRow.appendChild(createEl("span", "badge badge-info", "Method: " + (result.detection_mode_label || result.detection_method)));
      mRow.appendChild(createEl("span", "badge badge-neutral", result.analysis_source === "live_api" ? "Source: Live API" : "Source: Local / Offline"));
      if (result.scan_id) mRow.appendChild(createEl("span", "badge badge-neutral mono-code", result.scan_id));
      summaryCard.appendChild(mRow);
    }

    if (result.recommended_action) {
      const actBox = createEl("div", "safety-callout");
      actBox.appendChild(createEl("strong", "", "Recommended Action: "));
      actBox.appendChild(document.createTextNode(result.recommended_action));
      summaryCard.appendChild(actBox);
    }

    summaryCard.appendChild(createEl("p", "", result.summary));

    if (result.analysis_limitations && result.analysis_limitations.length > 0) {
      const limBox = createEl("div", "disclaimer-box");
      limBox.appendChild(createEl("strong", "", "Analysis Limitations: "));
      limBox.appendChild(document.createTextNode(result.analysis_limitations.join(" ")));
      summaryCard.appendChild(limBox);
    }

    // Attachment indicators, sender mismatch & SMS detected language badges
    const hasBadges =
      (result.attachment_indicators && result.attachment_indicators.length > 0) ||
      result.sender_mismatch ||
      result.detected_input_language;
    if (hasBadges) {
      const bRow = createEl("div", "evidence-badges-row");
      if (result.sender_mismatch) {
        bRow.appendChild(createEl("span", "badge risk-high", "Sender / Brand Domain Mismatch"));
      }
      if (result.attachment_indicators && result.attachment_indicators.length > 0) {
        result.attachment_indicators.forEach((att) => {
          bRow.appendChild(createEl("span", "badge risk-high", t("res_attachments") + ": " + att));
        });
      }
      if (result.detected_input_language) {
        bRow.appendChild(createEl("span", "badge badge-info", t("res_detected_lang") + ": " + result.detected_input_language));
      }
      summaryCard.appendChild(bRow);
    }

    if (result.url_unverified) {
      summaryCard.appendChild(createEl("div", "safety-callout", t("res_unverified_notice")));
    }
    summaryCard.appendChild(createEl("div", "disclaimer-box", result.disclaimer));
    if (window.SafeLinkV2 && window.SafeLinkV2.buildResultActionsBar) {
      summaryCard.appendChild(window.SafeLinkV2.buildResultActionsBar(result, originalText));
    }
    if (window.SafeLinkV3 && window.SafeLinkV3.buildSaveEvidenceButton) {
      const evRow = createEl("div", "form-actions mt-10");
      evRow.appendChild(window.SafeLinkV3.buildSaveEvidenceButton(result));
      summaryCard.appendChild(evRow);
    }
    hero.appendChild(summaryCard);
    wrapper.appendChild(hero);

    if (window.SafeLinkV2 && window.SafeLinkV2.buildExtraDetailCards) {
      window.SafeLinkV2.buildExtraDetailCards(result).forEach((n) => wrapper.appendChild(n));
    }

    // URL Domain & Security Anatomy Card (when analyzing a direct URL or single URL QR)
    if ((result.analysis_type === "url" || result.analysis_type === "qr") && result.urls_analyzed && result.urls_analyzed.length > 0) {
      const primaryUrl = result.urls_analyzed[0];
      const anatCard = createEl("article", "card mb-18");
      anatCard.appendChild(createEl("h2", "", t("res_url_anatomy")));
      const grid = createEl("div", "url-anatomy-grid");
      [
        ["Defanged URL", primaryUrl.defanged_url || "-"],
        ["Domain Reputation", primaryUrl.reputation_status || (primaryUrl.is_trusted_domain ? "Trusted Allowlist (" + (primaryUrl.registered_domain || "-") + ")" : "Unverified Domain (" + (primaryUrl.registered_domain || "-") + ")")],
        ["HTTPS & SSL Status", (primaryUrl.https_note || (primaryUrl.uses_https ? "HTTPS Scheme" : "HTTP / Unencrypted")) + (primaryUrl.ssl_status ? " (" + primaryUrl.ssl_status + ")" : "")],
        ["Domain Age & Redirect Check", (primaryUrl.domain_age_note || "Unverified offline") + " | " + (primaryUrl.redirect_analysis || "-")],
      ].forEach(([lbl, val]) => {
        const box = createEl("div", "metric-mini-card");
        box.appendChild(createEl("span", "metric-mini-label", lbl));
        box.appendChild(createEl("span", "metric-mini-val mono-code", val));
        grid.appendChild(box);
      });
      anatCard.appendChild(grid);
      if (window.SafeLinkNext && window.SafeLinkNext.buildUrlAnatomyNode) {
        const anatSrc = primaryUrl.url || (primaryUrl.defanged_url || "").replace(/^hxxp/i, "http").replace(/\[\.\]/g, ".");
        const anatWrap = createEl("div", "mt-10");
        anatWrap.appendChild(window.SafeLinkNext.buildUrlAnatomyNode(anatSrc));
        anatCard.appendChild(anatWrap);
      }
      wrapper.appendChild(anatCard);
    }

    // QR Decoded Destination Banner
    if (result.qr_details) {
      const qrCard = createEl("article", "card mb-18");
      qrCard.appendChild(createEl("h2", "", t("res_qr_dest")));
      qrCard.appendChild(createEl("p", "mono-code", result.qr_details.defanged_destination));
      qrCard.appendChild(createEl("div", "safety-callout", result.qr_details.safety_warning));
      wrapper.appendChild(qrCard);
    }

    // Keyword Highlighting Preview
    if (originalText && result.highlights) {
      const hlCard = createEl("article", "card mb-18");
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

    (result.reasons || []).forEach((reason) => {
      const sev = (reason.severity || "low").toLowerCase();
      const item = createEl("div", "reason-item sev-" + sev);
      const head = createEl("div", "reason-head");
      head.appendChild(createEl("span", "reason-title", "[" + (reason.category_label || reason.category) + "] " + reason.title));
      head.appendChild(createEl("span", "reason-weight", (reason.score_impact > 0 ? "+" + reason.score_impact + " • " : "") + sev.toUpperCase()));
      item.appendChild(head);
      item.appendChild(createEl("p", "reason-desc", reason.description || ""));
      if (reason.score_impact > 0) {
        const meter = createEl("div", "impact-meter");
        const fill = createEl("div", "impact-meter-fill sev-" + sev);
        fill.style.width = Math.min(100, Math.max(6, Math.round((reason.score_impact / 45) * 100))) + "%";
        meter.appendChild(fill);
        item.appendChild(meter);
      }
      rList.appendChild(item);
    });
    reasonsCard.appendChild(rList);
    cols.appendChild(reasonsCard);

    const recCard = createEl("article", "card");
    recCard.appendChild(createEl("h2", "", t("res_recommendations")));
    const aList = createEl("ul", "action-list");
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
        sTd.appendChild(createEl("span", "risk-pill " + severityClass(u.risk_level, u.risk_score), u.risk_score + "/100"));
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
    if (!btn) return;
    const spinner = btn.querySelector(".btn-spinner");
    btn.disabled = loading;
    if (spinner) spinner.hidden = !loading;
  }

  function setScanStatus(elId, message, scanning) {
    const el = $(elId);
    if (!el) return;
    el.textContent = message;
    el.classList.toggle("scanning", Boolean(scanning));
  }

  // Form Handlers
  async function handleUrlSubmit(e) {
    e.preventDefault();
    const url = ($("url-input")?.value || "").trim();
    if (!url) return showToast(t("err_empty_url"), "error");
    if (/\s/.test(url)) {
      setScanStatus("url-scan-status", "Validation warning", false);
      return showToast("URL must not contain spaces or line breaks.", "error");
    }
    const schemeMatch = url.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (schemeMatch) {
      const sch = schemeMatch[1].toLowerCase();
      if (sch !== "http" && sch !== "https") {
        setScanStatus("url-scan-status", "Disallowed URL scheme", false);
        return showToast("Disallowed or unsupported URL scheme '" + sch + ":'. Use http:// or https://.", "error");
      }
      if (!/^https?:\/\//i.test(url)) {
        setScanStatus("url-scan-status", "Invalid URL syntax", false);
        return showToast("Invalid URL syntax after scheme.", "error");
      }
    }
    try {
      const parsed = new URL(/^https?:\/\//i.test(url) ? url : "http://" + url);
      const host = parsed.hostname || "";
      if (!host || (host !== "localhost" && !host.startsWith("[") && host.indexOf(".") === -1)) {
        setScanStatus("url-scan-status", "Invalid domain name", false);
        return showToast("Invalid URL: host must be a valid domain name or IP address.", "error");
      }
    } catch (_) {
      setScanStatus("url-scan-status", "Invalid URL syntax", false);
      return showToast("Invalid URL structure. Check host and port syntax.", "error");
    }

    const btn = $("url-submit-btn");
    const slot = $("url-inline-result");
    setButtonLoading(btn, true);
    setScanStatus("url-scan-status", "Analyzing lexical structure & threat intel...", true);
    renderLoadingSkeleton(slot);

    try {
      const result = await apiRequest("/api/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, language: currentLang }),
      });
      if (slot) {
        slot.replaceChildren(buildResultNode(result, null));
        slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
      const lbl = localizedSeverityLabel(result);
      setScanStatus("url-scan-status", "Completed — " + lbl + " (" + result.risk_score + "/100)", false);
      showToast(lbl + " (" + result.risk_score + "/100)", result.risk_score >= 61 ? "error" : "success");
      if (result.risk_score >= 31) {
        pushNotification("URL Alert (" + lbl + ")", result.summary, "high");
      }
      loadDashboard();
    } catch (err) {
      if (slot) slot.replaceChildren();
      setScanStatus("url-scan-status", "Validation or request error", false);
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleEmailSubmit(e) {
    e.preventDefault();
    const content = ($("email-content")?.value || "").trim();
    const subject = ($("email-subject")?.value || "").trim();
    const sender = ($("email-sender")?.value || "").trim();
    if (!content) return showToast(t("err_empty_email"), "error");

    const btn = $("email-submit-btn");
    const slot = $("email-inline-result");
    setButtonLoading(btn, true);
    setScanStatus("email-scan-status", "Running ML classifier & sender heuristics...", true);
    renderLoadingSkeleton(slot);

    try {
      const result = await apiRequest("/api/analyze/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, subject, sender, language: currentLang }),
      });
      const combinedHighlightText = (subject ? subject + "\n" : "") + content;
      if (slot) {
        slot.replaceChildren(buildResultNode(result, combinedHighlightText));
        slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
      const lbl = localizedSeverityLabel(result);
      setScanStatus("email-scan-status", "Completed — " + lbl + " (" + result.risk_score + "/100)", false);
      showToast(lbl + " (" + result.risk_score + "/100)", result.risk_score >= 61 ? "error" : "success");
      if (result.risk_score >= 31) {
        pushNotification("Email Alert (" + lbl + ")", result.summary, "high");
      }
      loadDashboard();
    } catch (err) {
      if (slot) slot.replaceChildren();
      setScanStatus("email-scan-status", "Error analyzing email", false);
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleSmsSubmit(e) {
    e.preventDefault();
    const content = ($("sms-content")?.value || "").trim();
    if (!content) return showToast(t("err_empty_sms"), "error");

    const btn = $("sms-submit-btn");
    const slot = $("sms-inline-result");
    setButtonLoading(btn, true);
    setScanStatus("sms-scan-status", "Checking smishing, KYC & OTP patterns...", true);
    renderLoadingSkeleton(slot);

    try {
      const result = await apiRequest("/api/analyze/sms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, language: currentLang }),
      });
      if (slot) {
        slot.replaceChildren(buildResultNode(result, content));
        slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
      const lbl = localizedSeverityLabel(result);
      setScanStatus("sms-scan-status", "Completed — " + lbl + " (" + result.risk_score + "/100)", false);
      showToast(lbl + " (" + result.risk_score + "/100)", result.risk_score >= 61 ? "error" : "success");
      if (result.risk_score >= 31) {
        pushNotification("SMS Alert (" + lbl + ")", result.summary, "high");
      }
      loadDashboard();
    } catch (err) {
      if (slot) slot.replaceChildren();
      setScanStatus("sms-scan-status", "Error analyzing SMS", false);
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  function selectQrFile(file) {
    if (!file) return;
    if (file.size === 0) {
      showToast("Selected QR file is empty (0 bytes).", "error");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      showToast("QR image exceeds 5 MB size limit.", "error");
      return;
    }
    const allowedExt = /\.(png|jpe?g|webp|bmp|gif)$/i;
    const isAllowedMime = !file.type || /^image\/(png|jpeg|webp|bmp|gif)$/i.test(file.type);
    if (!isAllowedMime || (file.name && !allowedExt.test(file.name))) {
      showToast("Unsupported file format. Please select PNG, JPEG, WEBP, BMP, or GIF.", "error");
      return;
    }
    selectedQrFile = file;
    setText("qr-file-meta", file.name + " (" + Math.max(1, Math.round(file.size / 1024)) + " KB)");
    const reader = new FileReader();
    reader.onload = (ev) => {
      const img = $("qr-preview-img");
      const box = $("qr-preview-box");
      if (img) {
        img.onerror = () => {
          selectedQrFile = null;
          if (box) box.hidden = true;
          showToast("Selected image could not be previewed cleanly.", "error");
        };
        img.src = ev.target.result;
      }
      if (box) box.hidden = false;
    };
    reader.readAsDataURL(file);
  }

  async function submitQrFileForAnalysis(file) {
    if (!file) return showToast(t("err_no_qr_file"), "error");
    const btn = $("qr-submit-btn");
    const slot = $("qr-inline-result");
    setButtonLoading(btn, true);
    setScanStatus("qr-scan-status", "Decoding QR in memory & auditing target...", true);
    renderLoadingSkeleton(slot);

    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("language", currentLang);
      const result = await apiRequest("/api/analyze/qr", { method: "POST", body: fd });
      if (slot) {
        slot.replaceChildren(buildResultNode(result, null));
        slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
      const lbl = localizedSeverityLabel(result);
      setScanStatus("qr-scan-status", "Completed — " + lbl + " (" + result.risk_score + "/100)", false);
      showToast(lbl + " (" + result.risk_score + "/100)", result.risk_score >= 61 ? "error" : "success");
      if (result.risk_score >= 31) {
        pushNotification("QR Alert (" + lbl + ")", result.summary, "high");
      }
      loadDashboard();
    } catch (err) {
      if (slot) slot.replaceChildren();
      setScanStatus("qr-scan-status", "QR decode or validation error", false);
      showToast(err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function handleQrSubmit(e) {
    e.preventDefault();
    await submitQrFileForAnalysis(selectedQrFile);
  }

  // Camera QR Scanner (getUserMedia + BarcodeDetector / Canvas OpenCV Capture)
  async function startCameraScanner() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showToast("Camera access requires a supported browser on HTTPS or localhost.", "error");
      return;
    }
    const panel = $("qr-camera-panel");
    const video = $("qr-camera-video");
    try {
      cameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      if (video) video.srcObject = cameraStream;
      if (panel) panel.hidden = false;
      setText("qr-cam-status-note", "Camera active — click 'Capture & Decode Frame' or hold QR steady");

      if ("BarcodeDetector" in window) {
        const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        cameraScanTimer = setInterval(async () => {
          if (!video || video.readyState < 2) return;
          try {
            const codes = await detector.detect(video);
            if (codes && codes.length > 0) {
              setText("qr-cam-status-note", "QR detected in live feed — analyzing...");
              await captureCameraFrameAndScan();
            }
          } catch (_) {
            // Ignore transient frame detection errors
          }
        }, 900);
      }
    } catch (err) {
      showToast("Unable to start camera: " + (err.message || "Permission denied"), "error");
    }
  }

  function stopCameraScanner() {
    if (cameraScanTimer) {
      clearInterval(cameraScanTimer);
      cameraScanTimer = null;
    }
    if (cameraStream) {
      cameraStream.getTracks().forEach((tr) => tr.stop());
      cameraStream = null;
    }
    const video = $("qr-camera-video");
    if (video) video.srcObject = null;
    const panel = $("qr-camera-panel");
    if (panel) panel.hidden = true;
  }

  async function captureCameraFrameAndScan() {
    const video = $("qr-camera-video");
    const canvas = $("qr-camera-canvas");
    if (!video || !canvas || !video.videoWidth) {
      return showToast("Camera feed is not ready yet.", "error");
    }
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
    canvas.toBlob(async (blob) => {
      if (!blob) return;
      const file = new File([blob], "camera_qr_capture.png", { type: "image/png" });
      selectQrFile(file);
      stopCameraScanner();
      await submitQrFileForAnalysis(file);
    }, "image/png");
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
      if ($("email-sender")) $("email-sender").value = preset.sender || "";
      if ($("email-subject")) $("email-subject").value = preset.subject || "";
      if ($("email-content")) {
        $("email-content").value = preset.content || "";
        $("email-content").dispatchEvent(new Event("input"));
      }
    } else if (key.startsWith("sms-")) {
      if ($("sms-content")) {
        $("sms-content").value = preset.content || "";
        $("sms-content").dispatchEvent(new Event("input"));
      }
    } else if (key.startsWith("url-")) {
      if ($("url-input")) {
        $("url-input").value = preset.url || "";
        $("url-input").dispatchEvent(new Event("input"));
      }
    }
    showToast(t("toast_sample_loaded"), "info");
  }

  // Interactive Chart Tooltips
  function bindCanvasTooltip(canvasId, tooltipId, resolver) {
    const canvas = $(canvasId);
    const tip = $(tooltipId);
    if (!canvas || !tip) return;
    canvas.addEventListener("mousemove", (e) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const x = (e.clientX - rect.left) * scaleX;
      const y = (e.clientY - rect.top) * scaleY;
      const msg = resolver(x, y, canvas);
      if (msg) {
        tip.textContent = msg;
        tip.hidden = false;
        const maxTipW = Math.min(220, Math.max(110, rect.width - 16));
        tip.style.left = Math.max(8, Math.min(rect.width - maxTipW - 8, e.clientX - rect.left + 12)) + "px";
        tip.style.top = Math.max(6, e.clientY - rect.top - 28) + "px";
      } else {
        tip.hidden = true;
      }
    });
    canvas.addEventListener("mouseleave", () => {
      tip.hidden = true;
    });
  }

  function init() {
    // Sidebar nav & collapse state
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((el) => {
      el.addEventListener("click", () => switchView(el.dataset.jump));
    });

    if (readStorage("safelink_sidebar_collapsed", "0") === "1" && $("sidebar")) {
      $("sidebar").classList.add("collapsed");
    }
    if ($("collapse-sidebar-btn")) $("collapse-sidebar-btn").addEventListener("click", toggleSidebarCollapse);
    if ($("open-sidebar-btn")) $("open-sidebar-btn").addEventListener("click", openSidebar);
    if ($("close-sidebar-btn")) $("close-sidebar-btn").addEventListener("click", closeSidebar);
    if ($("sidebar-backdrop")) $("sidebar-backdrop").addEventListener("click", closeSidebar);
    if ($("quick-scan-btn")) $("quick-scan-btn").addEventListener("click", () => switchView("url"));

    // Global Search -> History
    const searchForm = $("global-search-form");
    if (searchForm) {
      searchForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const q = ($("global-search-input")?.value || "").trim();
        if ($("history-search-input")) $("history-search-input").value = q;
        switchView("history");
      });
    }

    // Theme & Language Controls
    if ($("theme-toggle-btn")) {
      $("theme-toggle-btn").addEventListener("click", () =>
        applyTheme(currentTheme === "dark" ? "light" : "dark", true)
      );
    }
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice, true));
    });
    if ($("topbar-lang-select")) {
      $("topbar-lang-select").addEventListener("change", (e) => applyLanguage(e.target.value, true));
    }
    document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
      btn.addEventListener("click", () => applyLanguage(btn.dataset.langChoice, true));
    });

    // Popovers (Notification Center & Analyst Profile)
    const notifPop = $("notif-popover");
    const profPop = $("profile-popover");
    if ($("notif-bell-btn") && notifPop) {
      $("notif-bell-btn").addEventListener("click", (e) => {
        e.stopPropagation();
        const willOpen = notifPop.hidden;
        if (profPop) profPop.hidden = true;
        notifPop.hidden = !willOpen;
        if (willOpen) {
          unreadNotifs = 0;
          renderNotifications();
        }
      });
    }
    if ($("notif-clear-btn")) {
      $("notif-clear-btn").addEventListener("click", () => {
        notifications = [];
        unreadNotifs = 0;
        renderNotifications();
      });
    }
    if ($("profile-btn") && profPop) {
      $("profile-btn").addEventListener("click", (e) => {
        e.stopPropagation();
        if (notifPop) notifPop.hidden = true;
        profPop.hidden = !profPop.hidden;
      });
    }
    document.addEventListener("click", (e) => {
      if (notifPop && !notifPop.hidden && !notifPop.contains(e.target)) notifPop.hidden = true;
      if (profPop && !profPop.hidden && !profPop.contains(e.target)) profPop.hidden = true;
    });

    // Paste URL Button
    if ($("url-paste-btn")) {
      $("url-paste-btn").addEventListener("click", async () => {
        if (!navigator.clipboard || !navigator.clipboard.readText) {
          return showToast("Clipboard API unavailable; please paste with Ctrl+V.", "info");
        }
        try {
          const text = await navigator.clipboard.readText();
          if (text && $("url-input")) {
            $("url-input").value = text.trim();
            $("url-input").dispatchEvent(new Event("input"));
            showToast(t("toast_pasted_url"), "info");
          } else {
            showToast("Clipboard is empty.", "info");
          }
        } catch (_) {
          showToast("Clipboard permission blocked; use Ctrl+V in URL box.", "info");
        }
      });
    }

    // Counters
    bindCounter($("email-content"), $("email-counter"), 20000);
    bindCounter($("sms-content"), $("sms-counter"), 2000);
    bindCounter($("url-input"), $("url-counter"), 2048);

    // Forms
    if ($("url-form")) $("url-form").addEventListener("submit", handleUrlSubmit);
    if ($("email-form")) $("email-form").addEventListener("submit", handleEmailSubmit);
    if ($("sms-form")) $("sms-form").addEventListener("submit", handleSmsSubmit);
    if ($("qr-form")) $("qr-form").addEventListener("submit", handleQrSubmit);

    // Clear buttons
    if ($("url-clear-btn")) {
      $("url-clear-btn").addEventListener("click", () => {
        if ($("url-input")) {
          $("url-input").value = "";
          $("url-input").dispatchEvent(new Event("input"));
        }
        if ($("url-inline-result")) $("url-inline-result").replaceChildren();
        setScanStatus("url-scan-status", "Ready for zero-execution inspection", false);
      });
    }
    if ($("email-clear-btn")) {
      $("email-clear-btn").addEventListener("click", () => {
        if ($("email-sender")) $("email-sender").value = "";
        if ($("email-subject")) $("email-subject").value = "";
        if ($("email-content")) {
          $("email-content").value = "";
          $("email-content").dispatchEvent(new Event("input"));
        }
        if ($("email-inline-result")) $("email-inline-result").replaceChildren();
        setScanStatus("email-scan-status", "ML + Heuristic Engine Ready", false);
      });
    }
    if ($("sms-clear-btn")) {
      $("sms-clear-btn").addEventListener("click", () => {
        if ($("sms-content")) {
          $("sms-content").value = "";
          $("sms-content").dispatchEvent(new Event("input"));
        }
        if ($("sms-inline-result")) $("sms-inline-result").replaceChildren();
        setScanStatus("sms-scan-status", "Smishing Detector Ready", false);
      });
    }
    if ($("qr-clear-btn")) {
      $("qr-clear-btn").addEventListener("click", () => {
        selectedQrFile = null;
        stopCameraScanner();
        if ($("qr-file-input")) $("qr-file-input").value = "";
        if ($("qr-preview-img")) {
          $("qr-preview-img").onerror = null;
          $("qr-preview-img").src = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=";
        }
        if ($("qr-preview-box")) $("qr-preview-box").hidden = true;
        setText("qr-file-meta", "PNG, JPEG, WEBP, BMP, GIF • Max 5 MB");
        if ($("qr-inline-result")) $("qr-inline-result").replaceChildren();
        setScanStatus("qr-scan-status", "In-Memory OpenCV + Camera Ready", false);
      });
    }

    // QR upload + Camera controls
    if ($("qr-file-input")) {
      $("qr-file-input").addEventListener("change", (e) => {
        if (e.target.files && e.target.files[0]) selectQrFile(e.target.files[0]);
        e.target.value = "";
      });
    }
    const drop = $("qr-dropzone");
    if (drop) {
      drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("dragover"); });
      drop.addEventListener("dragleave", () => drop.classList.remove("dragover"));
      drop.addEventListener("drop", (e) => {
        e.preventDefault();
        drop.classList.remove("dragover");
        if (e.dataTransfer.files && e.dataTransfer.files[0]) selectQrFile(e.dataTransfer.files[0]);
      });
    }
    if ($("demo-qr-phish-btn")) $("demo-qr-phish-btn").addEventListener("click", () => loadSampleQr("/static/demo_qr_phish.png", "demo_qr_phish.png"));
    if ($("demo-qr-safe-btn")) $("demo-qr-safe-btn").addEventListener("click", () => loadSampleQr("/static/demo_qr_safe.png", "demo_qr_safe.png"));
    if ($("qr-cam-start-btn")) $("qr-cam-start-btn").addEventListener("click", startCameraScanner);
    if ($("qr-cam-stop-btn")) $("qr-cam-stop-btn").addEventListener("click", stopCameraScanner);
    if ($("qr-cam-capture-btn")) $("qr-cam-capture-btn").addEventListener("click", captureCameraFrameAndScan);

    // Presets
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
    });

    // History, Reports, Privacy
    if ($("refresh-dashboard-btn")) $("refresh-dashboard-btn").addEventListener("click", loadDashboard);
    if ($("refresh-history-btn")) $("refresh-history-btn").addEventListener("click", loadHistory);
    if ($("history-type-filter")) $("history-type-filter").addEventListener("change", loadHistory);
    if ($("history-risk-filter")) $("history-risk-filter").addEventListener("change", loadHistory);
    if ($("history-search-input")) {
      let debounceTimer = null;
      $("history-search-input").addEventListener("input", () => {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(loadHistory, 220);
      });
    }
    if ($("clear-history-btn")) $("clear-history-btn").addEventListener("click", clearAllHistory);
    if ($("privacy-clear-btn")) $("privacy-clear-btn").addEventListener("click", clearAllHistory);
    if ($("download-report-btn")) $("download-report-btn").addEventListener("click", downloadJsonReport);
    if ($("download-pdf-btn")) $("download-pdf-btn").addEventListener("click", downloadPdfReport);
    if ($("analytics-pdf-btn")) $("analytics-pdf-btn").addEventListener("click", downloadPdfReport);
    if ($("dashboard-pdf-btn")) $("dashboard-pdf-btn").addEventListener("click", downloadPdfReport);
    if ($("history-pdf-btn")) $("history-pdf-btn").addEventListener("click", downloadPdfReport);
    if ($("profile-pdf-btn")) $("profile-pdf-btn").addEventListener("click", downloadPdfReport);

    if ($("privacy-store-toggle")) {
      $("privacy-store-toggle").addEventListener("change", async (e) => {
        try {
          await apiRequest("/api/privacy/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ store_history: e.target.checked }),
          });
          setText(
            "sys-privacy-text",
            e.target.checked ? "Zero Raw Text • SQLite Summaries" : "In-Memory Only (Zero Storage)"
          );
          showToast(t("toast_privacy_saved"), "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }

    if ($("analytics-days-filter")) $("analytics-days-filter").addEventListener("change", loadAnalytics);
    if ($("analytics-cadence-select")) $("analytics-cadence-select").addEventListener("change", redrawAnalyticsCharts);
    if ($("reports-days-filter")) $("reports-days-filter").addEventListener("change", loadReports);
    if ($("analytics-sync-live-btn")) $("analytics-sync-live-btn").addEventListener("click", () => syncLiveFeedsFromView("analytics-sync-live-btn", loadAnalytics));
    if ($("reports-sync-live-btn")) $("reports-sync-live-btn").addEventListener("click", () => syncLiveFeedsFromView("reports-sync-live-btn", loadReports));
    if ($("overview-sync-live-btn")) $("overview-sync-live-btn").addEventListener("click", () => syncLiveFeedsFromView("overview-sync-live-btn", loadDashboard));

    // Bind Chart Interactive Hover Tooltips
    bindCanvasTooltip("activity-line-chart", "activity-tooltip", (x, y) => {
      const hit = activityHitPoints.find((p) => Math.hypot(p.x - x, p.y - y) < 22);
      return hit ? hit.text : null;
    });
    bindCanvasTooltip("analytics-activity-chart", "analytics-activity-tooltip", (x, y) => {
      const hit = analyticsActivityHits.find((p) => Math.hypot(p.x - x, p.y - y) < 22);
      return hit ? hit.text : null;
    });
    bindCanvasTooltip("channel-bar-chart", "channel-tooltip", (x, y) => {
      const bar = channelHitBars.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
      return bar ? bar.text : null;
    });
    bindCanvasTooltip("analytics-channel-chart", "analytics-channel-tooltip", (x, y) => {
      const bar = analyticsChannelHits.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
      return bar ? bar.text : null;
    });
    bindCanvasTooltip("analytics-msg-chart", "analytics-msg-tooltip", (x, y) => {
      const bar = analyticsMsgHitBars.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
      return bar ? bar.text : null;
    });
    bindCanvasTooltip("dashboard-category-chart", "dash-cat-tooltip", (x, y) => {
      const bar = dashCategoryHits.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
      return bar ? bar.text : null;
    });
    bindCanvasTooltip("category-bar-chart", "category-tooltip", (x, y) => {
      const bar = categoryHitBars.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
      return bar ? bar.text : null;
    });
    const resolveDonutTooltip = (getSegments) => (x, y, canvas) => {
      const cx = canvas.width / 2;
      const cy = canvas.height / 2;
      const dist = Math.hypot(x - cx, y - cy);
      if (dist < 56 || dist > 92) return null;
      let ang = Math.atan2(y - cy, x - cx);
      if (ang < -Math.PI / 2) ang += Math.PI * 2;
      const segmentsList = getSegments() || [];
      const seg = segmentsList.find((s) => ang >= s.start && ang <= s.end);
      if (!seg) return null;
      const pct = seg.total > 0 ? Math.round((seg.seg.value / seg.total) * 100) : 0;
      return seg.seg.label + ": " + seg.seg.value + " (" + pct + "%)";
    };
    bindCanvasTooltip("risk-donut-chart", "donut-tooltip", resolveDonutTooltip(() => donutHitSegments));
    bindCanvasTooltip("analytics-url-risk-chart", "analytics-url-tooltip", resolveDonutTooltip(() => analyticsUrlDonutHits));

    applyTheme(currentTheme, false);
    applyLanguage(currentLang, false);
    renderNotifications();
    if (window.SafeLinkV2 && window.SafeLinkV2.init) {
      window.SafeLinkV2.init({
        apiRequest,
        buildResultNode,
        renderLoadingSkeleton,
        showToast,
        loadDashboard,
        getLang: () => currentLang,
      });
    }
    if (window.SafeLinkNext && window.SafeLinkNext.init) {
      window.SafeLinkNext.init({
        apiRequest,
        buildResultNode,
        renderLoadingSkeleton,
        showToast,
        switchView,
        getLang: () => currentLang,
      });
    }
    if (window.SafeLinkV3 && window.SafeLinkV3.init) {
      window.SafeLinkV3.init({
        apiRequest,
        showToast,
        switchView,
        getLang: () => currentLang,
      });
    }
    if (window.SafeLinkHybrid && window.SafeLinkHybrid.init) {
      window.SafeLinkHybrid.init({
        showToast,
        switchView,
      });
    }
    if (window.SafeLinkThreatMap && window.SafeLinkThreatMap.init) {
      window.SafeLinkThreatMap.init({
        apiRequest,
        showToast,
      });
    }
    checkHealth();
    loadDashboard();

    // Periodically refresh real-time system health every 60s while tab is visible
    window.setInterval(() => {
      if (!document.hidden) checkHealth();
    }, 60000);

    let resizeTimer = null;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(redrawOverviewCharts, 140);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();

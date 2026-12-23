/**
 * SafeLink AI — Hybrid Premium UI/UX Controller
 * Handles:
 *  - Light Professional Formal Report Preview & Print Layout (zero raw message stored/shown)
 *  - Smooth animated KPI counters (respecting prefers-reduced-motion)
 *  - Keyboard quick-nav shortcuts (Alt+1..5)
 * Security: 100% XSS-safe DOM APIs (zero unsafe HTML sinks or dynamic script execution).
 */
(function () {
  "use strict";

  let ctx = null;
  let lastResult = null;

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function animateCounter(node, targetVal) {
    if (!node) return;
    const goal = Number(targetVal);
    if (!Number.isFinite(goal)) return;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || goal === 0) {
      node.textContent = String(goal);
      return;
    }
    const start = 0;
    const duration = 420;
    const t0 = performance.now();
    function step(now) {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = String(Math.round(start + (goal - start) * eased));
      if (p < 1) window.requestAnimationFrame(step);
    }
    window.requestAnimationFrame(step);
  }

  function renderReportPreview() {
    const container = $("report-paper-preview");
    if (!container) return;
    container.replaceChildren();

    const paper = el("div", "report-paper-surface");

    // Branded formal header
    const head = el("div", "rp-header");
    const brand = el("div", "rp-brand");
    const logo = document.createElement("img");
    logo.src = "/static/safelink-logo.svg?v=12.0.0";
    logo.alt = "SafeLink AI Logo";
    const bCopy = el("div");
    bCopy.appendChild(el("h3", "", "SafeLink AI — Security Analysis Report"));
    bCopy.appendChild(el("span", "", "Intelligent Protection. Safer Digital Life."));
    brand.appendChild(logo);
    brand.appendChild(bCopy);
    head.appendChild(brand);

    const score = lastResult ? Number(lastResult.risk_score || 0) : null;
    const scoreCls = score === null ? "rp-score-low" : (score >= 61 ? "rp-score-high" : (score >= 31 ? "rp-score-med" : "rp-score-low"));
    head.appendChild(
      el(
        "span",
        `rp-score-badge ${scoreCls}`,
        lastResult ? `Risk Score: ${score} / 100 (${lastResult.severity_tier || lastResult.risk_level})` : "Awaiting Scan Result"
      )
    );
    paper.appendChild(head);

    if (!lastResult) {
      const empty = el("div", "rp-section");
      empty.appendChild(el("h4", "", "No Individual Scan Selected"));
      empty.appendChild(el("p", "", "Run any Email, SMS, URL, QR, Screenshot, Domain, Call, UPI, or Job/Lottery scan to preview its formal Light Professional report here. Aggregate SQLite telemetry remains available in the Export PDF button above."));
      paper.appendChild(empty);
      paper.appendChild(el("div", "rp-footer-note", "Privacy guarantee: SafeLink never stores or displays raw private email/SMS content in reports unless explicitly requested."));
      container.appendChild(paper);
      return;
    }

    // Metadata grid
    const meta = el("div", "rp-meta-grid");
    [
      ["Analysis ID", lastResult.analysis_id ? `#${lastResult.analysis_id}` : "Session Only (Privacy Mode)"],
      ["Date / Time (UTC)", lastResult.analyzed_at || new Date().toISOString().replace("T", " ").slice(0, 19) + "Z"],
      ["Input Category", (lastResult.analysis_type || "scan").toUpperCase()],
      ["Risk Classification", `${lastResult.risk_level || "Low Risk"} • ${lastResult.severity_tier || ""}`.trim()],
    ].forEach(([lbl, val]) => {
      const item = el("div", "rp-meta-item");
      item.appendChild(el("strong", "", lbl));
      item.appendChild(el("span", "", val));
      meta.appendChild(item);
    });
    paper.appendChild(meta);

    // Executive summary & detection method
    const sumSec = el("div", "rp-section");
    sumSec.appendChild(el("h4", "", "Executive Evidence Summary"));
    sumSec.appendChild(el("p", "", lastResult.summary || "No summary text provided."));
    const methodText = `Engine / Method: ${lastResult.engine_label || lastResult.engine_mode || "Hybrid ML + Heuristic"}` +
      (lastResult.model_confidence !== null && lastResult.model_confidence !== undefined
        ? ` • Calibrated ML Confidence: ${lastResult.model_confidence}% (separate from Risk Score)`
        : "");
    sumSec.appendChild(el("p", "", methodText));
    paper.appendChild(sumSec);

    // Evidence findings
    const reasons = lastResult.reasons || [];
    const evSec = el("div", "rp-section");
    evSec.appendChild(el("h4", "", `Triggered Indicators (${reasons.length})`));
    if (reasons.length) {
      const ul = el("ul");
      reasons.slice(0, 12).forEach((r) => {
        ul.appendChild(el("li", "", `[${r.category || "Signal"} / ${(r.severity || "medium").toUpperCase()}] ${r.title || ""} — ${r.description || ""}`));
      });
      evSec.appendChild(ul);
    } else {
      evSec.appendChild(el("p", "", "No suspicious heuristic indicators triggered."));
    }
    paper.appendChild(evSec);

    // Suspicious keywords & defanged URLs
    const kws = lastResult.suspicious_keywords || [];
    const urls = (lastResult.urls_analyzed || []).map((u) => u.defanged_url || u.url).filter(Boolean);
    if (kws.length || urls.length) {
      const artSec = el("div", "rp-section");
      artSec.appendChild(el("h4", "", "Flagged Keywords & Defanged URL Findings"));
      if (kws.length) {
        const kwWrap = el("p");
        kwWrap.appendChild(el("strong", "", "Keywords: "));
        kws.slice(0, 12).forEach((k) => kwWrap.appendChild(el("span", "rp-chip", k)));
        artSec.appendChild(kwWrap);
      }
      if (urls.length) {
        const uWrap = el("p");
        uWrap.appendChild(el("strong", "", "Defanged URLs (never visited): "));
        urls.slice(0, 6).forEach((u) => uWrap.appendChild(el("span", "rp-chip", u)));
        artSec.appendChild(uWrap);
      }
      paper.appendChild(artSec);
    }

    // Recommendations
    const recs = lastResult.recommendations || [];
    const recSec = el("div", "rp-section");
    recSec.appendChild(el("h4", "", "Recommended Protective Actions"));
    if (recs.length) {
      const ul = el("ul");
      recs.slice(0, 8).forEach((r) => ul.appendChild(el("li", "", r)));
      recSec.appendChild(ul);
    } else {
      recSec.appendChild(el("p", "", "Verify unexpected senders independently and never share OTPs, passwords, or UPI PINs."));
    }
    paper.appendChild(recSec);

    // Limitations & privacy footer
    const limText =
      "Limitations & Privacy Statement: Prototype estimate only — not a guaranteed security assessment. " +
      "Offline inspection does not perform live DNS/WHOIS/TLS checks unless external APIs are configured. " +
      "Raw private messages and images are excluded by default.";
    paper.appendChild(el("div", "rp-footer-note", limText));

    container.appendChild(paper);
  }

  async function downloadSinglePdf() {
    if (!lastResult) {
      if (ctx && ctx.showToast) ctx.showToast("Run a scan first to export an individual report PDF.", "error");
      return;
    }
    try {
      const resp = await fetch("/api/reports/analysis-pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          analysis_id: lastResult.analysis_id || null,
          analysis_type: lastResult.analysis_type || "url",
          risk_score: Number(lastResult.risk_score || 0),
          risk_level: lastResult.risk_level || "",
          severity_tier: lastResult.severity_tier || "",
          prediction: lastResult.prediction || "",
          detection_method: lastResult.engine_mode || "hybrid_ml_nlp_rules",
          analysis_source: lastResult.analysis_source || "local_offline",
          summary: lastResult.summary || "",
          reasons: (lastResult.reasons || []).slice(0, 12),
          suspicious_keywords: (lastResult.suspicious_keywords || []).slice(0, 12),
          defanged_urls: (lastResult.urls_analyzed || []).map((u) => u.defanged_url || u.url).filter(Boolean).slice(0, 8),
          recommendations: (lastResult.recommendations || []).slice(0, 8),
          include_raw: false,
        }),
      });
      if (!resp.ok) throw new Error("PDF export failed.");
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `safelink-report-${lastResult.analysis_id || "scan"}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      if (ctx && ctx.showToast) ctx.showToast("Light professional scan PDF downloaded (raw content excluded).", "success");
    } catch (err) {
      if (ctx && ctx.showToast) ctx.showToast(err.message || "PDF download failed.", "error");
    }
  }

  function bindEvents() {
    $("rp-print-btn")?.addEventListener("click", () => window.print());
    $("rp-download-single-pdf-btn")?.addEventListener("click", downloadSinglePdf);

    // Quick keyboard shortcuts: Alt+1 Overview, Alt+2 URL, Alt+3 Email, Alt+4 SMS, Alt+5 Reports
    document.addEventListener("keydown", (e) => {
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.target && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      const map = { "1": "overview", "2": "url", "3": "email", "4": "sms", "5": "reports" };
      if (map[e.key] && ctx && ctx.switchView) {
        e.preventDefault();
        ctx.switchView(map[e.key]);
      }
    });
  }

  window.SafeLinkHybrid = {
    init(context) {
      ctx = context;
      bindEvents();
      renderReportPreview();
    },
    onViewChange(viewName) {
      if (viewName === "reports") renderReportPreview();
    },
    recordResult(result) {
      lastResult = result;
      renderReportPreview();
    },
    animateDashboardKpis(dash) {
      if (!dash) return;
      animateCounter($("kpi-urls-scanned"), dash.urls_scanned_count || 0);
      animateCounter($("kpi-phishing"), dash.phishing_detected || 0);
      animateCounter($("kpi-safe-urls"), dash.safe_urls_count || 0);
      animateCounter($("kpi-high-msgs"), dash.high_risk_messages_count || 0);
    },
  };
})();

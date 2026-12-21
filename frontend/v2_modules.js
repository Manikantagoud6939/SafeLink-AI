/**
 * SafeLink 2.0 Advanced Modules Controller (XSS-Safe, Zero innerHTML / eval)
 * Handles Domain Intelligence, Email Authentication (SPF/DKIM/DMARC),
 * Screenshot OCR, Call Transcript Analyzer, UPI Scam Detection,
 * Job & Lottery Scam Detection, Single-Scan PDF Export (privacy opt-in),
 * Structured Incident Reports, User Feedback, and Admin Dashboard.
 */
(function () {
  "use strict";

  let selectedScreenshotFile = null;
  let lastIncidentPayload = null;
  let coreCtx = null;

  const V2_PRESETS = {
    "dom-sbi": { url: "https://onlinesb1-kyc-update.xyz/login" },
    "dom-redir": { url: "https://example-portal.top/auth?redirect=http://198.51.100.42/steal-otp" },
    "dom-entropy": { url: "https://a9x8q7k4m2p5z3w6n1.click/verify" },
    "dom-safe": { url: "https://learn.microsoft.com/en-us/defender/" },
    "hdr-fail": {
      sender: "Microsoft Security <alert@microsoft.com>",
      reply: "verify@scam-inbox.xyz",
      raw: [
        "From: Microsoft Security <alert@microsoft.com>",
        "Reply-To: verify@scam-inbox.xyz",
        "Return-Path: <bounce@untrusted-mailer.top>",
        "Received: from mail.untrusted-mailer.top (198.51.100.99)",
        "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=untrusted-mailer.top; dkim=none; dmarc=fail (p=REJECT)",
        "Subject: URGENT Password Reset Required",
      ].join("\n"),
    },
    "hdr-pass": {
      sender: "Microsoft 365 <no-reply@microsoft.com>",
      reply: "",
      raw: [
        "From: Microsoft 365 <no-reply@microsoft.com>",
        "Return-Path: <bounce@microsoft.com>",
        "Authentication-Results: spf=pass smtp.mailfrom=microsoft.com; dkim=pass header.d=microsoft.com; dmarc=pass",
        "Subject: Monthly Security Digest",
      ].join("\n"),
    },
    "hdr-empty": { sender: "", reply: "", raw: "" },
    "call-police": {
      text: "Hello, this is CBI Cyber Crime Cell. An FIR is registered against your Aadhaar for money laundering. You are under digital arrest. Do not disconnect the call and do not tell anyone. Transfer Rs 50,000 immediately to our safe account for verification.",
    },
    "call-hi": {
      text: "नमस्ते, मैं बैंक अधिकारी बोल रहा हूँ। आपका खाता फ्रीज होने वाला है। कृपया कॉल मत काटो और अपना ओटीपी अभी बताएं।",
    },
    "call-te": {
      text: "నమస్కారం, నేను బ్యాంకు అధికారి మాట్లాడుతున్నాను. మీ ఖాతా బ్లాక్ అవుతుంది. కాల్ కట్ చేయవద్దు మరియు మీ ఓటీపీ వెంటనే చెప్పండి.",
    },
    "call-safe": {
      text: "Hi, I am downstairs at the reception desk with your food delivery order. Please collect it whenever convenient. Thank you!",
    },
    "upi-refund": {
      upi: "instant-refund-help@ybl",
      amt: "15000",
      qr: "",
      text: "Congratulations! Your cashback refund of Rs 15,000 is ready. Approve the collect request and enter your UPI PIN to receive money immediately.",
    },
    "upi-qr": {
      upi: "",
      amt: "",
      qr: "upi://pay?pa=cashback-claim@oksbi&am=12500&cu=INR&tn=PrizeRefund",
      text: "Scan this QR code to receive your lottery refund.",
    },
    "upi-safe": {
      upi: "freshmart.store@okaxis",
      amt: "420",
      qr: "",
      text: "Grocery order #2041 invoice total Rs 420. Pay only at the store counter.",
    },
    "job-task": {
      text: "Work from home part-time task! Earn Rs 5000 per day liking YouTube videos and rating hotels with no interview. Contact HR on WhatsApp or Telegram immediately and pay a Rs 1,500 refundable registration fee to unlock tasks.",
    },
    "job-lottery": {
      text: "CONGRATULATIONS! You are our KBC lucky draw winner of Rs 25 lakh! Claim your prize now by paying a clearance fee and sending your Aadhaar and bank details.",
    },
    "job-safe": {
      text: "Thank you for applying for the Software Intern role at Contoso Engineering. Your technical interview is scheduled for Thursday at 10:00 AM via Microsoft Teams. No fees are ever charged during hiring.",
    },
  };

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function getLang() {
    return coreCtx ? coreCtx.getLang() : "en";
  }

  function toast(msg, type) {
    if (coreCtx && coreCtx.showToast) coreCtx.showToast(msg, type);
  }

  function setLoading(btn, loading) {
    if (!btn) return;
    btn.disabled = loading;
    const sp = btn.querySelector(".btn-spinner");
    if (sp) sp.hidden = !loading;
  }

  function setStatus(id, msg, scanning) {
    const node = $(id);
    if (!node) return;
    node.textContent = msg;
    node.classList.toggle("scanning", Boolean(scanning));
  }

  function skeleton(slot, msg) {
    if (coreCtx && coreCtx.renderLoadingSkeleton) {
      coreCtx.renderLoadingSkeleton(slot, msg);
    }
  }

  async function api(url, opts) {
    if (coreCtx && coreCtx.apiRequest) return coreCtx.apiRequest(url, opts);
    const resp = await fetch(url, opts);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || data.error || "Request failed");
    return data;
  }

  function buildExtraDetailCards(result) {
    const nodes = [];

    if (result.domain_intel) {
      const d = result.domain_intel;
      const card = el("article", "card mb-18");
      card.appendChild(el("h2", "", "Domain Intelligence Profile (Static / Offline)"));
      const grid = el("div", "url-anatomy-grid");
      [
        ["Registered Domain", d.registered_domain || "-"],
        ["Shannon Entropy", String(d.shannon_entropy ?? 0) + " bits/char"],
        ["Hyphens / Digits / Subdomains", `${d.hyphen_count} / ${d.digit_count} / ${d.subdomain_depth}`],
        ["Lookalike Match", d.lookalike_match ? `${d.lookalike_match.target_brand} (${d.lookalike_match.match_type}, dist ${d.lookalike_match.edit_distance})` : "None matched"],
        ["Static Redirect Hops", String((d.static_redirect_chain || []).length) + " (NOT followed)"],
        ["Domain Age / DNS", d.domain_age_note || "Not checked offline"],
      ].forEach(([lbl, val]) => {
        const box = el("div", "metric-mini-card");
        box.appendChild(el("span", "metric-mini-label", lbl));
        box.appendChild(el("span", "metric-mini-val mono-code", val));
        grid.appendChild(box);
      });
      card.appendChild(grid);
      nodes.push(card);
    }

    if (result.email_auth_details) {
      const a = result.email_auth_details;
      const card = el("article", "card mb-18");
      card.appendChild(el("h2", "", "SPF / DKIM / DMARC Header Verification"));
      const authGrid = el("div", "auth-status-grid");
      [["SPF", a.spf], ["DKIM", a.dkim], ["DMARC", a.dmarc]].forEach(([lbl, info]) => {
        const st = (info && info.status) || "missing";
        const box = el("div", "metric-mini-card");
        box.appendChild(el("span", "metric-mini-label", lbl + " Status"));
        const cls = st === "pass" ? "text-success" : (st === "fail" || st === "permerror" ? "text-danger" : "text-warning");
        box.appendChild(el("span", "metric-mini-val " + cls, st.toUpperCase() + (info && info.verified_from_header ? " (from header)" : " (unverified)")));
        authGrid.appendChild(box);
      });
      card.appendChild(authGrid);
      const meta = el("div", "spec-list");
      const m1 = el("div", "spec-item");
      m1.appendChild(el("strong", "", "Sender Domains"));
      m1.appendChild(el("span", "", `From: ${a.from_domain || "none"}  |  Reply-To: ${a.reply_to_domain || "none"}  |  Return-Path: ${a.return_path_domain || "none"}  |  Received hops: ${a.received_hops || 0}`));
      meta.appendChild(m1);
      const m2 = el("div", "spec-item");
      m2.appendChild(el("strong", "", "Offline Verification Notice"));
      m2.appendChild(el("span", "", a.note || "Missing headers are never treated as verified."));
      meta.appendChild(m2);
      card.appendChild(meta);
      nodes.push(card);
    }

    if (result.ocr_details) {
      const o = result.ocr_details;
      const card = el("article", "card mb-18");
      card.appendChild(el("h2", "", `Extracted Screenshot Text (${o.ocr_engine}, ${o.image_dimensions})`));
      card.appendChild(el("pre", "ocr-text-preview", o.extracted_text || "(No text — QR code decoded instead)"));
      if (o.embedded_qr_detected) {
        card.appendChild(
          el("div", "safety-callout mt-10", `Embedded QR Detected (never auto-opened): ${o.embedded_qr_defanged || ""}`)
        );
      }
      card.appendChild(el("div", "optional mt-10", "Image was processed locally and NOT saved to disk or database."));
      nodes.push(card);
    }

    if (result.upi_details) {
      const u = result.upi_details;
      const card = el("article", "card mb-18");
      card.appendChild(el("h2", "", "Decoded UPI Payment URI (No Payment Initiated)"));
      const grid = el("div", "url-anatomy-grid");
      [
        ["Payee VPA", u.payee_vpa || "-"],
        ["Payee Name", u.payee_name || "(Missing)"],
        ["Pre-Filled Amount", u.amount ? `${u.currency || "INR"} ${u.amount}` : "None"],
        ["Note / Memo", u.note || "-"],
      ].forEach(([lbl, val]) => {
        const box = el("div", "metric-mini-card");
        box.appendChild(el("span", "metric-mini-label", lbl));
        box.appendChild(el("span", "metric-mini-val mono-code", val));
        grid.appendChild(box);
      });
      card.appendChild(grid);
      nodes.push(card);
    }

    if (result.module_disclaimer) {
      nodes.push(el("div", "safety-callout mb-18", result.module_disclaimer));
    }

    return nodes;
  }

  function buildResultActionsBar(result, rawText) {
    const bar = el("div", "result-actions-bar");

    const includeRawLabel = el("label", "checkbox-row");
    const includeRawCheck = document.createElement("input");
    includeRawCheck.type = "checkbox";
    includeRawCheck.checked = false; // Privacy-safe default: OFF
    includeRawLabel.appendChild(includeRawCheck);
    includeRawLabel.appendChild(el("span", "", "Include raw text in PDF (off by default)"));

    const pdfBtn = el("button", "btn btn-primary btn-sm", "Download Scan PDF");
    pdfBtn.type = "button";
    pdfBtn.addEventListener("click", async () => {
      try {
        const kws = (result.highlights?.highlighted_keywords || []).map((k) => k.keyword);
        const defangedUrls = (result.urls_analyzed || []).map((u) => u.defanged_url || "").filter(Boolean);
        const resp = await fetch("/api/reports/analysis-pdf", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept-Language": getLang() },
          body: JSON.stringify({
            analysis_id: result.analysis_id ?? null,
            analysis_type: result.analysis_type || "url",
            risk_score: result.risk_score || 0,
            risk_level: result.risk_level || "",
            severity_tier: result.severity_tier || "",
            prediction: result.prediction || "",
            detection_method: result.detection_method || "hybrid_ml_nlp_rules",
            analysis_source: result.analysis_source || "local_offline",
            summary: result.summary || "",
            confidence_info: result.confidence_info || null,
            reasons: (result.reasons || []).map((r) => ({
              category: r.category,
              title: r.title,
              description: r.description,
              severity: r.severity,
            })),
            suspicious_keywords: kws,
            defanged_urls: defangedUrls,
            recommendations: result.recommendations || [],
            include_raw: Boolean(includeRawCheck.checked),
            raw_content: includeRawCheck.checked ? String(rawText || result.ocr_details?.extracted_text || "") : "",
          }),
        });
        if (!resp.ok) throw new Error("PDF generation failed (" + resp.status + ")");
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `safelink-${result.analysis_type || "scan"}-report.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast("Single-scan PDF downloaded.", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    const incBtn = el("button", "btn btn-ghost btn-sm", "Generate Incident Report");
    incBtn.type = "button";
    incBtn.addEventListener("click", () => openIncidentReport(result));

    const fbPhish = el("button", "btn btn-danger-outline btn-sm", "Flag: Phishing");
    fbPhish.type = "button";
    fbPhish.addEventListener("click", () => quickFeedback(result, "phishing"));

    const fbSafe = el("button", "btn btn-ghost btn-sm", "Flag: Legitimate");
    fbSafe.type = "button";
    fbSafe.addEventListener("click", () => quickFeedback(result, "legitimate"));

    bar.appendChild(pdfBtn);
    bar.appendChild(includeRawLabel);
    if (window.SafeLinkNext && window.SafeLinkNext.buildInvestigateButton) {
      bar.appendChild(window.SafeLinkNext.buildInvestigateButton(result, rawText));
    }
    bar.appendChild(incBtn);
    bar.appendChild(fbPhish);
    bar.appendChild(fbSafe);
    return bar;
  }

  async function quickFeedback(result, label) {
    try {
      const res = await api("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          analysis_id: result.analysis_id ?? null,
          analysis_type: result.analysis_type || "url",
          predicted_label: result.prediction || "",
          user_label: label,
          privacy_consent: false,
          note: "",
        }),
      });
      toast(`Feedback #${res.id} queued for manual review (no auto-retraining).`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function openIncidentReport(result) {
    const reqBody = {
      analysis_id: result.analysis_id ?? null,
      analysis_type: result.analysis_type || "url",
      risk_score: result.risk_score || 0,
      severity_tier: result.severity_tier || result.risk_level || "Suspicious",
      summary: result.summary || "",
      reasons: (result.reasons || []).map((r) => ({
        category: r.category,
        title: r.title,
        severity: r.severity,
      })),
      defanged_urls: (result.urls_analyzed || []).map((u) => u.defanged_url || "").filter(Boolean),
      recommendations: result.recommendations || [],
      detection_method: result.detection_method || "hybrid_ml_nlp_rules",
    };
    try {
      const inc = await api("/api/incidents/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(reqBody),
      });
      lastIncidentPayload = reqBody;
      const body = $("incident-modal-body");
      if (body) {
        body.replaceChildren();
        const addItem = (title, text) => {
          const item = el("div", "spec-item");
          item.appendChild(el("strong", "", title));
          item.appendChild(el("span", "", text));
          body.appendChild(item);
        };
        addItem(`Incident ID: ${inc.incident_id}`, `Channel: ${inc.channel.toUpperCase()}  |  Risk: ${inc.risk_score}/100 (${inc.severity_tier})  |  Auto-submitted: NO`);
        addItem("Summary", inc.summary || "-");
        addItem("Immediate Containment Steps", (inc.containment_steps || []).join(" • "));
        (inc.official_reporting_guidance || []).forEach((ch) => {
          addItem(ch.name, `${ch.contact} — ${ch.when}`);
        });
        addItem("Safety Notice", inc.notice);
      }
      const backdrop = $("incident-modal-backdrop");
      if (backdrop) backdrop.hidden = false;
      toast(`Incident ${inc.incident_id} prepared (NOT sent automatically).`, "info");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderResultInto(slotId, result, rawText) {
    const slot = $(slotId);
    if (!slot || !coreCtx) return;
    slot.replaceChildren(coreCtx.buildResultNode(result, rawText));
    slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (coreCtx.loadDashboard) coreCtx.loadDashboard();
  }

  // Admin Dashboard loader (token kept in memory only, never persisted)
  async function loadAdminDashboard() {
    const token = ($("admin-token-input")?.value || "").trim();
    const headers = token ? { "X-Admin-Token": token } : {};
    try {
      const [overview, fb] = await Promise.all([
        api("/api/admin/overview", { headers }),
        api("/api/admin/feedback", { headers }),
      ]);
      const noteEl = $("admin-auth-note");
      if (noteEl) {
        noteEl.textContent = overview.admin_auth_required
          ? "Token-protected Admin View — aggregated stats only; raw private content never exposed."
          : "Local Demo Mode (set SAFELINK_ADMIN_TOKEN in .env to require token auth) — aggregated stats only; auto-retraining disabled.";
      }

      const grid = $("admin-kpi-grid");
      if (grid) {
        grid.replaceChildren();
        const src = overview.analysis_source_breakdown || {};
        const fbc = overview.feedback_counts || {};
        [
          ["Total Analyses", overview.total_analyses ?? 0],
          ["High / Critical", overview.high_risk_count ?? 0],
          ["Local / Offline", src.local_offline ?? 0],
          ["Live API Checks", src.live_api ?? 0],
          ["Pending Feedback", fbc.pending ?? 0],
          ["Incident Drafts", overview.incident_reports_count ?? 0],
        ].forEach(([lbl, val]) => {
          const c = el("div", "metric-mini-card");
          c.appendChild(el("span", "metric-mini-label", lbl));
          c.appendChild(el("span", "metric-mini-val", val));
          grid.appendChild(c);
        });
      }

      const modelBox = $("admin-model-box");
      if (modelBox) {
        modelBox.replaceChildren();
        const tm = overview.test_metrics || {};
        [
          ["Model Version", overview.model_version || "Unavailable"],
          ["ML Loaded", overview.ml_model_loaded ? "Yes (Calibrated)" : "No (Heuristic Fallback)"],
          ["Held-Out Test Metrics", tm.accuracy != null ? `Acc ${(tm.accuracy * 100).toFixed(1)}% • Prec ${(tm.precision * 100).toFixed(1)}% • Rec ${(tm.recall * 100).toFixed(1)}% • F1 ${(tm.f1_score * 100).toFixed(1)}%` : "Unavailable"],
          ["Auto-Retraining Policy", "Disabled — manual review required before any dataset update."],
        ].forEach(([k, v]) => {
          const item = el("div", "spec-item");
          item.appendChild(el("strong", "", k));
          item.appendChild(el("span", "", v));
          modelBox.appendChild(item);
        });
      }

      const svcBox = $("admin-services-box");
      if (svcBox) {
        svcBox.replaceChildren();
        const s = overview.services || {};
        const ti = s.threat_intelligence || {};
        [
          ["OCR Engine", s.ocr_available ? `Available (${s.ocr_engine})` : "Unavailable"],
          ["Google Safe Browsing", ti.google_safe_browsing_configured ? "Configured" : "Not Configured (Offline)"],
          ["VirusTotal API", ti.virustotal_configured ? "Configured" : "Not Configured (Offline)"],
          ["Microsoft Ecosystem", s.microsoft?.any_active ? "Active" : "Inactive Blueprints"],
        ].forEach(([k, v]) => {
          const item = el("div", "spec-item");
          item.appendChild(el("strong", "", k));
          item.appendChild(el("span", "", v));
          svcBox.appendChild(item);
        });
      }

      const tbody = $("admin-feedback-tbody");
      if (tbody) {
        tbody.replaceChildren();
        const items = fb.items || [];
        if (items.length === 0) {
          const tr = el("tr");
          const td = el("td", "empty-cell", "No feedback submissions queued.");
          td.colSpan = 7;
          tr.appendChild(td);
          tbody.appendChild(tr);
        } else {
          items.forEach((row) => {
            const tr = el("tr");
            tr.appendChild(el("td", "cell-nowrap", "#" + row.id));
            tr.appendChild(el("td", "cell-nowrap", (row.created_at || "").replace("T", " ").slice(0, 19)));
            tr.appendChild(el("td", "cell-nowrap", (row.analysis_type || "").toUpperCase()));
            tr.appendChild(el("td", "cell-nowrap", row.user_label || "-"));
            tr.appendChild(el("td", "cell-summary", row.redacted_note || "(no note / privacy-only)"));
            tr.appendChild(el("td", "cell-nowrap", row.review_status || "pending"));
            const actTd = el("td");
            const actions = el("div", "admin-review-actions");
            if (row.review_status === "pending") {
              ["approved", "rejected"].forEach((st) => {
                const b = el("button", st === "approved" ? "btn btn-ghost btn-sm" : "btn btn-danger-outline btn-sm", st === "approved" ? "Approve" : "Reject");
                b.type = "button";
                b.addEventListener("click", async () => {
                  try {
                    await api(`/api/admin/feedback/${row.id}/review`, {
                      method: "POST",
                      headers: Object.assign({ "Content-Type": "application/json" }, headers),
                      body: JSON.stringify({ status: st, reviewer_note: `Reviewed via Admin Dashboard (${st})` }),
                    });
                    toast(`Feedback #${row.id} marked ${st}.`, "success");
                    loadAdminDashboard();
                  } catch (err) {
                    toast(err.message, "error");
                  }
                });
                actions.appendChild(b);
              });
            } else {
              actions.appendChild(el("span", "optional", "Reviewed"));
            }
            actTd.appendChild(actions);
            tr.appendChild(actTd);
            tbody.appendChild(tr);
          });
        }
      }
    } catch (err) {
      toast(err.message, "error");
      const noteEl = $("admin-auth-note");
      if (noteEl) noteEl.textContent = "Access denied or error: " + err.message;
    }
  }

  function applyV2Preset(key) {
    const p = V2_PRESETS[key];
    if (!p) return;
    if (key.startsWith("dom-")) {
      if ($("domain-input")) $("domain-input").value = p.url || "";
    } else if (key.startsWith("hdr-")) {
      if ($("hdr-sender-input")) $("hdr-sender-input").value = p.sender || "";
      if ($("hdr-reply-input")) $("hdr-reply-input").value = p.reply || "";
      if ($("hdr-raw-input")) $("hdr-raw-input").value = p.raw || "";
    } else if (key.startsWith("call-")) {
      if ($("call-transcript-input")) $("call-transcript-input").value = p.text || "";
    } else if (key.startsWith("upi-")) {
      if ($("upi-id-input")) $("upi-id-input").value = p.upi || "";
      if ($("upi-amount-input")) $("upi-amount-input").value = p.amt || "";
      if ($("upi-qr-input")) $("upi-qr-input").value = p.qr || "";
      if ($("upi-text-input")) $("upi-text-input").value = p.text || "";
    } else if (key.startsWith("job-")) {
      if ($("job-lottery-input")) $("job-lottery-input").value = p.text || "";
    }
    toast("Demo sample loaded.", "info");
  }

  function bindV2Events() {
    document.querySelectorAll("[data-v2-preset]").forEach((btn) => {
      btn.addEventListener("click", () => applyV2Preset(btn.dataset.v2Preset));
    });

    // Domain Intelligence
    const domForm = $("domain-form");
    if (domForm) {
      domForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const url = ($("domain-input")?.value || "").trim();
        if (!url) return toast("Enter a domain or URL to inspect.", "error");
        if (/\s/.test(url)) {
          setStatus("domain-scan-status", "Validation warning", false);
          return toast("Domain or URL must not contain spaces or line breaks.", "error");
        }
        const schemeMatch = url.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
        if (schemeMatch) {
          const sch = schemeMatch[1].toLowerCase();
          if (sch !== "http" && sch !== "https") {
            setStatus("domain-scan-status", "Disallowed URL scheme", false);
            return toast(`Disallowed scheme '${sch}:'. Use http://, https://, or a bare domain.`, "error");
          }
          if (!/^https?:\/\//i.test(url)) {
            setStatus("domain-scan-status", "Invalid URL syntax", false);
            return toast("Invalid URL syntax after scheme.", "error");
          }
        }
        try {
          const parsed = new URL(/^https?:\/\//i.test(url) ? url : "http://" + url);
          const host = parsed.hostname || "";
          if (!host || (host !== "localhost" && !host.startsWith("[") && host.indexOf(".") === -1)) {
            setStatus("domain-scan-status", "Invalid domain name", false);
            return toast("Enter a valid domain name (e.g. example.com) or IP address.", "error");
          }
        } catch (_) {
          setStatus("domain-scan-status", "Invalid URL syntax", false);
          return toast("Invalid URL structure. Check host and port syntax.", "error");
        }
        setLoading($("domain-submit-btn"), true);
        setStatus("domain-scan-status", "Profiling domain...", true);
        skeleton($("domain-inline-result"), "Running offline lookalike, entropy & redirect analysis...");
        try {
          const res = await api("/api/analyze/domain", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, language: getLang() }),
          });
          renderResultInto("domain-inline-result", res, url);
          setStatus("domain-scan-status", `Completed — ${res.risk_score}/100`, false);
        } catch (err) {
          $("domain-inline-result")?.replaceChildren();
          setStatus("domain-scan-status", "Validation error", false);
          toast(err.message, "error");
        } finally {
          setLoading($("domain-submit-btn"), false);
        }
      });
    }
    $("domain-clear-btn")?.addEventListener("click", () => {
      if ($("domain-input")) $("domain-input").value = "";
      $("domain-inline-result")?.replaceChildren();
      setStatus("domain-scan-status", "Offline Lexical + Lookalike Engine Ready", false);
    });

    // Email Authentication
    $("email-auth-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      setLoading($("email-auth-submit-btn"), true);
      setStatus("email-auth-status", "Parsing RFC 5322 headers...", true);
      skeleton($("email-auth-inline-result"), "Checking From/Reply-To & SPF/DKIM/DMARC...");
      try {
        const res = await api("/api/analyze/email-auth", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            raw_headers: $("hdr-raw-input")?.value || "",
            sender: $("hdr-sender-input")?.value || "",
            reply_to: $("hdr-reply-input")?.value || "",
            language: getLang(),
          }),
        });
        renderResultInto("email-auth-inline-result", res, $("hdr-raw-input")?.value || "");
        setStatus("email-auth-status", `Status: ${res.email_auth_details?.overall_status || "done"}`, false);
      } catch (err) {
        $("email-auth-inline-result")?.replaceChildren();
        setStatus("email-auth-status", "Header audit error", false);
        toast(err.message, "error");
      } finally {
        setLoading($("email-auth-submit-btn"), false);
      }
    });
    $("email-auth-clear-btn")?.addEventListener("click", () => {
      if ($("hdr-sender-input")) $("hdr-sender-input").value = "";
      if ($("hdr-reply-input")) $("hdr-reply-input").value = "";
      if ($("hdr-raw-input")) $("hdr-raw-input").value = "";
      $("email-auth-inline-result")?.replaceChildren();
      setStatus("email-auth-status", "RFC 5322 Header Parser Ready", false);
    });

    // Screenshot OCR
    const ssInput = $("screenshot-file-input");
    const selectSs = (file) => {
      if (!file) return;
      if (!/\.(png|jpe?g)$/i.test(file.name)) {
        return toast("Screenshot analyzer only accepts PNG, JPG, or JPEG images.", "error");
      }
      if (file.size > 5 * 1024 * 1024) {
        return toast("Screenshot exceeds 5 MB limit.", "error");
      }
      selectedScreenshotFile = file;
      setStatus("screenshot-file-meta", `${file.name} (${Math.round(file.size / 1024)} KB)`);
    };
    ssInput?.addEventListener("change", (e) => {
      if (e.target.files && e.target.files[0]) selectSs(e.target.files[0]);
      e.target.value = "";
    });
    const ssDrop = $("screenshot-dropzone");
    ssDrop?.addEventListener("dragover", (e) => { e.preventDefault(); ssDrop.classList.add("dragover"); });
    ssDrop?.addEventListener("dragleave", () => ssDrop.classList.remove("dragover"));
    ssDrop?.addEventListener("drop", (e) => {
      e.preventDefault();
      ssDrop.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) selectSs(e.dataTransfer.files[0]);
    });
    $("screenshot-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!selectedScreenshotFile) return toast("Select a PNG, JPG, or JPEG screenshot first.", "error");
      setLoading($("screenshot-submit-btn"), true);
      setStatus("screenshot-status", "Running local OCR...", true);
      skeleton($("screenshot-inline-result"), "Extracting text locally and analyzing threats...");
      try {
        const fd = new FormData();
        fd.append("file", selectedScreenshotFile);
        fd.append("language", getLang());
        const res = await api("/api/analyze/screenshot", { method: "POST", body: fd });
        renderResultInto("screenshot-inline-result", res, res.ocr_details?.extracted_text || "");
        setStatus("screenshot-status", `OCR complete (${res.risk_score}/100)`, false);
      } catch (err) {
        $("screenshot-inline-result")?.replaceChildren();
        setStatus("screenshot-status", "OCR error", false);
        toast(err.message, "error");
      } finally {
        setLoading($("screenshot-submit-btn"), false);
      }
    });
    $("screenshot-clear-btn")?.addEventListener("click", () => {
      selectedScreenshotFile = null;
      if ($("screenshot-file-input")) $("screenshot-file-input").value = "";
      setStatus("screenshot-file-meta", "PNG, JPG, JPEG only • Max 5 MB");
      $("screenshot-inline-result")?.replaceChildren();
      setStatus("screenshot-status", "Local OCR Engine Ready", false);
    });

    // Call Transcript Analyzer
    $("call-file-input")?.addEventListener("change", async (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      if (!f.name.toLowerCase().endsWith(".txt")) {
        e.target.value = "";
        return toast("Only .txt transcript files are permitted.", "error");
      }
      if (f.size > 30 * 1024) {
        e.target.value = "";
        return toast("Transcript file exceeds 30 KB limit.", "error");
      }
      setLoading($("call-submit-btn"), true);
      skeleton($("call-inline-result"), "Analyzing uploaded call transcript...");
      try {
        const fd = new FormData();
        fd.append("file", f);
        fd.append("language", getLang());
        const res = await api("/api/analyze/transcript-file", { method: "POST", body: fd });
        renderResultInto("call-inline-result", res, null);
        setStatus("call-status", `Analyzed file (${res.risk_score}/100)`, false);
      } catch (err) {
        $("call-inline-result")?.replaceChildren();
        setStatus("call-status", "Transcript error", false);
        toast(err.message, "error");
      } finally {
        e.target.value = "";
        setLoading($("call-submit-btn"), false);
      }
    });
    $("call-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = ($("call-transcript-input")?.value || "").trim();
      if (!text) return toast("Paste a call transcript or upload a .txt file.", "error");
      setLoading($("call-submit-btn"), true);
      setStatus("call-status", "Scanning transcript...", true);
      skeleton($("call-inline-result"), "Checking impersonation, OTP, threat & payment pressure...");
      try {
        const res = await api("/api/analyze/call-transcript", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ transcript: text, language: getLang() }),
        });
        renderResultInto("call-inline-result", res, text);
        setStatus("call-status", `Completed (${res.risk_score}/100)`, false);
      } catch (err) {
        $("call-inline-result")?.replaceChildren();
        setStatus("call-status", "Transcript error", false);
        toast(err.message, "error");
      } finally {
        setLoading($("call-submit-btn"), false);
      }
    });
    $("call-clear-btn")?.addEventListener("click", () => {
      if ($("call-transcript-input")) $("call-transcript-input").value = "";
      if ($("call-file-input")) $("call-file-input").value = "";
      $("call-inline-result")?.replaceChildren();
      setStatus("call-status", "Transcript-Only (EN / HI / TE)", false);
    });

    // UPI Payment Analyzer
    $("upi-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        text: ($("upi-text-input")?.value || "").trim(),
        upi_id: ($("upi-id-input")?.value || "").trim(),
        amount: ($("upi-amount-input")?.value || "").trim(),
        qr_payload: ($("upi-qr-input")?.value || "").trim(),
        language: getLang(),
      };
      if (!payload.text && !payload.upi_id && !payload.qr_payload) {
        return toast("Provide a payment message, UPI ID, or UPI QR URI.", "error");
      }
      setLoading($("upi-submit-btn"), true);
      setStatus("upi-status", "Checking UPI scam signals...", true);
      skeleton($("upi-inline-result"), "Inspecting payment request safely (zero payment execution)...");
      try {
        const res = await api("/api/analyze/upi", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        renderResultInto("upi-inline-result", res, payload.text || payload.qr_payload);
        setStatus("upi-status", `Completed (${res.risk_score}/100)`, false);
      } catch (err) {
        $("upi-inline-result")?.replaceChildren();
        setStatus("upi-status", "Payment analysis error", false);
        toast(err.message, "error");
      } finally {
        setLoading($("upi-submit-btn"), false);
      }
    });
    $("upi-clear-btn")?.addEventListener("click", () => {
      ["upi-id-input", "upi-amount-input", "upi-qr-input", "upi-text-input"].forEach((id) => {
        if ($(id)) $(id).value = "";
      });
      $("upi-inline-result")?.replaceChildren();
      setStatus("upi-status", "Payment Safety Engine Ready", false);
    });

    // Job & Lottery Analyzer
    $("job-lottery-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = ($("job-lottery-input")?.value || "").trim();
      if (!text) return toast("Paste a job offer or prize message first.", "error");
      setLoading($("job-lottery-submit-btn"), true);
      setStatus("job-status", "Analyzing offer...", true);
      skeleton($("job-lottery-inline-result"), "Checking advance-fee, task scam & lottery lures...");
      try {
        const res = await api("/api/analyze/job-lottery", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: text, language: getLang() }),
        });
        renderResultInto("job-lottery-inline-result", res, text);
        setStatus("job-status", `Completed (${res.risk_score}/100)`, false);
      } catch (err) {
        $("job-lottery-inline-result")?.replaceChildren();
        setStatus("job-status", "Offer analysis error", false);
        toast(err.message, "error");
      } finally {
        setLoading($("job-lottery-submit-btn"), false);
      }
    });
    $("job-lottery-clear-btn")?.addEventListener("click", () => {
      if ($("job-lottery-input")) $("job-lottery-input").value = "";
      $("job-lottery-inline-result")?.replaceChildren();
      setStatus("job-status", "Advance-Fee Detector Ready", false);
    });

    // Standalone Feedback form
    $("feedback-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawId = ($("fb-analysis-id")?.value || "").trim();
      let analysisId = null;
      if (rawId) {
        if (!/^[1-9]\d{0,17}$/.test(rawId)) {
          return toast("Scan ID must be a positive whole number (or leave blank).", "error");
        }
        analysisId = parseInt(rawId, 10);
      }
      const btn = $("fb-submit-btn");
      setLoading(btn, true);
      try {
        const res = await api("/api/feedback", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            analysis_id: analysisId,
            analysis_type: $("fb-channel-select")?.value || "url",
            user_label: $("fb-label-select")?.value || "phishing",
            privacy_consent: Boolean($("fb-consent-check")?.checked),
            note: ($("fb-note-input")?.value || "").trim(),
          }),
        });
        if ($("fb-note-input")) $("fb-note-input").value = "";
        if ($("fb-analysis-id")) $("fb-analysis-id").value = "";
        toast(`Feedback #${res.id} submitted for manual review (auto-retrain disabled).`, "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        setLoading(btn, false);
      }
    });

    // Admin Dashboard
    $("admin-refresh-btn")?.addEventListener("click", loadAdminDashboard);
    const exportVerifiedFeedback = async (fmt) => {
      const token = ($("admin-token-input")?.value || "").trim();
      const headers = token ? { "X-Admin-Token": token } : {};
      try {
        const resp = await fetch(`/api/admin/feedback/export?format=${fmt}`, { headers });
        if (!resp.ok) {
          let detail = "Export failed (" + resp.status + ")";
          try {
            const errJson = await resp.json();
            if (errJson && (errJson.detail || errJson.error)) detail = errJson.detail || errJson.error;
          } catch (_) {
            // Keep default status detail
          }
          throw new Error(detail);
        }
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `safelink-verified-feedback.${fmt}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast(`Verified feedback dataset (${fmt.toUpperCase()}) exported.`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    };
    $("admin-export-fb-csv-btn")?.addEventListener("click", () => exportVerifiedFeedback("csv"));
    $("admin-export-fb-json-btn")?.addEventListener("click", () => exportVerifiedFeedback("json"));

    // Incident Modal Controls
    const closeModal = () => {
      const bd = $("incident-modal-backdrop");
      if (bd) bd.hidden = true;
    };
    $("incident-modal-close")?.addEventListener("click", closeModal);
    $("incident-close-btn")?.addEventListener("click", closeModal);
    $("incident-download-pdf-btn")?.addEventListener("click", async () => {
      if (!lastIncidentPayload) return;
      try {
        const resp = await fetch("/api/incidents/pdf", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(lastIncidentPayload),
        });
        if (!resp.ok) throw new Error("Incident PDF export failed (" + resp.status + ")");
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "safelink-incident-report.pdf";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast("Incident PDF downloaded.", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  window.SafeLinkV2 = {
    init(ctx) {
      coreCtx = ctx;
      bindV2Events();
    },
    buildExtraDetailCards,
    buildResultActionsBar,
    loadAdminDashboard,
    updateAnalyticsSourceStrip(dash) {
      const src = (dash && dash.analysis_source_breakdown) || {};
      const localBadge = $("src-local-badge");
      const liveBadge = $("src-live-badge");
      if (localBadge) localBadge.textContent = `Local / Offline Analyses: ${src.local_offline ?? 0}`;
      if (liveBadge) liveBadge.textContent = `Live External API Analyses: ${src.live_api ?? 0}`;
    },
    async loadAnalyticsAvailability() {
      try {
        const [h, intSt] = await Promise.all([
          api("/api/health"),
          api("/api/integrations/status"),
        ]);
        const ti = intSt.threat_intelligence || {};
        const setBadge = (id, label, ok) => {
          const b = $(id);
          if (!b) return;
          b.textContent = label;
          b.className = "badge " + (ok ? "badge-info" : "badge-neutral");
        };
        setBadge("avail-ml-badge", h.ml_model_loaded ? "ML: Active" : "ML: Fallback", Boolean(h.ml_model_loaded));
        setBadge("avail-ocr-badge", h.ocr_available ? `OCR: ${h.ocr_engine}` : "OCR: Unavailable", Boolean(h.ocr_available));
        setBadge("avail-gsb-badge", ti.google_safe_browsing_configured ? "Safe Browsing: Configured" : "Safe Browsing: Offline", Boolean(ti.google_safe_browsing_configured));
        setBadge("avail-vt-badge", ti.virustotal_configured ? "VirusTotal: Configured" : "VirusTotal: Offline", Boolean(ti.virustotal_configured));
        setBadge("avail-ms-badge", intSt.microsoft?.any_active ? "Microsoft: Active" : "Microsoft: Inactive Blueprints", Boolean(intSt.microsoft?.any_active));
      } catch (_) {
        // Non-fatal telemetry enrichment
      }
    },
  };
})();

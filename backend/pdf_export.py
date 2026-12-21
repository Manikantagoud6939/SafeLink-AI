"""Zero-dependency valid PDF 1.4 security report generator for SafeLink."""

from __future__ import annotations

from datetime import datetime, timezone


def _pdf_escape(text: str) -> str:
    """Escape PDF literal string delimiters and coerce cleanly to printable ASCII."""
    safe = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in str(text))
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, max_chars: int = 88) -> list[str]:
    cleaned = " ".join(str(text).split())
    if len(cleaned) <= max_chars:
        return [cleaned]
    lines: list[str] = []
    current = ""
    for word in cleaned.split(" "):
        candidate = f"{current} {word}".strip()
        if len(candidate) <= max_chars:
            current = candidate
        else:
            if current:
                lines.append(current)
            current = word[:max_chars]
    if current:
        lines.append(current)
    return lines or [""]


def build_security_report_pdf(report_summary: dict) -> bytes:
    """Build a valid multi-section PDF 1.4 security report from real telemetry."""
    telemetry = report_summary.get("telemetry", {})
    eval_report = report_summary.get("model_evaluation", {})
    metrics = eval_report.get("test_metrics", {})
    dataset = eval_report.get("dataset", {})
    cm = eval_report.get("confusion_matrix", {})
    ms = report_summary.get("microsoft_integrations", {})

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    styled_lines: list[tuple[str, int, str]] = [
        ("SafeLink - Security Operations & Threat Intelligence Report", 15, "B"),
        (f"Generated: {generated_at}   |   Version: {report_summary.get('version', '2.0.0')}", 9, "R"),
        ("-" * 92, 9, "R"),
        ("1. LIVE TELEMETRY SUMMARY (REAL SQLITE DATA)", 11, "B"),
        (
            f"Total Scans: {telemetry.get('total_analyses', 0)}   |   "
            f"URLs Scanned: {telemetry.get('urls_scanned_count', 0)}   |   "
            f"Safe URLs: {telemetry.get('safe_urls_count', 0)}   |   "
            f"Phishing Detected: {telemetry.get('phishing_detected', 0)}   |   "
            f"High-Risk Messages: {telemetry.get('high_risk_messages_count', 0)}",
            10,
            "R",
        ),
        (
            f"Low Risk (0-30): {telemetry.get('low_risk_count', 0)}   |   "
            f"Medium Risk (31-60): {telemetry.get('medium_risk_count', 0)}   |   "
            f"High/Critical (61-100): {telemetry.get('high_risk_count', 0)}   |   "
            f"Avg Score: {telemetry.get('average_risk_score', 0)}",
            10,
            "R",
        ),
        ("Channel Breakdown:", 10, "B"),
    ]

    breakdown = telemetry.get("channel_breakdown", {})
    for ch in ("email", "sms", "url", "qr"):
        s = breakdown.get(ch, {})
        styled_lines.append(
            (
                f"  - {ch.upper():<6}: Low={s.get('low', 0)}, Medium={s.get('medium', 0)}, High={s.get('high', 0)}",
                9,
                "R",
            )
        )

    styled_lines.extend(
        [
            ("-" * 92, 9, "R"),
            ("2. HELD-OUT ML EVALUATION REPORT (ZERO DATA LEAKAGE)", 11, "B"),
            (f"Model: {eval_report.get('model_name', 'Calibrated Logistic Regression')}", 9, "R"),
            (
                f"Dataset Split: Train={dataset.get('train_samples', 0)} / Test={dataset.get('test_samples', 0)} "
                f"(Overlap={dataset.get('train_test_overlap', 0)})",
                9,
                "R",
            ),
            (
                f"Accuracy: {round(metrics.get('accuracy', 0) * 100, 1)}%   |   "
                f"Precision: {round(metrics.get('precision', 0) * 100, 1)}%   |   "
                f"Recall: {round(metrics.get('recall', 0) * 100, 1)}%   |   "
                f"F1-Score: {round(metrics.get('f1_score', 0) * 100, 1)}%   |   "
                f"FPR: {round(metrics.get('false_positive_rate', 0) * 100, 1)}%",
                9,
                "R",
            ),
            (
                f"Confusion Matrix: TN={cm.get('tn', 0)}, FP={cm.get('fp', 0)}, "
                f"FN={cm.get('fn', 0)}, TP={cm.get('tp', 0)}",
                9,
                "R",
            ),
            ("-" * 92, 9, "R"),
            ("3. PRIVACY, SECURITY & MICROSOFT ECOSYSTEM POSTURE", 11, "B"),
            ("Raw Message Storage: Disabled (SHA-256 non-reversible fingerprints + summaries only).", 9, "R"),
            (
                f"Microsoft Integrations Active: {'Yes' if ms.get('any_active') else 'No (OAuth/MSAL Blueprints Inactive Until Configured)'}",
                9,
                "R",
            ),
            ("-" * 92, 9, "R"),
            ("4. RECENT NON-SENSITIVE SCAN TELEMETRY", 11, "B"),
        ]
    )

    recent = telemetry.get("recent_analyses", [])
    if not recent:
        styled_lines.append(("No scans currently stored in SQLite.", 9, "R"))
    else:
        for row in recent[:10]:
            tier_or_level = row.get("severity_tier") or row.get("risk_level")
            line = (
                f"#{row.get('id')} [{str(row.get('analysis_type', '')).upper()}] "
                f"Score {row.get('risk_score')}/100 ({tier_or_level}) - {row.get('created_at', '')}: "
                f"{row.get('summary', '')}"
            )
            for wrapped in _wrap_line(line, max_chars=92):
                styled_lines.append((wrapped, 8, "R"))

    # Render lines into page content streams (max ~46 lines per page)
    pages_ops: list[str] = []
    cur_ops: list[str] = []
    y = 752
    for text, size, weight in styled_lines:
        if y < 54:
            pages_ops.append("\n".join(cur_ops))
            cur_ops = []
            y = 752
        font_ref = "/F2" if weight == "B" else "/F1"
        cur_ops.append(f"BT {font_ref} {size} Tf 48 {y} Td ({_pdf_escape(text)}) Tj ET")
        y -= size + 6
    if cur_ops or not pages_ops:
        pages_ops.append("\n".join(cur_ops))

    # Build valid PDF 1.4 objects cleanly with exact xref offsets
    objects: list[bytes] = []
    num_pages = len(pages_ops)
    # 1: Catalog, 2: Pages, 3: Font Regular, 4: Font Bold
    # Page i: obj 5 + 2*i, Content i: obj 6 + 2*i
    page_ids = [5 + 2 * i for i in range(num_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {num_pages} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    for i, ops in enumerate(pages_ops):
        content_bytes = ops.encode("ascii", errors="replace")
        content_id = 6 + 2 * i
        page_obj = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("ascii")
        content_obj = (
            f"<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii")
            + content_bytes
            + b"\nendstream"
        )
        objects.append(page_obj)
        objects.append(content_obj)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj_body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj_body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def _render_styled_lines_to_pdf(styled_lines: list[tuple[str, int, str]]) -> bytes:
    """Shared PDF 1.4 object writer for SafeLink reports."""
    pages_ops: list[str] = []
    cur_ops: list[str] = []
    y = 752
    for text, size, weight in styled_lines:
        if y < 54:
            pages_ops.append("\n".join(cur_ops))
            cur_ops = []
            y = 752
        font_ref = "/F2" if weight == "B" else "/F1"
        cur_ops.append(f"BT {font_ref} {size} Tf 48 {y} Td ({_pdf_escape(text)}) Tj ET")
        y -= size + 6
    if cur_ops or not pages_ops:
        pages_ops.append("\n".join(cur_ops))

    objects: list[bytes] = []
    num_pages = len(pages_ops)
    page_ids = [5 + 2 * i for i in range(num_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {num_pages} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    for i, ops in enumerate(pages_ops):
        content_bytes = ops.encode("ascii", errors="replace")
        content_id = 6 + 2 * i
        page_obj = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("ascii")
        content_obj = (
            f"<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii")
            + content_bytes
            + b"\nendstream"
        )
        objects.append(page_obj)
        objects.append(content_obj)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj_body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj_body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def build_single_analysis_pdf(payload: dict, include_raw: bool = False) -> bytes:
    """Generate a single-scan PDF report. Omits raw private messages unless `include_raw=True`."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    analysis_id = payload.get("analysis_id")
    id_label = f"#{analysis_id}" if analysis_id is not None else "Unstored (Privacy Mode)"
    lines: list[tuple[str, int, str]] = [
        ("SafeLink - Single Threat Analysis Report", 15, "B"),
        (f"Analysis ID: {id_label}   |   Date: {generated_at}", 9, "R"),
        (
            f"Channel: {str(payload.get('analysis_type', 'unknown')).upper()}   |   "
            f"Method: {payload.get('detection_method', 'hybrid_ml_nlp_rules')}   |   "
            f"Source: {payload.get('analysis_source', 'local_offline')}",
            9,
            "R",
        ),
        ("-" * 92, 9, "R"),
        ("1. RISK ASSESSMENT", 11, "B"),
        (
            f"Risk Score: {payload.get('risk_score', 0)}/100   |   "
            f"Classification: {payload.get('severity_tier') or payload.get('risk_level', 'Unknown')}   |   "
            f"Prediction: {payload.get('prediction', 'N/A')}",
            10,
            "B",
        ),
    ]
    for wrapped in _wrap_line(f"Summary: {payload.get('summary', '')}", 90):
        lines.append((wrapped, 9, "R"))

    conf = payload.get("confidence_info") or {}
    if conf.get("value") is not None:
        lines.append((f"Calibrated ML Confidence: {conf.get('value')}% (not a security guarantee)", 9, "R"))
    else:
        lines.append(("Confidence: N/A (deterministic parser or rule-based fallback)", 9, "R"))

    lines.append(("-" * 92, 9, "R"))
    lines.append(("2. FINDINGS & EVIDENCE", 11, "B"))
    reasons = payload.get("reasons") or []
    if not reasons:
        lines.append(("No suspicious indicators triggered.", 9, "R"))
    else:
        for r in reasons[:20]:
            header = f"[{str(r.get('severity', 'low')).upper()}] {r.get('category', '')}: {r.get('title', '')}"
            for w in _wrap_line(header, 90):
                lines.append((w, 9, "B"))
            if r.get("description"):
                for w in _wrap_line("  " + str(r["description"]), 90):
                    lines.append((w, 8, "R"))

    kws = payload.get("suspicious_keywords") or []
    if kws:
        lines.append(("-" * 92, 9, "R"))
        lines.append(("3. SUSPICIOUS KEYWORDS DETECTED", 11, "B"))
        for w in _wrap_line(", ".join(str(k) for k in kws[:30]), 90):
            lines.append((w, 9, "R"))

    urls = payload.get("defanged_urls") or []
    if urls:
        lines.append(("4. DEFANGED URLS (NON-CLICKABLE)", 10, "B"))
        for u in urls[:15]:
            for w in _wrap_line(f"  - {u}", 90):
                lines.append((w, 8, "R"))

    lines.append(("-" * 92, 9, "R"))
    lines.append(("5. RECOMMENDED PROTECTIVE ACTIONS", 11, "B"))
    for rec in (payload.get("recommendations") or [])[:12]:
        for w in _wrap_line(f"- {rec}", 90):
            lines.append((w, 9, "R"))

    lines.append(("-" * 92, 9, "R"))
    lines.append(("6. SUBMITTED CONTENT (PRIVACY CONTROL)", 11, "B"))
    if include_raw and payload.get("raw_content"):
        lines.append(("User explicitly opted in to include raw submitted text:", 8, "B"))
        for raw_line in str(payload["raw_content"])[:4000].splitlines()[:40]:
            for w in _wrap_line(raw_line, 92):
                lines.append((w, 8, "R"))
    else:
        lines.append(("Raw private message omitted by default for privacy protection.", 9, "R"))

    return _render_styled_lines_to_pdf(lines)


def build_incident_report_pdf(incident: dict) -> bytes:
    """Render a structured cybersecurity incident report as PDF 1.4."""
    lines: list[tuple[str, int, str]] = [
        ("SafeLink - Structured Security Incident Report", 15, "B"),
        (
            f"Incident ID: {incident.get('incident_id', 'INC-N/A')}   |   "
            f"Generated: {incident.get('generated_at', '')}",
            9,
            "R",
        ),
        (
            f"Channel: {str(incident.get('channel', '')).upper()}   |   "
            f"Risk Score: {incident.get('risk_score', 0)}/100 ({incident.get('severity_tier', '')})",
            10,
            "B",
        ),
        ("-" * 92, 9, "R"),
        ("NOTICE: SafeLink did NOT contact banks, police, or external agencies automatically.", 9, "B"),
        ("-" * 92, 9, "R"),
        ("1. SUMMARY & INDICATORS", 11, "B"),
    ]
    for w in _wrap_line(incident.get("summary", ""), 90):
        lines.append((w, 9, "R"))
    for ind in incident.get("indicators", [])[:15]:
        for w in _wrap_line(f"  - [{str(ind.get('severity', '')).upper()}] {ind.get('category', '')}: {ind.get('title', '')}", 90):
            lines.append((w, 8, "R"))

    if incident.get("defanged_urls"):
        lines.append(("Defanged URLs:", 10, "B"))
        for u in incident["defanged_urls"][:12]:
            for w in _wrap_line(f"  - {u}", 90):
                lines.append((w, 8, "R"))

    lines.append(("-" * 92, 9, "R"))
    lines.append(("2. IMMEDIATE CONTAINMENT STEPS", 11, "B"))
    for step in incident.get("containment_steps", []):
        for w in _wrap_line(f"- {step}", 90):
            lines.append((w, 9, "R"))

    lines.append(("-" * 92, 9, "R"))
    lines.append(("3. OFFICIAL SELF-REPORTING CHANNELS", 11, "B"))
    for ch in incident.get("official_reporting_guidance", []):
        lines.append((f"- {ch.get('name', '')}", 9, "B"))
        for w in _wrap_line(f"  Contact: {ch.get('contact', '')} | When: {ch.get('when', '')}", 90):
            lines.append((w, 8, "R"))

    if incident.get("redacted_notes"):
        lines.append(("-" * 92, 9, "R"))
        lines.append(("4. REDACTED REPORTER NOTES", 11, "B"))
        for w in _wrap_line(incident["redacted_notes"], 90):
            lines.append((w, 8, "R"))

    return _render_styled_lines_to_pdf(lines)

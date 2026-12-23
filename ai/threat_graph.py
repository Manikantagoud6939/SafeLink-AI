"""Threat Relationship Graph Builder for SafeLink AI 3.0.

Privacy & Honesty Guarantee:
Builds an investigation node-link graph strictly from ONE single scan's real evidence
(sender, extracted URLs, registered domains, matched brands, suspicious keywords,
triggered indicators, and final risk classification).
NEVER invents links or correlates unrelated investigations.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ai.brand_protection import BRAND_CATALOG
from ai.url_analyzer import get_registered_domain
from security.validation import defang_url


def build_threat_graph(result: dict, sender: str = "") -> dict:
    """Return nodes and edges derived solely from the supplied scan result."""
    if not isinstance(result, dict):
        return {"nodes": [], "edges": [], "node_count": 0, "edge_count": 0, "source_scope": "single_investigation", "cross_scan_links": False}

    nodes: list[dict] = []
    edges: list[dict] = []
    seen_ids: set[str] = set()

    def add_node(node_id: str, label: str, ntype: str, risk: str = "info", evidence: dict | None = None) -> str:
        if node_id in seen_ids:
            return node_id
        seen_ids.add(node_id)
        nodes.append(
            {
                "id": node_id,
                "label": str(label)[:44],
                "full_label": str(label),
                "type": ntype,
                "risk": risk,
                "evidence": evidence or {},
            }
        )
        return node_id

    def add_edge(src: str, dst: str, relation: str) -> None:
        edges.append({"source": src, "target": dst, "relation": relation})

    score = int(result.get("risk_score", 0) or 0)
    risk_level = str(result.get("risk_level", "Low Risk"))
    tier = str(result.get("severity_tier", risk_level))
    atype = str(result.get("analysis_type", "scan"))
    center_risk = "high" if score >= 61 else ("medium" if score >= 31 else "low")

    root_id = add_node(
        "scan_root",
        f"{atype.upper()} Scan ({score}/100)",
        "classification",
        center_risk,
        {
            "title": f"Risk Classification: {risk_level} ({tier})",
            "risk_score": score,
            "summary": result.get("summary", ""),
            "detection_method": result.get("detection_method", result.get("engine_mode", "")),
            "analysis_id": result.get("analysis_id"),
            "analyzed_at": result.get("analyzed_at"),
        },
    )

    clean_sender = (sender or "").strip()
    if clean_sender:
        s_id = add_node(
            "sender_0",
            clean_sender,
            "sender",
            "medium" if result.get("sender_mismatch") else "info",
            {
                "title": "Submitted Email Sender",
                "value": clean_sender,
                "mismatch_flagged": bool(result.get("sender_mismatch")),
                "detail": "Derived directly from the sender field submitted with this scan.",
            },
        )
        add_edge(s_id, root_id, "submitted_with")

    urls = result.get("urls_analyzed") or []
    for idx, u in enumerate(urls[:6]):
        raw_u = str(u.get("defanged_url") or u.get("url") or "")
        if not raw_u:
            continue
        defanged = defang_url(raw_u) if "://" in raw_u and "[.]" not in raw_u else raw_u
        u_score = int(u.get("risk_score", 0) or 0)
        u_risk = "high" if u_score >= 61 else ("medium" if u_score >= 31 else "low")
        u_id = add_node(
            f"url_{idx}",
            defanged,
            "url",
            u_risk,
            {
                "title": f"Extracted URL #{idx + 1}",
                "defanged_url": defanged,
                "risk_score": u_score,
                "uses_https": bool(u.get("uses_https")),
                "is_shortened": bool(u.get("is_shortened")),
                "ssl_status": u.get("ssl_status", "Not checked offline"),
                "detail": "URL was NEVER opened or fetched by SafeLink.",
            },
        )
        add_edge(root_id, u_id, "contains_url")

        host_raw = str(u.get("registered_domain") or "")
        if not host_raw and u.get("url"):
            try:
                cand = u["url"] if "://" in u["url"] else f"http://{u['url']}"
                h = (urlparse(cand).hostname or "").lower()
                host_raw = get_registered_domain(h)
            except Exception:
                host_raw = ""
        if host_raw:
            d_id = add_node(
                f"domain_{host_raw}",
                host_raw.replace(".", "[.]"),
                "domain",
                "low" if u.get("is_trusted_domain") else u_risk,
                {
                    "title": f"Registered Domain: {host_raw.replace('.', '[.]')}",
                    "domain": host_raw.replace(".", "[.]"),
                    "trusted_allowlist": bool(u.get("is_trusted_domain")),
                    "detail": "Parsed statically from the extracted URL.",
                },
            )
            add_edge(u_id, d_id, "resolves_lexically_to")

            low_host = host_raw.lower()
            low_u = raw_u.lower()
            for b in BRAND_CATALOG:
                if any(tok in low_host or tok in low_u for tok in b["tokens"] if len(tok) >= 4):
                    if not u.get("is_trusted_domain") or host_raw in b["official_domains"]:
                        b_id = add_node(
                            f"brand_{b['id']}",
                            b["name"],
                            "brand",
                            "low" if host_raw in b["official_domains"] else "medium",
                            {
                                "title": f"Referenced Brand: {b['name']}",
                                "category": b["category"],
                                "official_domains": b["official_domains"],
                                "note": "Similarity or mention alone does not prove fraud.",
                            },
                        )
                        add_edge(
                            d_id,
                            b_id,
                            "matches_official" if host_raw in b["official_domains"] else "resembles_brand",
                        )

    reasons = result.get("reasons") or []
    for idx, r in enumerate(reasons[:8]):
        r_title = str(r.get("title") or r.get("category") or "Signal")
        r_sev = str(r.get("severity") or "medium").lower()
        r_risk = "high" if r_sev in ("high", "critical") else ("medium" if r_sev == "medium" else "low")
        ev_id = add_node(
            f"ev_{idx}",
            r_title,
            "evidence",
            r_risk,
            {
                "title": r_title,
                "category": r.get("category", "Signal"),
                "severity": r_sev,
                "score_impact": r.get("score_impact", 0),
                "description": r.get("description", ""),
                "source": r.get("source", "SafeLink Hybrid Engine"),
            },
        )
        add_edge(root_id, ev_id, "triggered_evidence")

    keywords = result.get("suspicious_keywords") or []
    for idx, kw in enumerate(keywords[:8]):
        kw_clean = str(kw).strip()
        if not kw_clean:
            continue
        k_id = add_node(
            f"kw_{kw_clean.lower()}",
            kw_clean,
            "keyword",
            "medium",
            {
                "title": f"Flagged Keyword: {kw_clean}",
                "detail": "Highlighted phrase from submitted content (a single keyword never triggers phishing alone).",
            },
        )
        add_edge(root_id, k_id, "contains_keyword")

    return {
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "source_scope": "single_investigation",
        "cross_scan_links": False,
        "disclaimer": (
            "Graph shows relationships strictly observed inside THIS single scan. "
            "SafeLink never fabricates links between unrelated investigations."
        ),
    }

"""SQLite persistence layer for SafeLink AI.

Privacy Guarantee:
Only non-sensitive analysis summaries, risk scores, indicator counts, category
tags, and one-way SHA-256 content fingerprints are stored when history logging
is enabled. Raw private email bodies, SMS texts, sender addresses, QR raw
images, and unmasked query strings are NEVER stored.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from config import settings
from security.redaction import redact_sensitive_text


class DatabaseManager:
    """Manages SQLite storage for anonymized SafeLink AI threat summaries and privacy prefs."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else settings.DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create required tables/indexes and migrate columns safely if upgrading from v1."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS analysis_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_type TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    severity_tier TEXT NOT NULL DEFAULT '',
                    prediction TEXT NOT NULL DEFAULT 'Legitimate',
                    summary TEXT NOT NULL,
                    indicator_count INTEGER NOT NULL DEFAULT 0,
                    categories_json TEXT NOT NULL DEFAULT '[]',
                    urls_count INTEGER NOT NULL DEFAULT 0,
                    engine_mode TEXT NOT NULL DEFAULT 'hybrid_ml_heuristic',
                    content_fingerprint TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            # Safe schema migration if upgrading an existing v1 safelink.db
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(analysis_history)").fetchall()
            }
            if "prediction" not in cols:
                conn.execute(
                    "ALTER TABLE analysis_history ADD COLUMN prediction TEXT NOT NULL DEFAULT 'Legitimate'"
                )
                conn.execute(
                    "UPDATE analysis_history SET prediction = 'Phishing / Scam' WHERE risk_level = 'High Risk'"
                )
            if "severity_tier" not in cols:
                conn.execute(
                    "ALTER TABLE analysis_history ADD COLUMN severity_tier TEXT NOT NULL DEFAULT ''"
                )
            if "analysis_source" not in cols:
                conn.execute(
                    "ALTER TABLE analysis_history ADD COLUMN analysis_source TEXT NOT NULL DEFAULT 'local_offline'"
                )

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_created_at ON analysis_history(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_type ON analysis_history(analysis_type)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id INTEGER,
                    analysis_type TEXT NOT NULL,
                    predicted_label TEXT NOT NULL DEFAULT '',
                    user_label TEXT NOT NULL,
                    privacy_consent INTEGER NOT NULL DEFAULT 1,
                    redacted_note TEXT NOT NULL DEFAULT '',
                    review_status TEXT NOT NULL DEFAULT 'pending',
                    reviewer_note TEXT NOT NULL DEFAULT '',
                    auto_retrain_triggered INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL UNIQUE,
                    analysis_id INTEGER,
                    channel TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity_tier TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    indicator_count INTEGER NOT NULL DEFAULT 0,
                    auto_submitted INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('store_history', '1')"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_locker (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_ref TEXT NOT NULL UNIQUE,
                    analysis_id INTEGER,
                    channel TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity_tier TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    selected_evidence_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    raw_message_stored INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_map_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL UNIQUE,
                    country TEXT NOT NULL,
                    approx_location TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lng REAL NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reported_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    verification_status TEXT NOT NULL DEFAULT 'unverified',
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    description TEXT NOT NULL,
                    recommended_action TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_threat_map_reported ON threat_map_incidents(reported_at DESC)"
            )

    def get_store_history_enabled(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_settings WHERE key = 'store_history'"
            ).fetchone()
            return True if row is None else (row["value"] == "1")

    def set_store_history_enabled(self, enabled: bool) -> bool:
        val = "1" if enabled else "0"
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES ('store_history', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (val,),
            )
        return bool(enabled)

    def save_analysis_summary(
        self,
        analysis_type: str,
        risk_score: int,
        risk_level: str,
        prediction: str,
        summary: str,
        indicator_count: int,
        categories: list[str],
        urls_count: int,
        engine_mode: str,
        content_fingerprint: str,
        severity_tier: str = "",
        analysis_source: str = "local_offline",
    ) -> dict:
        """Persist a single non-sensitive analysis summary row and return metadata."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        categories_json = json.dumps(categories)

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO analysis_history (
                    analysis_type,
                    risk_score,
                    risk_level,
                    severity_tier,
                    prediction,
                    summary,
                    indicator_count,
                    categories_json,
                    urls_count,
                    engine_mode,
                    analysis_source,
                    content_fingerprint,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    analysis_type,
                    int(risk_score),
                    risk_level,
                    severity_tier,
                    prediction,
                    summary,
                    int(indicator_count),
                    categories_json,
                    int(urls_count),
                    engine_mode,
                    analysis_source,
                    content_fingerprint,
                    created_at,
                ),
            )
            record_id = int(cursor.lastrowid or 0)

        return {"id": record_id, "created_at": created_at}

    def delete_history_item(self, record_id: int) -> bool:
        """Delete a single scan summary by ID."""
        rid = int(record_id)
        if rid < 1 or rid > 9_223_372_036_854_775_807:
            return False
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM analysis_history WHERE id = ?", (rid,))
            return cursor.rowcount > 0

    def clear_history(self) -> int:
        """Delete all stored scan summaries."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM analysis_history")
            return int(cursor.rowcount)

    def get_history(
        self,
        limit: int = 50,
        analysis_type: str | None = None,
        risk_level: str | None = None,
        search: str | None = None,
        days: int | None = None,
    ) -> list[dict]:
        """Retrieve anonymized analysis history using parameterized filters."""
        safe_limit = max(1, min(200, int(limit)))
        clauses: list[str] = []
        params: list[object] = []

        if days is not None and days > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
            clauses.append("created_at >= ?")
            params.append(cutoff)
        if analysis_type:
            clauses.append("analysis_type = ?")
            params.append(analysis_type.lower())
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level)
        if search and search.strip():
            term = f"%{search.strip()}%"
            clauses.append(
                "(LOWER(summary) LIKE LOWER(?) OR LOWER(categories_json) LIKE LOWER(?) "
                "OR LOWER(analysis_type) LIKE LOWER(?) OR LOWER(content_fingerprint) LIKE LOWER(?) "
                "OR CAST(id AS TEXT) = ?)"
            )
            params.extend([term, term, term, term, search.strip().lstrip("#")])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT
                id,
                analysis_type,
                risk_score,
                risk_level,
                severity_tier,
                prediction,
                summary,
                indicator_count,
                categories_json,
                urls_count,
                engine_mode,
                analysis_source,
                content_fingerprint,
                created_at
            FROM analysis_history
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(safe_limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        results: list[dict] = []
        for row in rows:
            item = dict(row)
            try:
                item["categories"] = json.loads(item.pop("categories_json", "[]"))
            except json.JSONDecodeError:
                item["categories"] = []
            results.append(item)
        return results

    def get_dashboard_stats(self, days: int | None = None) -> dict:
        """Aggregate real database metrics without fabricating counts."""
        where_clause = ""
        params: tuple[object, ...] = ()
        if days is not None and days > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
            where_clause = "WHERE created_at >= ?"
            params = (cutoff,)

        with self._connect() as conn:
            agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_analyses,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END), 0) AS low_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' OR prediction = 'Phishing / Scam' THEN 1 ELSE 0 END), 0) AS phishing_detected,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' AND prediction != 'Phishing / Scam' THEN 1 ELSE 0 END), 0) AS legitimate_messages,
                    COALESCE(SUM(CASE WHEN (analysis_type IN ('url', 'domain', 'qr') OR urls_count > 0) AND risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_urls,
                    COALESCE(SUM(CASE WHEN analysis_type IN ('url', 'domain', 'qr') THEN 1 ELSE 0 END), 0) AS urls_scanned_count,
                    COALESCE(SUM(CASE WHEN analysis_type IN ('url', 'domain', 'qr') AND risk_level = 'Low Risk' AND severity_tier != 'Unverified' THEN 1 ELSE 0 END), 0) AS safe_urls_count,
                    COALESCE(SUM(CASE WHEN analysis_type IN ('email', 'sms', 'call', 'upi', 'job_lottery', 'screenshot') AND risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_messages_count,
                    COALESCE(SUM(CASE WHEN analysis_type IN ('email', 'sms', 'call', 'upi', 'job_lottery', 'screenshot') AND risk_level IN ('Medium Risk', 'High Risk') THEN 1 ELSE 0 END), 0) AS suspicious_messages_count,
                    COALESCE(SUM(CASE WHEN analysis_source = 'live_api' THEN 1 ELSE 0 END), 0) AS live_api_analyses,
                    COALESCE(SUM(CASE WHEN analysis_source != 'live_api' OR analysis_source IS NULL THEN 1 ELSE 0 END), 0) AS local_offline_analyses,
                    COALESCE(SUM(CASE WHEN risk_score >= 85 THEN 1 ELSE 0 END), 0) AS critical_risk_count,
                    COALESCE(AVG(risk_score), 0.0) AS average_risk_score
                FROM analysis_history
                {where_clause}
                """,
                params,
            ).fetchone()

            activity_rows = conn.execute(
                f"""
                SELECT
                    substr(created_at, 1, 10) AS scan_date,
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN risk_level IN ('Medium Risk', 'High Risk') THEN 1 ELSE 0 END), 0) AS flagged_threats
                FROM analysis_history
                {where_clause}
                GROUP BY substr(created_at, 1, 10)
                ORDER BY scan_date DESC
                LIMIT 14
                """,
                params,
            ).fetchall()

            weekly_rows = conn.execute(
                f"""
                SELECT
                    strftime('%Y-W%W', created_at) AS scan_week,
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN risk_level IN ('Medium Risk', 'High Risk') THEN 1 ELSE 0 END), 0) AS flagged_threats
                FROM analysis_history
                {where_clause}
                GROUP BY strftime('%Y-W%W', created_at)
                ORDER BY scan_week DESC
                LIMIT 8
                """,
                params,
            ).fetchall()

            channel_rows = conn.execute(
                f"""
                SELECT
                    analysis_type,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END), 0) AS low_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END), 0) AS medium_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_count
                FROM analysis_history
                {where_clause}
                GROUP BY analysis_type
                """,
                params,
            ).fetchall()

            cat_rows = conn.execute(
                f"SELECT categories_json FROM analysis_history {where_clause}",
                params,
            ).fetchall()

        breakdown = {
            "email": {"low": 0, "medium": 0, "high": 0},
            "sms": {"low": 0, "medium": 0, "high": 0},
            "url": {"low": 0, "medium": 0, "high": 0},
            "qr": {"low": 0, "medium": 0, "high": 0},
            "domain": {"low": 0, "medium": 0, "high": 0},
            "email_auth": {"low": 0, "medium": 0, "high": 0},
            "screenshot": {"low": 0, "medium": 0, "high": 0},
            "call": {"low": 0, "medium": 0, "high": 0},
            "upi": {"low": 0, "medium": 0, "high": 0},
            "job_lottery": {"low": 0, "medium": 0, "high": 0},
        }
        for row in channel_rows:
            ch = row["analysis_type"]
            if ch in breakdown:
                breakdown[ch] = {
                    "low": int(row["low_count"]),
                    "medium": int(row["medium_count"]),
                    "high": int(row["high_count"]),
                }

        cat_counter: Counter[str] = Counter()
        for row in cat_rows:
            try:
                cats = json.loads(row["categories_json"] or "[]")
                for c in cats:
                    cat_counter[str(c)] += 1
            except json.JSONDecodeError:
                continue

        top_categories = [
            {"category": name, "count": count}
            for name, count in cat_counter.most_common(6)
        ]

        recent = self.get_history(limit=8, days=days)
        recent_threats = [
            row
            for row in self.get_history(limit=16, days=days)
            if row.get("risk_level") in ("High Risk", "Medium Risk") or row.get("prediction") == "Phishing / Scam"
        ][:8]
        activity_series = [
            {
                "date": str(row["scan_date"]),
                "total": int(row["total_scans"]),
                "threats": int(row["flagged_threats"]),
            }
            for row in reversed(activity_rows)
        ]
        weekly_series = [
            {
                "date": str(row["scan_week"]),
                "total": int(row["total_scans"]),
                "threats": int(row["flagged_threats"]),
            }
            for row in reversed(weekly_rows)
        ]

        return {
            "days_window": days,
            "total_analyses": int(agg["total_analyses"]),
            "high_risk_count": int(agg["high_risk_count"]),
            "critical_risk_count": int(agg["critical_risk_count"]),
            "medium_risk_count": int(agg["medium_risk_count"]),
            "low_risk_count": int(agg["low_risk_count"]),
            "phishing_detected": int(agg["phishing_detected"]),
            "legitimate_messages": int(agg["legitimate_messages"]),
            "urls_scanned_count": int(agg["urls_scanned_count"]),
            "safe_urls_count": int(agg["safe_urls_count"]),
            "high_risk_messages_count": int(agg["high_risk_messages_count"]),
            "suspicious_messages_count": int(agg["suspicious_messages_count"]),
            "high_risk_urls": int(agg["high_risk_urls"]),
            "average_risk_score": round(float(agg["average_risk_score"]), 1),
            "channel_breakdown": breakdown,
            "analysis_source_breakdown": {
                "live_api": int(agg["live_api_analyses"]),
                "local_offline": int(agg["local_offline_analyses"]),
            },
            "top_categories": top_categories,
            "activity_series": activity_series,
            "weekly_series": weekly_series,
            "recent_analyses": recent,
            "recent_threats": recent_threats,
            "store_history_enabled": self.get_store_history_enabled(),
        }

    def save_feedback(
        self,
        analysis_type: str,
        user_label: str,
        predicted_label: str = "",
        analysis_id: int | None = None,
        note: str = "",
        privacy_consent: bool = True,
    ) -> dict:
        """Store privacy-safe user feedback for admin review (NEVER triggers auto-retraining)."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_note = redact_sensitive_text(note, max_length=400) if privacy_consent else ""
        safe_aid = int(analysis_id) if analysis_id is not None and 1 <= int(analysis_id) <= 9_223_372_036_854_775_807 else None
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO user_feedback (
                    analysis_id, analysis_type, predicted_label, user_label,
                    privacy_consent, redacted_note, review_status, reviewer_note,
                    auto_retrain_triggered, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'pending', '', 0, ?)
                """,
                (
                    safe_aid,
                    analysis_type.lower(),
                    predicted_label[:80],
                    user_label.lower(),
                    1 if privacy_consent else 0,
                    safe_note,
                    created_at,
                ),
            )
            fid = int(cur.lastrowid or 0)
        return {
            "id": fid,
            "review_status": "pending",
            "auto_retrain_triggered": False,
            "note_stored": bool(safe_note),
            "created_at": created_at,
        }

    def list_feedback(self, status: str | None = None, limit: int = 100) -> list[dict]:
        safe_limit = max(1, min(200, int(limit)))
        params: list[object] = []
        where_sql = ""
        if status in ("pending", "approved", "rejected"):
            where_sql = "WHERE review_status = ?"
            params.append(status)
        params.append(safe_limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, analysis_id, analysis_type, predicted_label, user_label,
                       privacy_consent, redacted_note, review_status, reviewer_note,
                       auto_retrain_triggered, created_at, reviewed_at
                FROM user_feedback
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["privacy_consent"] = bool(item["privacy_consent"])
            item["auto_retrain_triggered"] = False
            result.append(item)
        return result

    def review_feedback(self, feedback_id: int, status: str, reviewer_note: str = "") -> dict | None:
        rid = int(feedback_id)
        if rid < 1 or rid > 9_223_372_036_854_775_807:
            return None
        reviewed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_note = redact_sensitive_text(reviewer_note, max_length=300)
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE user_feedback
                SET review_status = ?, reviewer_note = ?, reviewed_at = ?, auto_retrain_triggered = 0
                WHERE id = ?
                """,
                (status, safe_note, reviewed_at, rid),
            )
            if cur.rowcount == 0:
                return None
        return {
            "id": rid,
            "review_status": status,
            "reviewer_note": safe_note,
            "reviewed_at": reviewed_at,
            "auto_retrain_triggered": False,
        }

    def export_verified_feedback(self) -> list[dict]:
        """Return ONLY admin-approved, privacy-redacted feedback rows for future offline review."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, analysis_id, analysis_type, predicted_label, user_label,
                       redacted_note, reviewer_note, created_at, reviewed_at
                FROM user_feedback
                WHERE review_status = 'approved'
                ORDER BY id ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def save_incident_summary(self, incident: dict) -> dict:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incident_reports (
                    incident_id, analysis_id, channel, risk_score, severity_tier,
                    summary, indicator_count, auto_submitted, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    incident["incident_id"],
                    incident.get("analysis_id"),
                    incident["channel"],
                    int(incident["risk_score"]),
                    incident["severity_tier"],
                    redact_sensitive_text(incident.get("summary", ""), max_length=300),
                    len(incident.get("indicators", [])),
                    incident["generated_at"],
                ),
            )
        return {"incident_id": incident["incident_id"], "auto_submitted": False}

    def list_incidents(self, limit: int = 50) -> list[dict]:
        safe_limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT incident_id, analysis_id, channel, risk_score, severity_tier,
                       summary, indicator_count, auto_submitted, created_at
                FROM incident_reports
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["auto_submitted"] = bool(d["auto_submitted"])
            items.append(d)
        return items

    def get_admin_overview(self) -> dict:
        stats = self.get_dashboard_stats()
        with self._connect() as conn:
            fb_rows = conn.execute(
                "SELECT review_status, COUNT(*) AS cnt FROM user_feedback GROUP BY review_status"
            ).fetchall()
            inc_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM incident_reports").fetchone()
        fb_counts = {"pending": 0, "approved": 0, "rejected": 0}
        for row in fb_rows:
            if row["review_status"] in fb_counts:
                fb_counts[row["review_status"]] = int(row["cnt"])
        return {
            "total_analyses": stats["total_analyses"],
            "high_risk_count": stats["high_risk_count"],
            "medium_risk_count": stats["medium_risk_count"],
            "low_risk_count": stats["low_risk_count"],
            "analysis_source_breakdown": stats["analysis_source_breakdown"],
            "channel_breakdown": stats["channel_breakdown"],
            "feedback_counts": fb_counts,
            "incident_reports_count": int(inc_cnt["cnt"] if inc_cnt else 0),
            "raw_private_submissions_exposed": False,
            "auto_retrain_enabled": False,
        }

    def get_scan_by_id(self, record_id: int) -> dict | None:
        """Fetch one anonymized scan record by ID for comparison or inspection."""
        rid = int(record_id)
        if rid < 1 or rid > 9_223_372_036_854_775_807:
            return None
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, analysis_type, risk_score, risk_level, severity_tier, prediction,
                       summary, indicator_count, categories_json, urls_count, engine_mode,
                       analysis_source, content_fingerprint, created_at
                FROM analysis_history
                WHERE id = ?
                """,
                (rid,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        try:
            item["categories"] = json.loads(item.pop("categories_json", "[]"))
        except json.JSONDecodeError:
            item["categories"] = []
        return item

    def get_heatmap_matrix(self, days: int = 7) -> dict:
        """Return real scan density grouped by UTC date and channel (zero fabricated data)."""
        safe_days = max(1, min(30, int(days)))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=safe_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(created_at, 1, 10) AS scan_date,
                       analysis_type,
                       COUNT(*) AS total,
                       COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_cnt
                FROM analysis_history
                WHERE created_at >= ?
                GROUP BY substr(created_at, 1, 10), analysis_type
                ORDER BY scan_date ASC
                """,
                (cutoff,),
            ).fetchall()
        dates = sorted({str(r["scan_date"]) for r in rows})
        channels = sorted({str(r["analysis_type"]) for r in rows})
        cells = [
            {
                "date": str(r["scan_date"]),
                "channel": str(r["analysis_type"]),
                "total": int(r["total"]),
                "high_risk": int(r["high_cnt"]),
            }
            for r in rows
        ]
        return {"days": safe_days, "dates": dates, "channels": channels, "cells": cells}

    def save_evidence_item(
        self,
        evidence_ref: str,
        channel: str,
        risk_score: int,
        severity_tier: str,
        summary: str,
        selected_evidence: list[dict],
        tags: list[str],
        analysis_id: int | None = None,
    ) -> dict:
        """Persist privacy-safe investigation evidence WITHOUT raw private messages."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_summary = redact_sensitive_text(summary or "", max_length=320)
        safe_ev: list[dict] = []
        for item in (selected_evidence or [])[:20]:
            if isinstance(item, dict):
                safe_ev.append(
                    {
                        "category": redact_sensitive_text(str(item.get("category", "Signal")), max_length=60),
                        "title": redact_sensitive_text(str(item.get("title", "Indicator")), max_length=140),
                        "severity": str(item.get("severity", "medium"))[:20],
                        "score_impact": int(item.get("score_impact", 0) or 0),
                    }
                )
        safe_tags = [
            redact_sensitive_text(str(t).strip(), max_length=32)
            for t in (tags or [])[:8]
            if str(t).strip()
        ]
        safe_aid = int(analysis_id) if analysis_id is not None and 1 <= int(analysis_id) <= 9_223_372_036_854_775_807 else None
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO evidence_locker (
                    evidence_ref, analysis_id, channel, risk_score, severity_tier,
                    summary, selected_evidence_json, tags_json, raw_message_stored, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    evidence_ref,
                    safe_aid,
                    channel.lower()[:32],
                    max(0, min(100, int(risk_score))),
                    severity_tier[:40],
                    safe_summary,
                    json.dumps(safe_ev),
                    json.dumps(safe_tags),
                    created_at,
                ),
            )
            eid = int(cur.lastrowid or 0)
        return {
            "id": eid,
            "evidence_ref": evidence_ref,
            "analysis_id": safe_aid,
            "channel": channel.lower()[:32],
            "risk_score": max(0, min(100, int(risk_score))),
            "severity_tier": severity_tier[:40],
            "summary": safe_summary,
            "selected_evidence": safe_ev,
            "tags": safe_tags,
            "raw_message_stored": False,
            "created_at": created_at,
        }

    def list_evidence_items(self, limit: int = 100, search: str | None = None) -> list[dict]:
        safe_limit = max(1, min(200, int(limit)))
        params: list[object] = []
        where_sql = ""
        if search and search.strip():
            term = f"%{search.strip()}%"
            where_sql = "WHERE (LOWER(evidence_ref) LIKE LOWER(?) OR LOWER(summary) LIKE LOWER(?) OR LOWER(tags_json) LIKE LOWER(?) OR LOWER(channel) LIKE LOWER(?))"
            params.extend([term, term, term, term])
        params.append(safe_limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, evidence_ref, analysis_id, channel, risk_score, severity_tier,
                       summary, selected_evidence_json, tags_json, raw_message_stored, created_at
                FROM evidence_locker
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            try:
                item["selected_evidence"] = json.loads(item.pop("selected_evidence_json", "[]"))
            except json.JSONDecodeError:
                item["selected_evidence"] = []
            try:
                item["tags"] = json.loads(item.pop("tags_json", "[]"))
            except json.JSONDecodeError:
                item["tags"] = []
            item["raw_message_stored"] = False
            out.append(item)
        return out

    def delete_evidence_item(self, evidence_id: int) -> bool:
        rid = int(evidence_id)
        if rid < 1 or rid > 9_223_372_036_854_775_807:
            return False
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM evidence_locker WHERE id = ?", (rid,))
            return cur.rowcount > 0

    def add_threat_map_incident(self, item: dict) -> dict:
        """Persist a non-sensitive threat map record (no raw victim PII or IPs)."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_map_incidents (
                    incident_id, country, approx_location, lat, lng,
                    category, severity, reported_at, source, verification_status,
                    is_demo, description, recommended_action
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(item["incident_id"])[:48],
                    redact_sensitive_text(str(item["country"]), max_length=80),
                    redact_sensitive_text(str(item["approx_location"]), max_length=120),
                    max(-90.0, min(90.0, float(item["lat"]))),
                    max(-180.0, min(180.0, float(item["lng"]))),
                    str(item["category"])[:40],
                    str(item["severity"]).upper()[:16],
                    str(item["reported_at"])[:32],
                    redact_sensitive_text(str(item["source"]), max_length=120),
                    str(item.get("verification_status", "unverified"))[:24],
                    1 if item.get("is_demo") else 0,
                    redact_sensitive_text(str(item["description"]), max_length=360),
                    redact_sensitive_text(str(item["recommended_action"]), max_length=280),
                ),
            )
        return item

    def list_threat_map_incidents(
        self,
        include_demo: bool = False,
        country: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        verified: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        """Return stored non-sensitive threat map incidents matching validated filters."""
        clauses: list[str] = ["is_demo = 1" if include_demo else "is_demo = 0"]
        params: list[object] = []

        if country and country.strip():
            clauses.append("LOWER(country) LIKE LOWER(?)")
            params.append(f"%{country.strip()}%")
        if category and category != "all":
            clauses.append("category = ?")
            params.append(category)
        if severity and severity != "all":
            clauses.append("UPPER(severity) = UPPER(?)")
            params.append(severity)
        if verified == "verified":
            clauses.append("verification_status = 'verified'")
        elif verified == "unverified":
            clauses.append("verification_status != 'verified'")
        if date_from:
            clauses.append("reported_at >= ?")
            params.append(f"{date_from}T00:00:00Z")
        if date_to:
            clauses.append("reported_at <= ?")
            params.append(f"{date_to}T23:59:59Z")

        where_sql = "WHERE " + " AND ".join(clauses)
        safe_limit = max(1, min(500, int(limit)))
        params.append(safe_limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT incident_id, country, approx_location, lat, lng,
                       category, severity, reported_at, source, verification_status,
                       is_demo, description, recommended_action
                FROM threat_map_incidents
                {where_sql}
                ORDER BY reported_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_demo"] = bool(d["is_demo"])
            out.append(d)
        return out

    def check_connection(self) -> bool:
        """Verify SQLite database connectivity."""
        with self._connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return True

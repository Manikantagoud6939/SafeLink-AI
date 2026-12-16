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
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from config import settings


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

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_created_at ON analysis_history(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_type ON analysis_history(analysis_type)"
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
                    prediction,
                    summary,
                    indicator_count,
                    categories_json,
                    urls_count,
                    engine_mode,
                    content_fingerprint,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    analysis_type,
                    int(risk_score),
                    risk_level,
                    prediction,
                    summary,
                    int(indicator_count),
                    categories_json,
                    int(urls_count),
                    engine_mode,
                    content_fingerprint,
                    created_at,
                ),
            )
            record_id = int(cursor.lastrowid)

        return {"id": record_id, "created_at": created_at}

    def delete_history_item(self, record_id: int) -> bool:
        """Delete a single scan summary by ID."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM analysis_history WHERE id = ?", (int(record_id),))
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
    ) -> list[dict]:
        """Retrieve anonymized analysis history using parameterized filters."""
        safe_limit = max(1, min(200, int(limit)))
        clauses: list[str] = []
        params: list[object] = []

        if analysis_type:
            clauses.append("analysis_type = ?")
            params.append(analysis_type.lower())
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT
                id,
                analysis_type,
                risk_score,
                risk_level,
                prediction,
                summary,
                indicator_count,
                categories_json,
                urls_count,
                engine_mode,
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

    def get_dashboard_stats(self) -> dict:
        """Aggregate real database metrics without fabricating counts."""
        with self._connect() as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_analyses,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END), 0) AS low_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' OR prediction = 'Phishing / Scam' THEN 1 ELSE 0 END), 0) AS phishing_detected,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' AND prediction != 'Phishing / Scam' THEN 1 ELSE 0 END), 0) AS legitimate_messages,
                    COALESCE(SUM(CASE WHEN (analysis_type IN ('url', 'qr') OR urls_count > 0) AND risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_urls,
                    COALESCE(AVG(risk_score), 0.0) AS average_risk_score
                FROM analysis_history
                """
            ).fetchone()

            channel_rows = conn.execute(
                """
                SELECT
                    analysis_type,
                    COALESCE(SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END), 0) AS low_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END), 0) AS medium_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_count
                FROM analysis_history
                GROUP BY analysis_type
                """
            ).fetchall()

            cat_rows = conn.execute("SELECT categories_json FROM analysis_history").fetchall()

        breakdown = {
            "email": {"low": 0, "medium": 0, "high": 0},
            "sms": {"low": 0, "medium": 0, "high": 0},
            "url": {"low": 0, "medium": 0, "high": 0},
            "qr": {"low": 0, "medium": 0, "high": 0},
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

        recent = self.get_history(limit=8)

        return {
            "total_analyses": int(agg["total_analyses"]),
            "high_risk_count": int(agg["high_risk_count"]),
            "medium_risk_count": int(agg["medium_risk_count"]),
            "low_risk_count": int(agg["low_risk_count"]),
            "phishing_detected": int(agg["phishing_detected"]),
            "legitimate_messages": int(agg["legitimate_messages"]),
            "high_risk_urls": int(agg["high_risk_urls"]),
            "average_risk_score": round(float(agg["average_risk_score"]), 1),
            "channel_breakdown": breakdown,
            "top_categories": top_categories,
            "recent_analyses": recent,
            "store_history_enabled": self.get_store_history_enabled(),
        }

    def check_connection(self) -> bool:
        """Verify SQLite database connectivity."""
        with self._connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return True

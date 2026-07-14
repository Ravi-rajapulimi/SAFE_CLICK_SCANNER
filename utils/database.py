"""
utils/database.py – SQLite Database Operations (v2)
Safe Click Scanner | Quantum Defenders

Manages all database interactions using parameterised queries (SQL-injection
safe), WAL journal mode for concurrency, and proper connection cleanup.
"""

import sqlite3
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from config import config


# ─── Connection Helper ────────────────────────────────────────────────────────

def _get_connection() -> sqlite3.Connection:
    """
    Open and return a SQLite connection.

    - Sets row_factory to sqlite3.Row for dict-like access.
    - Enables WAL journal mode for improved concurrent reads.
    - Creates the database directory if it does not exist.

    Returns:
        Configured sqlite3.Connection.
    """
    db_path = Path(config.DATABASE_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    # WAL mode: readers don't block writers and vice-versa
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA synchronous=NORMAL;")  # Balance safety vs. speed
    return conn


# ─── Schema ───────────────────────────────────────────────────────────────────

def init_db() -> None:
    """
    Initialise the database schema.

    Creates the ``scan_history`` table and all indexes if they do not exist.
    Safe to call on every application start (idempotent).
    """
    conn = _get_connection()
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                url           TEXT    NOT NULL,
                prediction    TEXT    NOT NULL
                                CHECK (prediction IN ('safe','suspicious','phishing','malware')),
                confidence    REAL    NOT NULL DEFAULT 0.0
                                CHECK (confidence BETWEEN 0.0 AND 1.0),
                risk_level    TEXT    NOT NULL DEFAULT 'unknown',
                status        TEXT    NOT NULL DEFAULT 'completed',
                ip_address    TEXT,
                user_agent    TEXT,
                browser       TEXT,
                features_json TEXT,
                timestamp     TEXT    NOT NULL
            );
        """)

        # Indexes for frequent query patterns
        conn.executescript("""
            CREATE INDEX IF NOT EXISTS idx_timestamp
                ON scan_history (timestamp DESC);

            CREATE INDEX IF NOT EXISTS idx_prediction
                ON scan_history (prediction);

            CREATE INDEX IF NOT EXISTS idx_url
                ON scan_history (url);

            CREATE INDEX IF NOT EXISTS idx_date
                ON scan_history (DATE(timestamp));
        """)
    conn.close()


# ─── Write Operations ─────────────────────────────────────────────────────────

def insert_scan(
    url:           str,
    prediction:    str,
    confidence:    float,
    risk_level:    str    = "unknown",
    ip_address:    Optional[str] = None,
    user_agent:    Optional[str] = None,
    browser:       Optional[str] = None,
    features_json: Optional[str] = None,
    status:        str    = "completed",
) -> int:
    """
    Insert a completed scan record and return its new row ID.

    Args:
        url:           Scanned URL string.
        prediction:    Classification label (safe/suspicious/phishing/malware).
        confidence:    Model confidence score in range [0.0, 1.0].
        risk_level:    Human-readable risk level (low/medium/high/critical).
        ip_address:    Requesting client IP address.
        user_agent:    HTTP User-Agent header value.
        browser:       Detected browser name (parsed from user-agent).
        features_json: JSON-serialised feature dictionary for audit trail.
        status:        Processing status string.

    Returns:
        Integer primary-key ID of the inserted row.
    """
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    confidence = round(float(confidence), 6)

    conn = _get_connection()
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history
                (url, prediction, confidence, risk_level,
                 ip_address, user_agent, browser, features_json, status, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url, prediction, confidence, risk_level,
                ip_address, user_agent, browser, features_json, status, timestamp,
            ),
        )
        row_id = cursor.lastrowid
    conn.close()
    return row_id


def delete_scan(record_id: int) -> bool:
    """
    Delete a scan record by primary key.

    Args:
        record_id: Primary key of the record.

    Returns:
        True if a row was deleted, False if not found.
    """
    conn = _get_connection()
    with conn:
        cursor = conn.execute(
            "DELETE FROM scan_history WHERE id = ?",
            (record_id,),
        )
        deleted = cursor.rowcount > 0
    conn.close()
    return deleted


# ─── Read Operations ──────────────────────────────────────────────────────────

def get_history(
    page:      int = 1,
    per_page:  Optional[int] = None,
    search:    str = "",
    filter_by: str = "",
    sort_by:   str = "timestamp",
    sort_dir:  str = "DESC",
) -> dict:
    """
    Return a paginated page of scan history records.

    Args:
        page:      1-indexed page number.
        per_page:  Records per page; falls back to config default.
        search:    Optional substring to filter by URL.
        filter_by: Optional prediction label to filter by.
        sort_by:   Column to sort by (default: timestamp).
        sort_dir:  ASC or DESC (default: DESC).

    Returns:
        Dict with keys: records, total, pages, current_page.
    """
    per_page = per_page or config.RECORDS_PER_PAGE
    page     = max(1, page)
    offset   = (page - 1) * per_page

    # Whitelist sort columns to prevent injection
    allowed_sorts = {"timestamp", "prediction", "confidence", "url", "risk_level"}
    if sort_by not in allowed_sorts:
        sort_by = "timestamp"
    sort_dir = "DESC" if sort_dir.upper() != "ASC" else "ASC"

    conditions: list[str] = []
    params:     list      = []

    if search:
        conditions.append("url LIKE ?")
        params.append(f"%{search}%")
    if filter_by and filter_by in {"safe", "suspicious", "phishing", "malware"}:
        conditions.append("prediction = ?")
        params.append(filter_by)

    where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    conn  = _get_connection()
    total = conn.execute(
        f"SELECT COUNT(*) FROM scan_history {where_clause}",
        params,
    ).fetchone()[0]

    rows = conn.execute(
        f"""
        SELECT id, url, prediction, confidence, risk_level,
               ip_address, user_agent, browser, status, timestamp
        FROM scan_history
        {where_clause}
        ORDER BY {sort_by} {sort_dir}
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()
    conn.close()

    total_pages = max(1, -(-total // per_page))  # ceiling division

    return {
        "records":      [dict(r) for r in rows],
        "total":        total,
        "pages":        total_pages,
        "current_page": page,
        "per_page":     per_page,
    }


def get_dashboard_stats() -> dict:
    """
    Compute aggregate statistics for the analytics dashboard.

    Returns:
        Dict containing:
        - total, safe, suspicious, phishing, malware, today counts
        - daily_labels / daily_counts (last 7 days)
        - weekly_counts (last 4 weeks)
        - category_labels / category_counts (all time)
        - recent (last 10 scans)
    """
    today = datetime.utcnow().strftime("%Y-%m-%d")
    conn  = _get_connection()

    def _count(where: str = "", params: list = None) -> int:
        params = params or []
        row = conn.execute(
            f"SELECT COUNT(*) FROM scan_history {where}",
            params,
        ).fetchone()
        return row[0] if row else 0

    stats: dict = {
        "total":      _count(),
        "safe":       _count("WHERE prediction = 'safe'"),
        "suspicious": _count("WHERE prediction = 'suspicious'"),
        "phishing":   _count("WHERE prediction = 'phishing'"),
        "malware":    _count("WHERE prediction = 'malware'"),
        "today":      _count("WHERE timestamp LIKE ?", [f"{today}%"]),
        "this_week":  _count(
            "WHERE timestamp >= DATE('now', '-6 days')"
        ),
        "this_month": _count(
            "WHERE strftime('%Y-%m', timestamp) = strftime('%Y-%m', 'now')"
        ),
    }

    # ── Daily scans – last 7 days ──────────────────────────────────────────
    rows = conn.execute("""
        SELECT DATE(timestamp) AS day, COUNT(*) AS cnt
        FROM   scan_history
        WHERE  timestamp >= DATE('now', '-6 days')
        GROUP  BY day
        ORDER  BY day
    """).fetchall()
    stats["daily_labels"] = [r["day"] for r in rows]
    stats["daily_counts"] = [r["cnt"] for r in rows]

    # ── Weekly counts – last 4 weeks ───────────────────────────────────────
    rows = conn.execute("""
        SELECT strftime('%W', timestamp) AS week,
               COUNT(*) AS cnt
        FROM   scan_history
        WHERE  timestamp >= DATE('now', '-28 days')
        GROUP  BY week
        ORDER  BY week
    """).fetchall()
    stats["weekly_labels"] = [f"Week {r['week']}" for r in rows]
    stats["weekly_counts"] = [r["cnt"] for r in rows]

    # ── Category breakdown ─────────────────────────────────────────────────
    rows = conn.execute("""
        SELECT prediction, COUNT(*) AS cnt
        FROM   scan_history
        GROUP  BY prediction
        ORDER  BY cnt DESC
    """).fetchall()
    stats["category_labels"] = [r["prediction"] for r in rows]
    stats["category_counts"] = [r["cnt"] for r in rows]

    # ── Risk distribution ──────────────────────────────────────────────────
    rows = conn.execute("""
        SELECT risk_level, COUNT(*) AS cnt
        FROM   scan_history
        GROUP  BY risk_level
    """).fetchall()
    stats["risk_labels"] = [r["risk_level"] for r in rows]
    stats["risk_counts"] = [r["cnt"] for r in rows]

    # ── Recent 10 scans ────────────────────────────────────────────────────
    rows = conn.execute("""
        SELECT id, url, prediction, confidence, risk_level, timestamp
        FROM   scan_history
        ORDER  BY timestamp DESC
        LIMIT  10
    """).fetchall()
    stats["recent"] = [dict(r) for r in rows]

    # ── Top threat types by count ──────────────────────────────────────────
    rows = conn.execute("""
        SELECT prediction, COUNT(*) AS cnt
        FROM   scan_history
        WHERE  prediction != 'safe'
        GROUP  BY prediction
        ORDER  BY cnt DESC
        LIMIT  3
    """).fetchall()
    stats["top_threats"] = [{"label": r["prediction"], "count": r["cnt"]} for r in rows]

    conn.close()
    return stats


def get_scan_by_id(record_id: int) -> Optional[dict]:
    """
    Fetch a single scan record by its primary key.

    Args:
        record_id: Primary key integer.

    Returns:
        Dict of column values, or None if not found.
    """
    conn = _get_connection()
    row  = conn.execute(
        "SELECT * FROM scan_history WHERE id = ?",
        (record_id,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_for_export() -> list[dict]:
    """
    Fetch all scan records for CSV export, ordered newest-first.

    Returns:
        List of row dicts (all columns except features_json).
    """
    conn = _get_connection()
    rows = conn.execute("""
        SELECT id, url, prediction, confidence, risk_level,
               ip_address, user_agent, browser, status, timestamp
        FROM   scan_history
        ORDER  BY timestamp DESC
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]

"""SQLite-backed audit log. Stores category/action metadata and short masked previews only —
never raw sensitive values."""
import json
import os
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "audit.db")


def _connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                source TEXT NOT NULL,
                overall_action TEXT NOT NULL,
                categories_json TEXT NOT NULL,
                preview TEXT NOT NULL
            )
        """)


def log_event(source: str, overall_action: str, categories: list, preview: str):
    """categories: list of {category_label, rule_label, severity, action} — no raw values."""
    with _connect() as conn:
        conn.execute(
            "INSERT INTO audit_events (ts, source, overall_action, categories_json, preview) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                datetime.now(timezone.utc).isoformat(),
                source,
                overall_action,
                json.dumps(categories),
                preview,
            ),
        )


def list_events(limit: int = 200, category: str = None, action: str = None):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    events = []
    for row in rows:
        cats = json.loads(row["categories_json"])
        if category and not any(c.get("category_label") == category for c in cats):
            continue
        if action and row["overall_action"] != action:
            continue
        events.append({
            "id": row["id"], "ts": row["ts"], "source": row["source"],
            "overall_action": row["overall_action"], "categories": cats,
            "preview": row["preview"],
        })
    return events


def category_counts():
    with _connect() as conn:
        rows = conn.execute("SELECT categories_json FROM audit_events").fetchall()
    counts = {}
    for row in rows:
        for c in json.loads(row["categories_json"]):
            label = c.get("category_label", "Unknown")
            counts[label] = counts.get(label, 0) + 1
    return counts


def clear_events():
    with _connect() as conn:
        conn.execute("DELETE FROM audit_events")

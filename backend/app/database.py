"""SQLite persistence for a local CyberPatrol workstation."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path


DATA_DIR = Path(__file__).resolve().parents[2] / "data"
DB_PATH = DATA_DIR / "cyberpatrol.db"


@contextmanager
def connection():
    DATA_DIR.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def initialize() -> None:
    with connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS complaints (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              source_complaint_id TEXT NOT NULL,
              additional_information TEXT NOT NULL,
              suspect_details TEXT DEFAULT '',
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS indicators (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              complaint_id INTEGER NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
              kind TEXT NOT NULL,
              value TEXT NOT NULL,
              normalized TEXT NOT NULL,
              confidence REAL NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
              UNIQUE(complaint_id, kind, normalized)
            );
            CREATE TABLE IF NOT EXISTS intelligence (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT NOT NULL,
              normalized TEXT NOT NULL,
              status TEXT NOT NULL,
              source TEXT NOT NULL,
              reason TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
              UNIQUE(kind, normalized, source)
            );
            CREATE TABLE IF NOT EXISTS evidence (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              domain TEXT NOT NULL,
              record TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS domain_intel (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              domain TEXT NOT NULL,
              record TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS reviews (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              complaint_id INTEGER NOT NULL REFERENCES complaints(id),
              domain TEXT NOT NULL,
              decision TEXT NOT NULL,
              category TEXT NOT NULL,
              officer TEXT NOT NULL,
              remarks TEXT NOT NULL DEFAULT '',
              evidence_id INTEGER REFERENCES evidence(id),
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM intelligence").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO intelligence(kind, normalized, status, source, reason) VALUES (?, ?, ?, ?, ?)",
                [
                    ("domain", "fastprofit-invest.top", "Blacklisted", "Demo internal intelligence", "Repeated investment-fraud complaints"),
                    ("domain", "bank-kyc-update.online", "Previously Reported", "Demo internal intelligence", "Phishing narrative and repeated reports"),
                    ("upi_id", "support@paytm", "Under Monitoring", "Demo internal intelligence", "Reported in payment-fraud narrative"),
                    ("phone", "+919876543210", "Previously Reported", "Demo internal intelligence", "Repeated contact number"),
                ],
            )

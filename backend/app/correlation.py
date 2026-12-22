"""Match indicators against the local intelligence table and earlier complaints."""

from __future__ import annotations

import sqlite3
from difflib import SequenceMatcher


def _name(domain: str) -> str:
    """Registrable label, e.g. 'sbi' for 'login.sbi.co.in' (heuristic, not the public suffix list)."""
    labels = domain.split(".")
    if len(labels) > 2 and labels[-2] in {"co", "com", "net", "org", "gov", "ac", "nic"}:
        return labels[-3]
    return labels[-2] if len(labels) > 1 else domain


def match_type(kind: str, seen: str, known: str) -> str | None:
    if seen == known:
        return "exact"
    if kind != "domain":
        return None
    if seen.endswith("." + known):
        return "subdomain"
    a, b = _name(seen), _name(known)
    if a == b and len(a) >= 5:
        return "tld_variation"
    if min(len(a), len(b)) >= 5 and SequenceMatcher(None, a, b).ratio() >= 0.85:
        return "look_alike"
    return None


def correlate(conn: sqlite3.Connection, complaint_id: int, indicators: list) -> list[dict]:
    intelligence = conn.execute("SELECT kind, normalized, status, source, reason, created_at FROM intelligence").fetchall()
    result = []
    for item in indicators:
        for intel in intelligence:
            kind = match_type(item["kind"], item["normalized"], intel["normalized"]) if intel["kind"] == item["kind"] else None
            if kind:
                result.append({
                    "indicator": item["value"], "normalized": item["normalized"], "kind": item["kind"], "match_type": kind,
                    "status": intel["status"], "source": intel["source"], "reason": intel["reason"], "listed_at": intel["created_at"],
                })
        others = conn.execute(
            """SELECT DISTINCT c.source_complaint_id FROM indicators i JOIN complaints c ON c.id = i.complaint_id
               WHERE i.kind = ? AND i.normalized = ? AND c.id != ?
                 AND c.source_complaint_id != (SELECT source_complaint_id FROM complaints WHERE id = ?)""",
            (item["kind"], item["normalized"], complaint_id, complaint_id),
        ).fetchall()
        if others:
            result.append({
                "indicator": item["value"], "normalized": item["normalized"], "kind": item["kind"], "match_type": "repeat",
                "status": "Previously Reported", "source": "Ingested complaints",
                "reason": "Also in " + ", ".join(row[0] for row in others), "listed_at": None,
            })
    return result

from __future__ import annotations

import csv
import io
import sqlite3
from difflib import SequenceMatcher
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from openpyxl import load_workbook

from .database import connection, initialize
from .extractor import Indicator, extract_indicators

app = FastAPI(title="CyberPatrol AI", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"], allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
def startup() -> None:
    initialize()


def _record_complaint(source_id: str, additional_information: str, suspect_details: str = "") -> int:
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO complaints(source_complaint_id, additional_information, suspect_details) VALUES (?, ?, ?)",
            (source_id.strip() or "UNSPECIFIED", additional_information.strip(), suspect_details.strip()),
        )
        complaint_id = cursor.lastrowid
        indicators = extract_indicators(additional_information, suspect_details)
        conn.executemany(
            "INSERT OR IGNORE INTO indicators(complaint_id, kind, value, normalized, confidence) VALUES (?, ?, ?, ?, ?)",
            [(complaint_id, item.kind, item.value, item.normalized, item.confidence) for item in indicators],
        )
    return complaint_id


def _correlations(indicators: list[sqlite3.Row]) -> list[dict]:
    result: list[dict] = []
    with connection() as conn:
        intelligence = conn.execute("SELECT kind, normalized, status, source, reason FROM intelligence").fetchall()
    for indicator in indicators:
        for intel in intelligence:
            if intel["kind"] != indicator["kind"]:
                continue
            exact = intel["normalized"] == indicator["normalized"]
            similar = indicator["kind"] == "domain" and SequenceMatcher(None, intel["normalized"], indicator["normalized"]).ratio() >= 0.82
            if exact or similar:
                result.append({
                    "indicator": indicator["value"], "kind": indicator["kind"], "match_type": "exact" if exact else "look_alike",
                    "status": intel["status"], "source": intel["source"], "reason": intel["reason"],
                })
    return result


def _complaint_payload(row: sqlite3.Row) -> dict:
    with connection() as conn:
        indicators = conn.execute("SELECT kind, value, normalized, confidence FROM indicators WHERE complaint_id = ? ORDER BY kind, value", (row["id"],)).fetchall()
    return {**dict(row), "indicators": [dict(item) for item in indicators], "correlations": _correlations(indicators)}


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "mode": "local", "ai_engine": "rules_only"}


@app.post("/api/complaints")
def create_complaint(payload: dict) -> dict:
    narrative = str(payload.get("additional_information", "")).strip()
    if not narrative:
        raise HTTPException(422, "additional_information is required")
    complaint_id = _record_complaint(str(payload.get("source_complaint_id", "UNSPECIFIED")), narrative, str(payload.get("suspect_details", "")))
    with connection() as conn:
        row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    return _complaint_payload(row)


@app.get("/api/complaints")
def list_complaints() -> list[dict]:
    with connection() as conn:
        rows = conn.execute("SELECT * FROM complaints ORDER BY id DESC").fetchall()
    return [_complaint_payload(row) for row in rows]


@app.get("/api/complaints/{complaint_id}")
def get_complaint(complaint_id: int) -> dict:
    with connection() as conn:
        row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Complaint not found")
    return _complaint_payload(row)


def _rows_from_upload(name: str, content: bytes) -> list[dict[str, str]]:
    if name.lower().endswith(".csv"):
        return list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
    if name.lower().endswith(".xlsx"):
        workbook = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        sheet = workbook.active
        rows = sheet.iter_rows(values_only=True)
        headers = [str(item or "").strip() for item in next(rows, [])]
        return [{headers[index]: str(value or "") for index, value in enumerate(row)} for row in rows]
    raise HTTPException(415, "Upload a CSV or XLSX file")


@app.post("/api/ingest")
async def ingest(file: Annotated[UploadFile, File(...)]) -> dict:
    rows = _rows_from_upload(file.filename or "", await file.read())
    accepted, skipped = 0, 0
    for row in rows:
        normalized = {key.strip().lower(): value for key, value in row.items()}
        narrative = normalized.get("crime additional information") or normalized.get("additional_information") or normalized.get("narrative") or ""
        if not narrative.strip():
            skipped += 1
            continue
        _record_complaint(normalized.get("complaint id") or normalized.get("source_complaint_id") or normalized.get("complaint_id") or "UNSPECIFIED", narrative, normalized.get("suspect details") or normalized.get("suspect_details") or "")
        accepted += 1
    return {"accepted": accepted, "skipped": skipped, "message": "Ingestion completed locally"}


@app.get("/api/dashboard")
def dashboard() -> dict:
    with connection() as conn:
        complaints = conn.execute("SELECT COUNT(*) FROM complaints").fetchone()[0]
        indicators = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        domains = conn.execute("SELECT COUNT(DISTINCT normalized) FROM indicators WHERE kind = 'domain'").fetchone()[0]
        matches = conn.execute("""
            SELECT COUNT(*) FROM indicators i JOIN intelligence intel
            ON i.kind = intel.kind AND i.normalized = intel.normalized
        """).fetchone()[0]
    return {"complaints": complaints, "indicators": indicators, "domains": domains, "intelligence_matches": matches}

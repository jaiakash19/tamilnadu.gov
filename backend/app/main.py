from __future__ import annotations

import csv
import io
import hashlib
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from openpyxl import load_workbook
from pydantic import BaseModel, Field

from . import capture as evidence_capture
from . import domainintel, reports, risk
from .correlation import correlate
from .database import connection, initialize
from .extractor import extract_indicators, host_of

@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize()
    yield


app = FastAPI(title="CyberPatrol AI", version="0.2.0", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
DASHBOARD = Path(__file__).resolve().parents[2] / "frontend" / "index.html"
MAX_UPLOAD = 10 * 1024 * 1024


@app.middleware("http")
async def same_origin_writes(request, call_next):
    """Refuse writes triggered by some other website open in the analyst's browser."""
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD") and origin and urlsplit(origin).netloc != request.headers.get("host"):
        return JSONResponse({"detail": "Cross-origin request refused"}, 403)
    return await call_next(request)


def _record_complaint(source_id: str, additional_information: str, suspect_details: str = "") -> tuple[int, bool]:
    with connection() as conn:
        existing = conn.execute(
            "SELECT id FROM complaints WHERE source_complaint_id = ? AND additional_information = ? AND suspect_details = ?",
            (source_id.strip() or "UNSPECIFIED", additional_information.strip(), suspect_details.strip()),
        ).fetchone()
        if existing:
            return existing["id"], False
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
    return complaint_id, True


def _complaint_payload(row: sqlite3.Row) -> dict:
    with connection() as conn:
        indicators = conn.execute("SELECT kind, value, normalized, confidence FROM indicators WHERE complaint_id = ? ORDER BY kind, value", (row["id"],)).fetchall()
        correlations = correlate(conn, row["id"], indicators)
    return {**dict(row), "indicators": [dict(item) for item in indicators], "correlations": correlations}


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "mode": "local", "ai_engine": "rules_only"}


@app.post("/api/complaints")
def create_complaint(payload: dict) -> dict:
    narrative = str(payload.get("additional_information", "")).strip()
    if not narrative:
        raise HTTPException(422, "additional_information is required")
    complaint_id, _ = _record_complaint(str(payload.get("source_complaint_id", "UNSPECIFIED")), narrative, str(payload.get("suspect_details", "")))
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
    try:
        if name.lower().endswith(".csv"):
            return list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
        if name.lower().endswith(".xlsx"):
            workbook = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
            rows = workbook.active.iter_rows(values_only=True)
            headers = [str(item or "").strip() for item in next(rows, [])]
            return [{h: "" if v is None else str(v) for h, v in zip(headers, row)} for row in rows]
    except Exception as error:
        raise HTTPException(422, "Could not read the file. Save CSV as UTF-8, or upload a valid XLSX.") from error
    raise HTTPException(415, "Upload a CSV or XLSX file")


@app.post("/api/ingest")
async def ingest(file: Annotated[UploadFile, File(...)]) -> dict:
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(413, "File is larger than 10 MB")
    accepted, skipped, duplicates = 0, 0, 0
    for row in _rows_from_upload(file.filename or "", content):
        fields = {(key or "").strip().lower(): value if isinstance(value, str) else "" for key, value in row.items()}
        narrative = fields.get("crime additional information") or fields.get("additional_information") or fields.get("narrative") or ""
        suspect = fields.get("suspect details") or fields.get("suspect_details") or ""
        if not (narrative.strip() or suspect.strip()):
            skipped += 1
            continue
        source_id = fields.get("complaint id") or fields.get("source_complaint_id") or fields.get("complaint_id") or "UNSPECIFIED"
        _, created = _record_complaint(source_id, narrative, suspect)
        accepted += created
        duplicates += not created
    return {"accepted": accepted, "skipped": skipped, "duplicates": duplicates, "message": "Ingestion completed locally"}


def _latest_evidence(domain: str) -> tuple[int | None, dict | None]:
    with connection() as conn:
        row = conn.execute("SELECT id, record FROM evidence WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)).fetchone()
    return (row["id"], json.loads(row["record"])) if row else (None, None)


def _latest_intel(domain: str) -> dict | None:
    with connection() as conn:
        row = conn.execute("SELECT record FROM domain_intel WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)).fetchone()
    return json.loads(row["record"]) if row else None


def _websites() -> list[dict]:
    """One consolidated record per (complaint, domain)."""
    records = []
    for complaint in list_complaints():
        for item in (i for i in complaint["indicators"] if i["kind"] == "domain"):
            domain = item["normalized"]
            urls = [i["normalized"] for i in complaint["indicators"] if i["kind"] == "url" and host_of(i["normalized"]) == domain]
            evidence_id, evidence = _latest_evidence(domain)
            intel = _latest_intel(domain)
            result = risk.assess(domain, complaint["additional_information"], complaint["correlations"], evidence, intel)
            with connection() as conn:
                review = conn.execute("SELECT * FROM reviews WHERE complaint_id = ? AND domain = ? ORDER BY id DESC LIMIT 1",
                                      (complaint["id"], domain)).fetchone()
            # A newer capture than the one reviewed puts the record back to Pending.
            current = review is not None and review["evidence_id"] == evidence_id
            listed = [m for m in complaint["correlations"] if m["normalized"] == domain and m["kind"] == "domain"]
            black = [m for m in listed if m["status"] == "Blacklisted" and m["match_type"] == "exact"]
            records.append({
                "row_id": complaint["id"], "complaint_id": complaint["source_complaint_id"], "domain": domain,
                "url": urls[0] if urls else f"https://{domain}", "final_url": (evidence or {}).get("final_url"),
                "category": review["category"] if current else result["category"],
                "blacklist_status": "Confirmed Blacklisted" if black else "Reported" if any(m["match_type"] == "exact" or m["match_type"] == "repeat" for m in listed) else "Suspected" if listed else "Not Found",
                "blacklist_source": "; ".join(sorted({m["source"] for m in listed})),
                "payment_modes": ", ".join(result["payment_modes"]), "flag_count": result["flag_count"],
                "red_flags": "; ".join(f"{f['label']} ({f['reason']})" for f in result["flags"]),
                "risk_percent": result["risk_percent"], "payment_risk_percent": result["payment_risk_percent"],
                "risk_level": result["risk_level"], "evidence_id": evidence_id, "evidence_outcome": (evidence or {}).get("outcome", "not captured"),
                "evidence_sha256": (evidence or {}).get("sha256"), "captured_at": (evidence or {}).get("accessed_at"),
                "screenshot": (evidence or {}).get("screenshot"),
                "domain_age_days": (intel or {}).get("age_days"), "hosting_ip": (intel or {}).get("ip"),
                "hosting_org": ((intel or {}).get("network") or {}).get("organisation"), "intel": intel,
                "human_verification": review["decision"] if current else "Pending",
                "reviewer": review["officer"] if current else "", "remarks": review["remarks"] if current else "",
            })
    return sorted(records, key=lambda r: -r["risk_percent"])


def _website(complaint_id: int, domain: str) -> dict:
    for record in _websites():
        if record["row_id"] == complaint_id and record["domain"] == domain:
            return record
    raise HTTPException(404, "No such website record")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(DASHBOARD)


@app.get("/api/websites")
def websites() -> list[dict]:
    return _websites()


class Target(BaseModel):
    complaint_id: int
    domain: str


class Review(Target):
    decision: Literal["Confirmed", "Rejected", "Requires Further Examination", "Benign/False Positive"]
    category: str = Field(min_length=1)
    officer: str = Field(min_length=1)
    remarks: str = ""


@app.post("/api/capture")
def capture_website(target: Target) -> dict:
    record = _website(target.complaint_id, target.domain)  # only domains found in complaints
    result = evidence_capture.capture(record["url"])
    with connection() as conn:
        conn.execute("INSERT INTO evidence(domain, record) VALUES (?, ?)", (target.domain, json.dumps(result)))
    return result


@app.post("/api/domain-intel")
def lookup_domain(target: Target) -> dict:
    _website(target.complaint_id, target.domain)
    result = domainintel.collect(target.domain)
    with connection() as conn:
        conn.execute("INSERT INTO domain_intel(domain, record) VALUES (?, ?)", (target.domain, json.dumps(result)))
    return result


@app.post("/api/reviews")
def add_review(review: Review) -> dict:
    record = _website(review.complaint_id, review.domain)
    with connection() as conn:
        conn.execute("INSERT INTO reviews(complaint_id, domain, decision, category, officer, remarks, evidence_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (review.complaint_id, review.domain, review.decision, review.category, review.officer, review.remarks, record["evidence_id"]))
    return _website(review.complaint_id, review.domain)


def _screenshot_path(record: dict) -> Path:
    """Return the screenshot only if it still matches the hash taken at capture."""
    path = evidence_capture.EVIDENCE_DIR / record["screenshot"]
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != record["evidence_sha256"]:
        raise HTTPException(409, "Evidence file is missing or does not match its recorded SHA-256")
    return path


@app.get("/api/screenshot")
def screenshot(complaint_id: int, domain: str) -> FileResponse:
    record = _website(complaint_id, domain)
    if not record["screenshot"]:
        raise HTTPException(404, "No screenshot")
    return FileResponse(_screenshot_path(record))


def _download(content: bytes, name: str, media: str) -> Response:
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/export.{fmt}")
def export(fmt: Literal["csv", "xlsx"]) -> Response:
    if fmt == "csv":
        return _download(reports.to_csv(_websites()), "websites.csv", "text/csv")
    return _download(reports.to_xlsx(_websites()), "websites.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.get("/api/notice")
def draft_notice(complaint_id: int, domain: str) -> Response:
    record = _website(complaint_id, domain)
    if record["human_verification"] != "Confirmed":
        raise HTTPException(409, "An officer must confirm this website before a notice can be drafted")
    shot = str(_screenshot_path(record)) if record["screenshot"] else None
    return _download(reports.notice(record, shot), "draft-notice.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")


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

"""Consolidated website records, CSV/XLSX export and the draft takedown notice."""

from __future__ import annotations

import csv
import io

from docx import Document
from openpyxl import Workbook

COLUMNS = ["complaint_id", "url", "final_url", "domain", "category", "blacklist_status", "blacklist_source", "payment_modes",
           "flag_count", "red_flags", "risk_percent", "payment_risk_percent", "risk_level", "evidence_outcome",
           "evidence_sha256", "captured_at", "human_verification", "reviewer", "remarks"]


def _safe(value) -> str:
    """Stop spreadsheet apps treating complaint text as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def to_csv(records: list[dict]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(COLUMNS)
    writer.writerows([[_safe(r.get(c)) for c in COLUMNS] for r in records])
    return out.getvalue().encode("utf-8-sig")


def to_xlsx(records: list[dict]) -> bytes:
    book = Workbook()
    sheet = book.active
    sheet.title = "Websites"
    sheet.append(COLUMNS)
    for record in records:
        sheet.append([_safe(record.get(c)) for c in COLUMNS])
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


def notice(record: dict, screenshot: str | None) -> bytes:
    doc = Document()
    doc.add_heading("DRAFT - NOT FOR ISSUE", 0)
    doc.add_paragraph("Notice under Section 79(3)(b), Information Technology Act, 2000. "
                      "Wording must be checked and approved by the authorised officer and legal adviser before use.")
    doc.add_paragraph("To: [Intermediary name and grievance/nodal officer]\nFrom: [Authorised officer and designation]\nReference: [Number]    Date: [Date]")
    doc.add_heading("Identified resource", 1)
    for label, key in (("URL", "url"), ("Final URL", "final_url"), ("Domain", "domain"), ("Complaint ID", "complaint_id"), ("Officer-verified category", "category")):
        doc.add_paragraph(f"{label}: {record.get(key) or 'Not available'}")
    doc.add_heading("Grounds", 1)
    doc.add_paragraph(f"Verified by {record['reviewer']}. Remarks: {record.get('remarks') or 'None recorded'}")
    for flag in record["red_flags"].split("; "):
        if flag:
            doc.add_paragraph(flag, style="List Bullet")
    doc.add_heading("Requested action", 1)
    doc.add_paragraph("[State the action requested and the time limit for compliance.]")
    doc.add_heading("Evidence", 1)
    doc.add_paragraph(f"Captured: {record.get('captured_at') or 'Not captured'}\nScreenshot SHA-256: {record.get('evidence_sha256') or 'Not available'}")
    if screenshot:
        doc.add_picture(screenshot, width=5_486_400)
    doc.add_paragraph("\nSignature: ______________________")
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()

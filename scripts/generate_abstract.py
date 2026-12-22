from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "output" / "pdf" / "CyberPatrol_AI_Abstract.pdf"


def build() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    navy = HexColor("#082B5C")
    cyan = HexColor("#00A9D9")
    ink = HexColor("#1D2A3A")
    muted = HexColor("#526477")
    pale = HexColor("#EAF6FB")

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Kicker", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=cyan, alignment=TA_CENTER, spaceAfter=7))
    styles.add(ParagraphStyle(name="TitleCustom", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=navy, alignment=TA_CENTER, spaceAfter=7))
    styles.add(ParagraphStyle(name="Subtitle", parent=styles["Normal"], fontName="Helvetica", fontSize=10.5, leading=14, textColor=muted, alignment=TA_CENTER, spaceAfter=15))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=navy, spaceBefore=8, spaceAfter=4))
    styles.add(ParagraphStyle(name="BodyCustom", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.5, leading=14.2, textColor=ink, alignment=TA_JUSTIFY, spaceAfter=4))
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontName="Helvetica", fontSize=8.3, leading=11, textColor=muted, alignment=TA_CENTER))

    def header_footer(canvas, doc):
        canvas.saveState()
        width, height = A4
        canvas.setFillColor(navy)
        canvas.rect(0, height - 13 * mm, width, 13 * mm, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(white)
        canvas.drawString(18 * mm, height - 8.2 * mm, "CYBERPATROL AI")
        canvas.setFont("Helvetica", 7.5)
        canvas.drawRightString(width - 18 * mm, height - 8.2 * mm, "Agentic AI for Cyber Patrolling & Digital Intelligence")
        canvas.setStrokeColor(cyan)
        canvas.setLineWidth(0.7)
        canvas.line(18 * mm, 14 * mm, width - 18 * mm, 14 * mm)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(18 * mm, 9 * mm, "Hackathon abstract - local-first decision-support prototype")
        canvas.drawRightString(width - 18 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(str(OUTPUT), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=23 * mm, bottomMargin=20 * mm)
    story = [
        Spacer(1, 7 * mm),
        Paragraph("TN POLICE HACKATHON 2026", styles["Kicker"]),
        Paragraph("CyberPatrol AI", styles["TitleCustom"]),
        Paragraph("A Local Agentic Intelligence Platform for Cyber Patrolling", styles["Subtitle"]),
    ]

    summary = [[Paragraph("<b>Problem</b><br/>Manual examination of complaint narratives delays discovery of linked fraud infrastructure.", styles["BodyCustom"]), Paragraph("<b>Solution</b><br/>A local, explainable workflow that extracts, enriches, correlates, and prioritises digital indicators.", styles["BodyCustom"]), Paragraph("<b>Outcome</b><br/>Evidence-backed recommendations for analyst review, monitoring, reporting, and lawful action.", styles["BodyCustom"])]]
    table = Table(summary, colWidths=[57 * mm, 57 * mm, 57 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), pale),
        ("BOX", (0, 0), (-1, -1), 0.4, HexColor("#B5DDEA")),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, HexColor("#B5DDEA")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([table, Spacer(1, 7 * mm)])

    abstract = (
        "Cybercrime complaints frequently contain actionable digital indicators hidden in free-text narratives, "
        "including fraudulent URLs, domains, social-media accounts, messaging identifiers, phone numbers, emails, and payment details. "
        "Today, cyber-patrolling personnel must manually identify these indicators, compare them with previous reports, inspect public websites, "
        "preserve evidence, and prepare findings. This process is repetitive, slow, and makes it difficult to discover related infrastructure at scale."
    )
    solution = (
        "CyberPatrol AI is a locally deployable, agentic decision-support platform designed to automate this workflow while retaining human control. "
        "It ingests daily NCRP-style CSV/XLSX complaint data and combines deterministic pattern detection with an optional local language model to extract and contextualise cyber indicators. "
        "A local intelligence store correlates new indicators with prior complaints, blacklists, monitoring records, and similar or look-alike domains."
    )
    evidence = (
        "For publicly accessible websites, a controlled passive-analysis agent records the original and final URL, response outcome, timestamp, page title, visible text, "
        "screenshots and SHA-256 evidence hashes. It can capture DNS, IP, nameserver, SSL/TLS and other available domain intelligence without submitting credentials, personal information, forms, or payments. "
        "A payment-intelligence module identifies publicly visible UPI IDs, payment links, gateways, QR references and high-risk payment characteristics."
    )
    intelligence = (
        "An explainable, configurable rules engine produces website and payment risk scores, individual red flags, confidence, and recommended classifications such as phishing, fake investment, "
        "fake e-commerce, impersonation or suspicious/undetermined. Results are presented to an authorised analyst, who can confirm, reject or modify every recommendation, add remarks, preserve supporting evidence, "
        "and generate consolidated reports or draft notices only after human verification."
    )
    impact = (
        "By combining local AI, structured correlation, passive evidence collection and mandatory human-in-the-loop review, CyberPatrol AI aims to reduce analyst effort, improve consistency, "
        "surface connected cyber-fraud infrastructure earlier, and create a defensible audit trail for authorised operational follow-up."
    )
    for heading, body in [("Abstract", abstract), ("Proposed Approach", solution), ("Evidence and Safety", evidence), ("Explainability and Analyst Control", intelligence), ("Expected Impact", impact)]:
        story.extend([Paragraph(heading, styles["Section"]), Paragraph(body, styles["BodyCustom"])])

    story.extend([Spacer(1, 4 * mm), Paragraph("Keywords: cyber patrolling, digital intelligence, local AI, indicator extraction, domain correlation, evidence preservation, risk scoring, human-in-the-loop", styles["Small"])])
    document.build(story, onFirstPage=header_footer, onLaterPages=header_footer)


if __name__ == "__main__":
    build()

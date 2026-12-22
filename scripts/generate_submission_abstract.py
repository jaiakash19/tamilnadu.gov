from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "output" / "pdf" / "CyberPatrol_AI_Submission_Abstract.pdf"


def build() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    navy, cyan, ink = HexColor("#072B5E"), HexColor("#00A8DC"), HexColor("#1B2A3B")
    pale, border, muted = HexColor("#EDF8FC"), HexColor("#B7DFEC"), HexColor("#52657B")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Kicker", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.6, leading=11, textColor=cyan, alignment=TA_CENTER, spaceAfter=6))
    styles.add(ParagraphStyle(name="TitleCustom", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=20.5, leading=24, textColor=navy, alignment=TA_CENTER, spaceAfter=4))
    styles.add(ParagraphStyle(name="Tagline", parent=styles["Normal"], fontName="Helvetica", fontSize=10.5, leading=14, textColor=muted, alignment=TA_CENTER, spaceAfter=11))
    styles.add(ParagraphStyle(name="Heading", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10.2, leading=13, textColor=navy, spaceBefore=7, spaceAfter=3))
    styles.add(ParagraphStyle(name="Body", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.25, leading=13.3, textColor=ink, alignment=TA_JUSTIFY, spaceAfter=3))
    styles.add(ParagraphStyle(name="Callout", parent=styles["BodyText"], fontName="Helvetica", fontSize=8.65, leading=11.9, textColor=ink, alignment=TA_JUSTIFY))
    styles.add(ParagraphStyle(name="Footer", parent=styles["Normal"], fontName="Helvetica", fontSize=7, leading=9, textColor=muted, alignment=TA_CENTER))

    def page_chrome(canvas, doc):
        width, height = A4
        canvas.saveState()
        canvas.setFillColor(navy)
        canvas.rect(0, height - 13 * mm, width, 13 * mm, fill=1, stroke=0)
        canvas.setFillColor(white)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(17 * mm, height - 8.1 * mm, "CYBERPATROL AI")
        canvas.setFont("Helvetica", 7.3)
        canvas.drawRightString(width - 17 * mm, height - 8.1 * mm, "Submission Abstract | Agentic AI for Cyber Patrolling & Digital Intelligence")
        canvas.setStrokeColor(cyan)
        canvas.setLineWidth(0.65)
        canvas.line(17 * mm, 14 * mm, width - 17 * mm, 14 * mm)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 6.8)
        canvas.drawString(17 * mm, 9 * mm, "Local-first, explainable, human-verified cyber intelligence")
        canvas.drawRightString(width - 17 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(str(OUTPUT), pagesize=A4, leftMargin=17 * mm, rightMargin=17 * mm, topMargin=22 * mm, bottomMargin=20 * mm)
    story = [
        Spacer(1, 6 * mm),
        Paragraph("TAMIL NADU POLICE HACKATHON", styles["Kicker"]),
        Paragraph("CyberPatrol AI", styles["TitleCustom"]),
        Paragraph("From complaint narratives to explainable, evidence-backed digital intelligence", styles["Tagline"]),
    ]

    highlights = [[
        Paragraph("<b>Local Intelligence Graph</b><br/>Links complaints, domains, handles, payment identifiers and infrastructure into an analyst-searchable case graph.", styles["Callout"]),
        Paragraph("<b>Passive Evidence Agent</b><br/>Collects only public-page evidence, screenshots and hashes; never enters credentials, OTPs or payments.", styles["Callout"]),
        Paragraph("<b>Explainable Human Control</b><br/>Every score shows the supporting rule, source and confidence; an officer remains the final decision-maker.", styles["Callout"]),
    ]]
    table = Table(highlights, colWidths=[58 * mm, 58 * mm, 58 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), pale), ("BOX", (0, 0), (-1, -1), 0.4, border),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, border), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([table, Spacer(1, 6 * mm)])

    paragraphs = [
        ("Abstract", "Cybercrime complaints contain a high volume of hidden, time-sensitive intelligence: fraudulent websites, look-alike domains, social-media identities, messaging contacts, payment identifiers and infrastructure clues. Today, an analyst must manually extract these indicators from complaint narratives, compare them against prior reports, investigate public websites, preserve evidence and prepare action-ready findings. This fragmented workflow delays the discovery of related fraud infrastructure and reduces the time available for preventive cyber patrolling."),
        ("Proposed Innovation", "CyberPatrol AI is a locally deployable agentic platform that converts unstructured NCRP-style complaint data into a continuously growing <b>Digital Intelligence Graph</b>. It combines rule-based extraction with an optional local language model to identify and contextualise indicators, then connects them across complaints, local intelligence records, blacklists, domains, IP/DNS signals, redirects and payment infrastructure. Rather than treating a URL as an isolated finding, the platform reveals the wider cluster of linked indicators and the reasons for that linkage."),
        ("How It Works", "A controlled passive-analysis agent visits only publicly accessible pages and captures the original/final URL, response outcome, visible text, screenshots, timestamp and SHA-256 integrity hash. It identifies visible payment modes, UPI/payment identifiers, suspicious redirects, login/registration forms and other website red flags without entering credentials, submitting forms or making transactions. A configurable scoring engine combines content, infrastructure, intelligence-correlation and payment signals into a risk level, while preserving each contributing reason, source and confidence."),
        ("Why It Is Different", "The core innovation is not merely AI classification: it is a practical, auditable <b>agent-to-analyst workflow</b>. CyberPatrol AI provides evidence-first recommendations, supports officer verification or correction of every classification, and uses approved feedback to improve future correlation. A monitoring-delta capability can re-check prioritised domains and alert analysts when a site, IP, certificate, redirect chain or visible payment identifier changes. This transforms one-time complaint processing into proactive intelligence-led patrolling."),
        ("Expected Value", "The solution aims to reduce repetitive analyst effort, prioritise high-risk infrastructure earlier, strengthen consistency of evidence capture, and support faster, defensible decisions for monitoring, verification, reporting or lawful takedown workflows. It is designed for local deployment, configurable authorised intelligence sources and mandatory human approval before any final classification or action."),
    ]
    for heading, text in paragraphs:
        story.extend([Paragraph(heading, styles["Heading"]), Paragraph(text, styles["Body"])])
    story.extend([Spacer(1, 3 * mm), Paragraph("Keywords: agentic AI, cyber patrolling, digital intelligence graph, local AI, evidence preservation, domain correlation, payment-risk analysis, explainable risk scoring, human-in-the-loop", styles["Footer"])])
    document.build(story, onFirstPage=page_chrome, onLaterPages=page_chrome)


if __name__ == "__main__":
    build()

"""Render a paginated incident report with ReportLab."""
from itertools import groupby
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from src.ui.incident_reports import IncidentReport, ORIGINS, report_rows

_NAVY = colors.HexColor("#15283C")
_TEAL = colors.HexColor("#116B66")
_MUTED = colors.HexColor("#526376")
_LIGHT = colors.HexColor("#EEF4F7")
_RULE = colors.HexColor("#D7E1E8")


def render_pdf(report: IncidentReport) -> bytes:
    incident = report["incident"]
    origin = ORIGINS[incident["evidence_source"]]
    body = ParagraphStyle("ReportBody", fontName="Helvetica", fontSize=9, leading=12, textColor=_NAVY,
                          alignment=TA_LEFT, splitLongWords=True)
    small = ParagraphStyle("ReportSmall", parent=body, fontSize=8, leading=11, textColor=_MUTED)
    title = ParagraphStyle("ReportTitle", parent=body, fontName="Helvetica-Bold", fontSize=25, leading=30)
    section = ParagraphStyle("ReportSection", parent=body, fontName="Helvetica-Bold", fontSize=12, leading=16,
                             textColor=_TEAL, spaceBefore=9, spaceAfter=4, keepWithNext=True)
    table_heading = ParagraphStyle("ReportColumn", parent=body, fontName="Helvetica-Bold",
                                   textColor=_TEAL, fontSize=8, leading=11)

    def p(text: str, style: ParagraphStyle = body) -> Paragraph:
        return Paragraph(escape(text), style)

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=22 * mm, bottomMargin=20 * mm, title=f"Incident Report - {incident['id']}",
                            author="AegisNet-AI", subject=f"{origin} incident evidence")
    story = [p("SECURITY OPERATIONS  /  " + origin.upper(), table_heading), Spacer(1, 4 * mm),
             p("Incident Report", title), p(incident["id"] + "  |  " + incident["classification"]),
             p("Observed " + (incident["time"].replace("T", " ")[:19] + " UTC" if incident["time"] else "time unavailable"), small),
             p("Generated " + report["generated_at"].replace("T", " ")[:19] + " UTC", small), Spacer(1, 2 * mm)]

    for group, rows in groupby(report_rows(report), key=lambda row: row[0]):
        show_sources = group in ("Defender response", "Evidence timeline")
        if show_sources:
            cells = [[p("Item", table_heading), p("Evidence source", table_heading), p("Details", table_heading)]]
            for _, source, time, item, value in rows:
                source_cell = [p(source, body)]
                if time:
                    source_cell.append(p(time.replace("T", " ")[:19] + " UTC", small))
                cells.append([p(item), source_cell, p(value)])
            widths = [doc.width * .24, doc.width * .23, doc.width * .53]
        else:
            cells = [[p("Item", table_heading), p("Details", table_heading)]]
            cells.extend([p(item), p(value)] for _, _, _, item, value in rows)
            widths = [doc.width * .30, doc.width * .70]
        table = LongTable(cells, colWidths=widths, repeatRows=1, splitInRow=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), (colors.white, _LIGHT)),
            ("BACKGROUND", (0, 0), (-1, 0), _LIGHT), ("LINEBELOW", (0, 0), (-1, 0), 0.6, _RULE),
            ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.extend([p(group, section), table])

    def decorate(canvas, document) -> None:
        width, height = document.pagesize
        canvas.setFillColor(_TEAL)
        canvas.rect(document.leftMargin, height - 14 * mm, document.width, 1.1 * mm, stroke=0, fill=1)
        canvas.setStrokeColor(_RULE)
        canvas.line(document.leftMargin, 15 * mm, width - document.rightMargin, 15 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(_MUTED)
        canvas.drawString(document.leftMargin, 10 * mm, f"AegisNet-AI  /  {origin} incident evidence")
        canvas.drawRightString(width - document.rightMargin, 10 * mm, f"Page {document.page}")

    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return buffer.getvalue()

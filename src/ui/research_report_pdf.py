"""Render the research report as a paginated PDF with charts and evidence tables."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from src.ui.research_report import BenchmarkSummary, ResearchReport

TEAL = colors.HexColor("#116B66")
NAVY = colors.HexColor("#15283C")
MUTED = colors.HexColor("#526376")
LIGHT = colors.HexColor("#E8F0F4")


def _daily_chart(width: float, rows: list[dict]) -> Drawing:
    chart = Drawing(width, 110)
    height, bottom = 73, 24
    maximum = max(row["alerts"] for row in rows)
    left = 34
    step = (width - left - 8) / len(rows)
    chart.add(Line(left, bottom, width - 8, bottom, strokeColor=MUTED))
    chart.add(String(left - 5, bottom - 2, "0", fontSize=8, textAnchor="end", fillColor=MUTED))
    chart.add(String(left - 5, bottom + height - 2, str(maximum), fontSize=8, textAnchor="end", fillColor=MUTED))
    chart.add(Line(left, bottom + height, width - 8, bottom + height, strokeColor=LIGHT))
    for index, row in enumerate(rows):
        x = left + index * step
        normal = height * (row["alerts"] - row["high_critical"]) / maximum
        high = height * row["high_critical"] / maximum
        bar_width = min(step * .7, 25)
        chart.add(Rect(x, bottom, bar_width, normal, strokeColor=None, fillColor=TEAL))
        chart.add(Rect(x, bottom + normal, bar_width, high, strokeColor=None, fillColor=NAVY))
        if index % max(1, (len(rows) + 6) // 7) == 0:
            chart.add(String(x, 12, row["date"][5:], fontSize=8, fillColor=MUTED))
    return chart


def _benchmark_chart(width: float, section: BenchmarkSummary) -> Drawing | None:
    metric = section["metrics"][0]
    latest, previous = metric["latest"], metric["previous"]
    if latest is None or previous is None or latest["value"] is None or previous["value"] is None:
        return None
    left = 61
    chart = Drawing(width, 43)
    maximum = 100 if metric["unit"] == "%" else max(1, latest["value"], previous["value"])
    for y, caption, entry, fill in [(26, "Latest", latest, TEAL), (9, "Previous", previous, MUTED)]:
        chart.add(String(0, y, caption, fontSize=8, fillColor=MUTED))
        chart.add(Rect(left, y - 1, (width - left - 74) * entry["value"] / maximum, 9, strokeColor=None, fillColor=fill))
        chart.add(String(width - 68, y, f"{entry['value']:g} {metric['unit']}", fontSize=8, fillColor=NAVY))
    return chart


def render_pdf(report: ResearchReport) -> bytes:
    styles = getSampleStyleSheet()
    styles["Title"].textColor = NAVY
    styles["Heading2"].textColor = TEAL
    body = styles["BodyText"]
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=17 * mm, rightMargin=17 * mm,
                            topMargin=17 * mm, bottomMargin=19 * mm,
                            title="AegisNet-AI Research Report", author="AegisNet-AI")

    def paragraph(text: str, style: str = "BodyText") -> Paragraph:
        return Paragraph(escape(text), styles[style])

    def table(rows: list[list[str]], widths: list[float]) -> LongTable:
        cells = [[Paragraph(f"<b>{escape(text)}</b>" if index == 0 else escape(text), body)
                  for text in row] for index, row in enumerate(rows)]
        result = LongTable(cells, colWidths=[doc.width * frac for frac in widths], repeatRows=1, hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LINEBELOW", (0, 0), (-1, 0), .4, MUTED),
        ]))
        return result

    def measurement(entry: dict | None) -> str:
        if entry is None or entry["value"] is None:
            return "Unavailable" if entry is None else f"Unavailable (n={entry['samples']})"
        return f"{entry['value']:g} (n={entry['samples']})"

    incidents = report["incidents"]
    story = [paragraph("AegisNet-AI Research Report", "Title"),
             paragraph(f"Generated {report['generated_at'][:19].replace('T', ' ')} UTC"),
             paragraph("Live incident observations", "Heading2"),
             paragraph(f"{incidents['start_date']} through {incidents['end_date']} (UTC)")]
    if incidents["status"] == "available":
        story.append(paragraph(f"{incidents['total']:,} distinct sensor alert IDs in the window."))
        if incidents["daily"]:
            story.extend([paragraph("Daily counts show high or critical alerts in navy and other alerts in teal. Dates are UTC."),
                          _daily_chart(doc.width, incidents["daily"]),
                          table([["Detector", "Alerts", "High or critical"]] +
                                [[row["detector"], str(row["alerts"]), str(row["high_critical"])]
                                 for row in incidents["by_detector"]], [.54, .20, .26])])
    else:
        story.append(paragraph("Incident log is missing or unreadable."))

    story.append(paragraph("Benchmark results", "Heading2"))
    for section in report["benchmarks"]:
        story.extend([paragraph(section["name"], "Heading3"),
                      paragraph(f"{section['evidence_source']}. {section['method']}")])
        if section["status"] != "available":
            story.append(paragraph("No usable saved runs." if section["status"] == "unavailable" else "Saved history is unreadable."))
            continue
        for label, entry in (("Latest", section["latest"]), ("Previous", section["previous"])):
            if entry:
                story.append(paragraph(f"{label} {entry['at'][:19].replace('T', ' ')} UTC ({entry['time_source'].lower()})"))
        story.append(table([["Metric", "Latest", "Previous"]] + [
            [f"{row['name']} ({row['unit']})", measurement(row["latest"]), measurement(row["previous"])]
            for row in section["metrics"]
        ], [.52, .24, .24]))
        chart = _benchmark_chart(doc.width, section)
        if chart:
            story.extend([paragraph(f"{section['metrics'][0]['name']} across the two runs"), chart])
        story.append(Spacer(1, 2 * mm))
    story.append(paragraph("Scope and interpretation", "Heading2"))
    story.extend(paragraph(note) for note in report["limitations"])

    def footer(canvas, document) -> None:
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(document.leftMargin, 10 * mm, "AegisNet-AI Research Report")
        canvas.drawRightString(A4[0] - document.rightMargin, 10 * mm, f"Page {document.page}")

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()

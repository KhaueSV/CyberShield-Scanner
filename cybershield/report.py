"""Render an audit report from the stored checks."""

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .audit import STATUS_LABELS
from .storage import Run

INK = colors.HexColor("#172B2A")
MUTED = colors.HexColor("#445B58")
ACCENT = colors.HexColor("#095B50")
RULE = colors.HexColor("#D9E5E1")
PALE = colors.HexColor("#EDF5F2")
STATUS_COLORS = {
    "ok": ACCENT,
    "review": colors.HexColor("#774703"),
    "error": colors.HexColor("#95282B"),
    "skipped": MUTED,
}


def _decorate_page(canvas, doc):
    width, height = A4
    left, right = doc.leftMargin + 6, width - doc.rightMargin - 6
    canvas.setFillColor(ACCENT)
    canvas.rect(0, height - 6, width, 6, stroke=0, fill=1)
    canvas.setStrokeColor(RULE)
    canvas.line(left, 46, right, 46)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(left, 31, "CyberShield Scanner")
    canvas.drawRightString(right, 31, f"Página {doc.page}")


def make_report(run: Run, display_date: str, zone: str) -> BytesIO:
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=45, rightMargin=45, topMargin=48, bottomMargin=62,
        title=f"CyberShield Scanner | Verificação {run.id}", author="CyberShield Scanner",
    )
    body = ParagraphStyle(
        "Body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, alignment=TA_LEFT,
    )
    muted = ParagraphStyle("Muted", parent=body, textColor=MUTED)
    label = ParagraphStyle("Label", parent=body, fontName="Helvetica-Bold", textColor=ACCENT)
    title = ParagraphStyle("Title", parent=body, fontName="Helvetica-Bold", fontSize=25, leading=30)
    heading = ParagraphStyle("Heading", parent=label, fontSize=13, leading=17, keepWithNext=True)
    status_styles = {
        status: ParagraphStyle(status, parent=label, textColor=color)
        for status, color in STATUS_COLORS.items()
    }

    points = "ponto" if run.review_count == 1 else "pontos"
    summary = ("Nenhum ponto para revisão" if run.review_count == 0
               else f"{run.review_count} {points} para revisão")
    story = [
        Paragraph(f"CYBERSHIELD SCANNER / VERIFICAÇÃO {run.id}", label),
        Spacer(1, 9),
        Paragraph(escape(run.service_name), title),
        Spacer(1, 6),
        Paragraph(escape(run.url), muted),
        Paragraph(escape(f"{display_date} ({zone})"), muted),
        Spacer(1, 17),
        Paragraph(escape(summary), heading),
        Paragraph(
            "Resultado das verificações de conectividade e configuração na URL cadastrada.", muted,
        ),
        Spacer(1, 20),
        Paragraph("Itens verificados", heading),
        Spacer(1, 6),
    ]
    rows = [[Paragraph(caption, label) for caption in ("Verificação", "Estado", "Observação")]]
    for check in run.checks:
        observation = escape(check.observation)
        if check.action:
            observation += f"<br/><b>Ação sugerida.</b> {escape(check.action)}"
        rows.append([
            Paragraph(escape(check.title), body),
            Paragraph(STATUS_LABELS[check.status], status_styles[check.status]),
            Paragraph(observation, body),
        ])
    table = Table(rows, colWidths=[130, 72, document.width - 214], repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), PALE),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, RULE),
    ]))
    story.append(table)
    document.build(story, onFirstPage=_decorate_page, onLaterPages=_decorate_page)
    buffer.seek(0)
    return buffer

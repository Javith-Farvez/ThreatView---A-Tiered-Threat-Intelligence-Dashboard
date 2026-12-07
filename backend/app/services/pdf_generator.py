import io
from typing import Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY


def generate_weekly_report_pdf(data: Dict[str, Any]) -> bytes:
    """
    Generates a professional ReportLab PDF for 'Weekly Threat Landscape'.
    Returns raw PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom Palette
    COLOR_PRIMARY = colors.HexColor("#0F172A")    # Slate 950
    COLOR_ACCENT = colors.HexColor("#0891B2")     # Cyan 600
    COLOR_BG_HEADER = colors.HexColor("#1E293B")  # Slate 800
    COLOR_TEXT_DARK = colors.HexColor("#334155")  # Slate 700
    COLOR_CRITICAL = colors.HexColor("#DC2626")   # Red 600
    COLOR_HIGH = colors.HexColor("#EA580C")       # Orange 600
    COLOR_LIGHT_BG = colors.HexColor("#F8FAFC")   # Slate 50
    COLOR_BORDER = colors.HexColor("#E2E8F0")     # Slate 200

    # Custom Paragraph Styles
    style_cover_title = ParagraphStyle(
        "CoverTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=26,
        textColor=colors.white,
        alignment=TA_LEFT
    )
    style_cover_sub = ParagraphStyle(
        "CoverSub",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#94A3B8"),
        alignment=TA_LEFT
    )
    style_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=COLOR_PRIMARY,
        spaceBefore=12,
        spaceAfter=6
    )
    style_body = ParagraphStyle(
        "BodyDark",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=13.5,
        textColor=COLOR_TEXT_DARK,
        alignment=TA_LEFT
    )
    style_exec_summary = ParagraphStyle(
        "ExecSummary",
        parent=styles["BodyText"],
        fontName="Helvetica-Oblique",
        fontSize=10,
        leading=15,
        textColor=colors.HexColor("#0F172A"),
        alignment=TA_JUSTIFY
    )
    style_table_cell = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=COLOR_TEXT_DARK
    )
    style_table_cell_bold = ParagraphStyle(
        "TableCellBold",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        textColor=COLOR_PRIMARY
    )
    style_table_header = ParagraphStyle(
        "TableHeader",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=12,
        textColor=colors.white
    )

    story = []

    # 1. COVER / TITLE BANNER
    cover_data = [
        [
            Paragraph("THREATVIEW &bull; CYBER THREAT INTELLIGENCE", style_cover_sub),
            Paragraph(f"Generated: {data.get('generated_at')}", ParagraphStyle("RightSub", parent=style_cover_sub, alignment=TA_RIGHT))
        ],
        [
            Paragraph(data.get("report_title", "Weekly Threat Landscape"), style_cover_title),
            Paragraph(f"Reporting Window:<br/><b>{data.get('reporting_period')}</b>", ParagraphStyle("RightSubBig", parent=style_cover_sub, alignment=TA_RIGHT, textColor=colors.HexColor("#CBD5E1")))
        ]
    ]
    cover_table = Table(cover_data, colWidths=[340, 200])
    cover_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), COLOR_PRIMARY),
        ('PADDING', (0, 0), (-1, -1), 12),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('BOTTOMPADDING', (0, 1), (-1, 1), 16),
    ]))
    story.append(cover_table)
    story.append(Spacer(1, 14))

    # 2. EXECUTIVE SUMMARY
    story.append(Paragraph("1. Executive Summary", style_heading))
    story.append(HRFlowable(width="100%", thickness=1.5, color=COLOR_ACCENT, spaceBefore=2, spaceAfter=8))
    
    exec_box_data = [[Paragraph(data.get("executive_summary", ""), style_exec_summary)]]
    exec_box_table = Table(exec_box_data, colWidths=[540])
    exec_box_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#ECFEFF")),
        ('BORDER', (0, 0), (-1, -1), 1, colors.HexColor("#A5F3FC")),
        ('PADDING', (0, 0), (-1, -1), 10),
    ]))
    story.append(exec_box_table)
    story.append(Spacer(1, 12))

    # 3. THREAT STATISTICS SUMMARY & 4. SEVERITY DISTRIBUTION
    story.append(Paragraph("2. Threat Statistics & Severity Distribution", style_heading))
    story.append(HRFlowable(width="100%", thickness=1, color=COLOR_BORDER, spaceBefore=2, spaceAfter=8))

    stat_summary_data = [
        [
            Paragraph("Total Monitored Threats", style_table_cell_bold),
            Paragraph("Reporting Window Threats", style_table_cell_bold),
            Paragraph("Critical Severity", style_table_cell_bold),
            Paragraph("High Severity", style_table_cell_bold),
        ],
        [
            Paragraph(f"<font size=14 color='#0F172A'><b>{data.get('total_threats')}</b></font>", style_table_cell),
            Paragraph(f"<font size=14 color='#0891B2'><b>{data.get('period_threats')}</b></font>", style_table_cell),
            Paragraph(f"<font size=14 color='#DC2626'><b>{data.get('critical_threats')}</b></font>", style_table_cell),
            Paragraph(f"<font size=14 color='#EA580C'><b>{data.get('high_threats')}</b></font>", style_table_cell),
        ]
    ]
    stat_table = Table(stat_summary_data, colWidths=[135, 135, 135, 135])
    stat_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), COLOR_LIGHT_BG),
        ('GRID', (0, 0), (-1, -1), 0.5, COLOR_BORDER),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('PADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(stat_table)
    story.append(Spacer(1, 10))

    # Severity breakdown table
    sev_dist = data.get("severity_distribution", {})
    tot = max(1, data.get("total_threats", 1))
    sev_table_data = [
        [Paragraph("Severity Level", style_table_header), Paragraph("Indicator Count", style_table_header), Paragraph("Percentage", style_table_header)],
        [Paragraph("<font color='#DC2626'><b>CRITICAL</b></font>", style_table_cell), Paragraph(str(sev_dist.get("CRITICAL", 0)), style_table_cell), Paragraph(f"{(sev_dist.get('CRITICAL', 0)/tot)*100:.1f}%", style_table_cell)],
        [Paragraph("<font color='#EA580C'><b>HIGH</b></font>", style_table_cell), Paragraph(str(sev_dist.get("HIGH", 0)), style_table_cell), Paragraph(f"{(sev_dist.get('HIGH', 0)/tot)*100:.1f}%", style_table_cell)],
        [Paragraph("<font color='#D97706'><b>MEDIUM</b></font>", style_table_cell), Paragraph(str(sev_dist.get("MEDIUM", 0)), style_table_cell), Paragraph(f"{(sev_dist.get('MEDIUM', 0)/tot)*100:.1f}%", style_table_cell)],
        [Paragraph("<font color='#16A34A'><b>LOW</b></font>", style_table_cell), Paragraph(str(sev_dist.get("LOW", 0)), style_table_cell), Paragraph(f"{(sev_dist.get('LOW', 0)/tot)*100:.1f}%", style_table_cell)],
    ]
    sev_table = Table(sev_table_data, colWidths=[180, 180, 180])
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), COLOR_BG_HEADER),
        ('GRID', (0, 0), (-1, -1), 0.5, COLOR_BORDER),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, COLOR_LIGHT_BG]),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 12))

    # 5. THREAT TRENDS & 6. COUNTRY DISTRIBUTION & 7. TOP THREAT TYPES
    story.append(Paragraph("3. Intelligence Analysis & Trends", style_heading))
    story.append(HRFlowable(width="100%", thickness=1, color=COLOR_BORDER, spaceBefore=2, spaceAfter=8))

    # Combined Table for Country & Threat Types
    country_list = data.get("country_distribution", [])
    types_list = data.get("top_threat_types", [])

    c_rows = [[Paragraph(c["country"], style_table_cell), Paragraph(str(c["count"]), style_table_cell)] for c in country_list[:5]]
    t_rows = [[Paragraph(t["threat_type"], style_table_cell), Paragraph(str(t["count"]), style_table_cell)] for t in types_list[:5]]

    # Ensure equal length
    max_len = max(len(c_rows), len(t_rows))
    while len(c_rows) < max_len:
        c_rows.append([Paragraph("-", style_table_cell), Paragraph("-", style_table_cell)])
    while len(t_rows) < max_len:
        t_rows.append([Paragraph("-", style_table_cell), Paragraph("-", style_table_cell)])

    analysis_data = [
        [
            Paragraph("Top Origin Countries", style_table_header),
            Paragraph("Count", style_table_header),
            Paragraph("Top Threat Types", style_table_header),
            Paragraph("Count", style_table_header),
        ]
    ]
    for i in range(max_len):
        analysis_data.append([c_rows[i][0], c_rows[i][1], t_rows[i][0], t_rows[i][1]])

    analysis_table = Table(analysis_data, colWidths=[180, 90, 180, 90])
    analysis_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), COLOR_BG_HEADER),
        ('GRID', (0, 0), (-1, -1), 0.5, COLOR_BORDER),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, COLOR_LIGHT_BG]),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(analysis_table)
    story.append(Spacer(1, 14))

    # 8. CRITICAL IOCS
    story.append(Paragraph("4. Critical IoC Indicators", style_heading))
    story.append(HRFlowable(width="100%", thickness=1, color=COLOR_BORDER, spaceBefore=2, spaceAfter=8))

    ioc_table_data = [
        [
            Paragraph("Indicator", style_table_header),
            Paragraph("Type", style_table_header),
            Paragraph("Threat Category", style_table_header),
            Paragraph("Risk Score", style_table_header),
            Paragraph("Country", style_table_header),
        ]
    ]
    for ioc in data.get("critical_iocs", [])[:8]:
        risk = ioc["risk_score"]
        score_color = "#DC2626" if risk >= 80 else "#EA580C"
        ioc_table_data.append([
            Paragraph(f"<b>{ioc['indicator']}</b>", style_table_cell),
            Paragraph(ioc["indicator_type"], style_table_cell),
            Paragraph(ioc["threat_type"], style_table_cell),
            Paragraph(f"<font color='{score_color}'><b>{risk}/100</b></font>", style_table_cell),
            Paragraph(ioc["country"], style_table_cell),
        ])

    ioc_table = Table(ioc_table_data, colWidths=[150, 75, 135, 80, 100])
    ioc_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), COLOR_PRIMARY),
        ('GRID', (0, 0), (-1, -1), 0.5, COLOR_BORDER),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, COLOR_LIGHT_BG]),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(ioc_table)
    story.append(Spacer(1, 14))

    # 9. SOURCE HEALTH & 10. RECOMMENDATIONS
    story.append(Paragraph("5. Active Feeds & Recommendations", style_heading))
    story.append(HRFlowable(width="100%", thickness=1, color=COLOR_BORDER, spaceBefore=2, spaceAfter=8))

    recs = data.get("recommendations", [])
    rec_text = "<br/>".join([f"&bull; {r}" for r in recs])
    
    rec_table_data = [
        [
            Paragraph("<b>Security Recommendations</b>", style_table_cell_bold),
        ],
        [
            Paragraph(rec_text, style_body),
        ]
    ]
    rec_table = Table(rec_table_data, colWidths=[540])
    rec_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), COLOR_LIGHT_BG),
        ('BACKGROUND', (0, 1), (-1, 1), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, COLOR_BORDER),
        ('PADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(rec_table)

    # Build Document
    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes

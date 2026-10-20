"""
EvidenceShield AI - PDF Report Generator
"""
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.models import ForensicReport

# ReportLab
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, PageBreak,
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    _REPORTLAB = True
except ImportError:
    _REPORTLAB = False


def generate_pdf_report(ev, record, config: dict) -> ForensicReport:
    """Generate a PDF forensic report and return an unsaved ForensicReport model."""
    reports_dir = Path(config.get("REPORTS_FOLDER", "reports"))
    reports_dir.mkdir(parents=True, exist_ok=True)

    report_id = str(uuid.uuid4())
    filename = f"EvidenceShield_Report_{report_id[:8]}.pdf"
    dest = reports_dir / filename

    if not _REPORTLAB:
        # Fallback: plain text
        _write_text_report(ev, record, str(dest.with_suffix(".txt")))
        filename = filename.replace(".pdf", ".txt")
        dest = dest.with_suffix(".txt")
    else:
        _write_pdf(ev, record, str(dest), report_id)

    return ForensicReport(
        id=report_id,
        evidence_file_id=ev.id,
        report_filename=filename,
        report_path=str(dest),
    )


# ─────────────────────────────────────────────────────────────────────────────
# PDF Generation
# ─────────────────────────────────────────────────────────────────────────────

def _write_pdf(ev, record, dest: str, report_id: str):
    doc = SimpleDocTemplate(
        dest,
        pagesize=A4,
        rightMargin=2*cm, leftMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm,
    )

    styles = getSampleStyleSheet()
    # Custom styles
    title_style = ParagraphStyle(
        "ESTtitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#0d47a1"),
        spaceAfter=6,
        alignment=TA_CENTER,
    )
    subtitle_style = ParagraphStyle(
        "ESTsubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#546e7a"),
        alignment=TA_CENTER,
        spaceAfter=20,
    )
    h1 = ParagraphStyle("ESTH1", parent=styles["Heading1"], fontSize=13,
                         textColor=colors.HexColor("#0d47a1"), spaceAfter=6, spaceBefore=14)
    h2 = ParagraphStyle("ESTH2", parent=styles["Heading2"], fontSize=11,
                         textColor=colors.HexColor("#1565c0"), spaceAfter=4, spaceBefore=10)
    body = ParagraphStyle("ESTbody", parent=styles["Normal"], fontSize=9, leading=14)
    small = ParagraphStyle("ESTsmall", parent=styles["Normal"], fontSize=8,
                            textColor=colors.HexColor("#546e7a"), leading=12)
    disclaimer_style = ParagraphStyle(
        "ESTdisclaimer", parent=styles["Normal"],
        fontSize=8, textColor=colors.HexColor("#b71c1c"),
        borderColor=colors.HexColor("#b71c1c"), borderWidth=1,
        borderPadding=8, leading=12,
        backColor=colors.HexColor("#ffebee"),
    )

    story = []

    # ── Header ────────────────────────────────────────────────────────────────
    story.append(Paragraph("EvidenceShield AI", title_style))
    story.append(Paragraph("Digital Evidence Forensics & Integrity Platform", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0d47a1")))
    story.append(Spacer(1, 0.3*cm))

    # ── Disclaimer ────────────────────────────────────────────────────────────
    story.append(Paragraph(
        "⚠ DISCLAIMER: Automated forensic analysis provides technical indicators, "
        "not a definitive legal conclusion. Findings require appropriate verification "
        "by a qualified examiner.",
        disclaimer_style,
    ))
    story.append(Spacer(1, 0.4*cm))

    # ── Report Metadata ───────────────────────────────────────────────────────
    story.append(Paragraph("Report Information", h1))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report_meta = [
        ["Report ID", report_id],
        ["Generated", now],
        ["Analyst System", "EvidenceShield AI v1.0"],
    ]
    story.append(_table(report_meta, col_widths=[4*cm, 13*cm]))
    story.append(Spacer(1, 0.3*cm))

    # ── Evidence Information ──────────────────────────────────────────────────
    story.append(Paragraph("Evidence File Information", h1))
    uploaded_str = ev.uploaded_at.strftime("%Y-%m-%d %H:%M:%S UTC") if ev.uploaded_at else "N/A"
    evidence_meta = [
        ["Original Filename", ev.original_filename],
        ["Media Type", ev.media_type.capitalize()],
        ["MIME Type", ev.mime_type or "N/A"],
        ["File Size", _human(ev.file_size)],
        ["SHA-256 Hash", ev.sha256_hash or "Not calculated"],
        ["Reference Hash", ev.reference_hash or "Not provided"],
        ["Hash Integrity", ev.hash_match or "NOT_VERIFIED"],
        ["Uploaded At", uploaded_str],
    ]
    story.append(_table(evidence_meta, col_widths=[4*cm, 13*cm]))
    story.append(Spacer(1, 0.3*cm))

    # ── Analysis Summary ──────────────────────────────────────────────────────
    story.append(Paragraph("Analysis Summary", h1))
    analyzed_str = record.analyzed_at.strftime("%Y-%m-%d %H:%M:%S UTC") if record.analyzed_at else "N/A"
    analysis_meta = [
        ["Analysis Status", record.status.capitalize()],
        ["Overall Severity", (record.overall_severity or "N/A").capitalize()],
        ["Analysis Date", analyzed_str],
        ["Summary", record.summary or "No summary available."],
    ]
    story.append(_table(analysis_meta, col_widths=[4*cm, 13*cm]))
    story.append(Spacer(1, 0.3*cm))

    # ── Metadata ─────────────────────────────────────────────────────────────
    if record.metadata_json:
        try:
            md = json.loads(record.metadata_json)
            story.append(Paragraph("Extracted Metadata", h1))
            md_rows = [[str(k), str(v)[:200]] for k, v in md.items()
                       if not isinstance(v, dict) and v is not None]
            if md_rows:
                story.append(_table(md_rows, col_widths=[5*cm, 12*cm]))
            story.append(Spacer(1, 0.3*cm))
        except Exception:
            pass

    # ── Findings ─────────────────────────────────────────────────────────────
    story.append(Paragraph("Forensic Findings", h1))
    findings = record.findings

    if not findings:
        story.append(Paragraph("No forensic findings recorded.", body))
    else:
        for i, f in enumerate(findings, 1):
            story.append(Paragraph(f"{i}. {f.title}", h2))
            rows = [
                ["Category", f.category],
                ["Severity", f.severity],
                ["Result Type", f.result_type.replace("_", " ").title()],
                ["Evidence", (f.evidence or "N/A")[:500]],
                ["Explanation", (f.explanation or "N/A")[:500]],
                ["Detection Method", f.detection_method or "N/A"],
                ["Limitations", (f.limitations or "N/A")[:300]],
            ]
            if f.region_or_timestamp:
                rows.insert(3, ["Region/Timestamp", f.region_or_timestamp])
            story.append(_table(rows, col_widths=[4*cm, 13*cm]))
            story.append(Spacer(1, 0.2*cm))

    # ── Footer ────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 0.5*cm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#90a4ae")))
    story.append(Paragraph(
        "This report was automatically generated by EvidenceShield AI. "
        "It represents technical analysis outputs only and must not be treated as a legal or expert forensic opinion. "
        "Findings should be reviewed by a qualified digital forensics examiner before use in any official capacity.",
        small,
    ))

    doc.build(story)


def _table(data: list, col_widths=None):
    style = TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e3f2fd")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#0d47a1")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b0bec5")),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("WORDWRAP", (0, 0), (-1, -1), True),
    ])
    t = Table(data, colWidths=col_widths, repeatRows=0)
    t.setStyle(style)
    return t


def _human(n: int) -> str:
    if n is None:
        return "N/A"
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ─────────────────────────────────────────────────────────────────────────────
# Plain-text Fallback
# ─────────────────────────────────────────────────────────────────────────────

def _write_text_report(ev, record, dest: str):
    lines = [
        "=" * 70,
        "EVIDENCESHIELD AI - FORENSIC REPORT",
        "Digital Evidence Forensics & Integrity Platform",
        "=" * 70,
        "",
        "DISCLAIMER: Automated forensic analysis provides technical indicators,",
        "not a definitive legal conclusion.",
        "",
        f"Original Filename : {ev.original_filename}",
        f"Media Type        : {ev.media_type}",
        f"File Size         : {_human(ev.file_size)}",
        f"SHA-256 Hash      : {ev.sha256_hash or 'N/A'}",
        f"Reference Hash    : {ev.reference_hash or 'Not provided'}",
        f"Hash Match        : {ev.hash_match or 'NOT_VERIFIED'}",
        "",
        f"Analysis Status   : {record.status}",
        f"Overall Severity  : {record.overall_severity or 'N/A'}",
        f"Summary           : {record.summary or 'N/A'}",
        "",
        "FINDINGS",
        "-" * 40,
    ]

    for i, f in enumerate(record.findings, 1):
        lines += [
            f"{i}. {f.title}",
            f"   Category  : {f.category}",
            f"   Severity  : {f.severity}",
            f"   Type      : {f.result_type}",
            f"   Evidence  : {f.evidence or 'N/A'}",
            f"   Method    : {f.detection_method or 'N/A'}",
            "",
        ]

    with open(dest, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

"""CSV/PDF report helpers. Reports contain only analyzed packet metadata."""
from __future__ import annotations

from io import BytesIO
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

from analyzer import protocol_statistics, top_ip_addresses

NAVY = colors.HexColor("#101B2D")
CYAN = colors.HexColor("#00B8D9")
PALE = colors.HexColor("#EAF4F8")
INK = colors.HexColor("#1D2939")
MUTED = colors.HexColor("#667085")


def packets_csv_bytes(packets: pd.DataFrame) -> bytes:
    return (packets if packets is not None else pd.DataFrame()).to_csv(index=False).encode("utf-8-sig")


def alerts_csv_bytes(alerts: pd.DataFrame) -> bytes:
    return (alerts if alerts is not None else pd.DataFrame()).to_csv(index=False).encode("utf-8-sig")


def _safe(value: Any, fallback: str = "Not available") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _escaped(value: Any, fallback: str = "Not available") -> str:
    return escape(_safe(value, fallback))


def _table(data: list[list[Any]], widths: list[float] | None = None, header: bool = True) -> Table:
    table = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    style = [
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 10),
        ("TEXTCOLOR", (0, 0), (-1, -1), INK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D8E1EA")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    if header:
        style.extend([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ])
    for row in range(1 if header else 0, len(data)):
        if row % 2 == 0:
            style.append(("BACKGROUND", (0, row), (-1, row), PALE))
    table.setStyle(TableStyle(style))
    return table


def generate_pdf_report(
    packets: pd.DataFrame,
    alerts: pd.DataFrame,
    capture_info: dict[str, Any] | None = None,
) -> bytes:
    """Create a multi-page PDF analysis report and return its bytes."""
    packets = packets if packets is not None else pd.DataFrame()
    alerts = alerts if alerts is not None else pd.DataFrame()
    info = capture_info or {}
    stats = protocol_statistics(packets)
    output = BytesIO()
    doc = SimpleDocTemplate(
        output, pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm,
        topMargin=17 * mm, bottomMargin=17 * mm,
        title="Network Packet Monitoring and Analysis Report",
        author="Network Packet Monitor",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, alignment=TA_LEFT, spaceAfter=3))
    styles.add(ParagraphStyle(name="Subtle", parent=styles["Normal"], fontSize=8, leading=11, textColor=MUTED))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=12, leading=15, textColor=NAVY, spaceBefore=12, spaceAfter=6))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=INK))
    styles.add(ParagraphStyle(name="AlertText", parent=styles["BodyText"], fontSize=7.4, leading=9.5, textColor=INK))

    story: list[Any] = []
    story.append(Paragraph("Network Packet Monitoring and Analysis System", styles["ReportTitle"]))
    story.append(Paragraph("Network activity and passive security indicator report", styles["Subtle"]))
    story.append(Spacer(1, 8))

    capture_duration = info.get("capture_duration_seconds")
    capture_duration_label = f"{capture_duration} seconds" if capture_duration is not None else "Not recorded for uploaded capture"
    capture_rows = [
        ["Capture detail", "Value"],
        ["File", _safe(info.get("file_name"))],
        ["Capture mode", _safe(info.get("capture_mode"))],
        ["Interface", _safe(info.get("interface"))],
        ["Analysis time", _safe(info.get("analysis_time"))],
        ["First / last packet", f"{_safe(info.get('first_packet_time'))} / {_safe(info.get('last_packet_time'))}"],
        ["Observed packet span", f"{info.get('duration_seconds', 0)} seconds"],
        ["Capture duration", capture_duration_label],
        ["Capture started / stopped", f"{_safe(info.get('capture_started_at'))} / {_safe(info.get('capture_stopped_at'))}"],
        ["File size", f"{int(info.get('file_size_bytes', 0)):,} bytes"],
        ["Skipped malformed frames", f"{int(info.get('skipped_malformed_packets', 0)):,}"],
    ]
    story.append(_table(capture_rows, [42 * mm, 130 * mm]))

    story.append(Paragraph("Packet statistics", styles["Section"]))
    stats_rows = [["Metric", "Count"], ["Total packets", f"{stats['total']:,}"], ["TCP", f"{stats['tcp']:,}"], ["UDP", f"{stats['udp']:,}"], ["ICMP / ICMPv6", f"{stats['icmp']:,}"], ["DNS packets (overlapping count)", f"{stats['dns']:,}"], ["Other base protocols", f"{stats['other']:,}"]]
    story.append(_table(stats_rows, [100 * mm, 72 * mm]))
    story.append(Paragraph("Note: DNS is an application-layer protocol. DNS packets are also included in their underlying TCP/UDP base-protocol counts.", styles["Subtle"]))

    story.append(Paragraph("Base-protocol distribution", styles["Section"]))
    base_distribution = [
        ("TCP", stats["tcp"]), ("UDP", stats["udp"]),
        ("ICMP / ICMPv6", stats["icmp"]), ("Other", stats["other"]),
    ]
    distribution_rows = [["Base protocol", "Packets", "Share of total"]]
    for protocol, count in base_distribution:
        share = (count / stats["total"] * 100) if stats["total"] else 0
        distribution_rows.append([protocol, f"{count:,}", f"{share:.1f}%"])
    story.append(_table(distribution_rows, [75 * mm, 40 * mm, 57 * mm]))

    story.append(Paragraph("Top source IP addresses", styles["Section"]))
    top_src = top_ip_addresses(packets, "src_ip", 8)
    src_rows = [["Source IP", "Packets"]] + ([[str(r.ip_address), str(int(r.packet_count))] for r in top_src.itertuples(index=False)] or [["No source IP data", "0"]])
    story.append(_table(src_rows, [130 * mm, 42 * mm]))

    story.append(Paragraph("Top destination IP addresses", styles["Section"]))
    top_dst = top_ip_addresses(packets, "dst_ip", 8)
    dst_rows = [["Destination IP", "Packets"]] + ([[str(r.ip_address), str(int(r.packet_count))] for r in top_dst.itertuples(index=False)] or [["No destination IP data", "0"]])
    story.append(_table(dst_rows, [130 * mm, 42 * mm]))

    story.append(Paragraph("Suspicious activity findings", styles["Section"]))
    if alerts.empty:
        story.append(Paragraph("No configured detection threshold was exceeded in the analyzed packet metadata. This does not prove that the network is free of threats.", styles["BodySmall"]))
    else:
        alert_rows = [["Severity / type", "Source -> destination", "Time", "Reason and evidence"]]
        for row in alerts.itertuples(index=False):
            description = f"<b>{_escaped(row.reason)}</b><br/><font color='#667085'>{_escaped(row.evidence)}</font>"
            alert_rows.append([
                Paragraph(f"<b>{_escaped(row.severity)}</b><br/>{_escaped(row.alert_type)}", styles["AlertText"]),
                Paragraph(f"{_escaped(row.source_ip)}<br/>to {_escaped(row.destination_ip)}", styles["AlertText"]),
                Paragraph(_escaped(row.timestamp).replace("T", "<br/>"), styles["AlertText"]),
                Paragraph(description, styles["AlertText"]),
            ])
        story.append(_table(alert_rows, [34 * mm, 42 * mm, 34 * mm, 62 * mm]))

    story.append(Paragraph("Overall activity summary", styles["Section"]))
    high_count = int((alerts["severity"] == "High").sum()) if not alerts.empty and "severity" in alerts else 0
    medium_count = int((alerts["severity"] == "Medium").sum()) if not alerts.empty and "severity" in alerts else 0
    low_count = int((alerts["severity"] == "Low").sum()) if not alerts.empty and "severity" in alerts else 0
    summary = (
        f"The analyzed capture contains {stats['total']:,} packets: {stats['tcp']:,} TCP, {stats['udp']:,} UDP, "
        f"{stats['icmp']:,} ICMP/ICMPv6 and {stats['dns']:,} DNS packets (DNS overlaps the transport counts). "
        f"The passive rules generated {len(alerts):,} possible-activity alert(s): {high_count} High, {medium_count} Medium and {low_count} Low. "
        "These indicators are heuristic observations, not proof of malicious activity. Review the supporting packet evidence and network context."
    )
    story.append(Paragraph(summary, styles["BodySmall"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Privacy note: this report contains decoded packet metadata only. Application payload contents are not intentionally collected by this project.", styles["Subtle"]))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#D8E1EA"))
        canvas.line(16 * mm, 12 * mm, A4[0] - 16 * mm, 12 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(16 * mm, 7.5 * mm, "Network Packet Monitor | Local analysis report")
        canvas.drawRightString(A4[0] - 16 * mm, 7.5 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()

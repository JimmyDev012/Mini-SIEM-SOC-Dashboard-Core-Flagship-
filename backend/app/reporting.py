from __future__ import annotations

from io import BytesIO

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def build_case_report(case, timeline: list, alert) -> bytes:
    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    y = 760

    def line(text: str):
        nonlocal y
        pdf.drawString(50, y, text[:120])
        y -= 18

    line(f"Mini SIEM Incident Report - {case.case_id}")
    y -= 8
    line("Executive Summary")
    line(f"Case Title: {case.title}")
    line(f"Assigned To: {case.assigned_to}")
    line(f"Status: {case.status.value}")
    line(f"Alert: {alert.alert_type} | Severity: {alert.severity} | Risk: {alert.risk_score}")
    line(f"MITRE: {alert.mitre_technique_id} ({alert.mitre_tactic})")
    y -= 8
    line("Timeline of Events")
    for entry in timeline[:8]:
        line(f"- {entry.timestamp.isoformat()} :: {entry.note}")

    y -= 8
    line("IOCs")
    line(str(alert.indicators))
    y -= 8
    line("Containment Actions")
    line(case.containment_actions or "N/A")
    line("Root Cause Analysis")
    line(case.root_cause or "N/A")
    line("Recommendations")
    line(case.recommendations or "N/A")
    line("Lessons Learned")
    line("Strengthen MFA and lockout controls for externally exposed services.")

    pdf.showPage()
    pdf.save()
    return buffer.getvalue()

"""Unified RedLoop Single-Page Application Console.

Integrates Dashboard (/), Workbench (/workbench), Chat (/chat), and Performance (/performance)
into a cohesive, high-end cybersecurity command center.
"""

from __future__ import annotations

import base64
from datetime import date, datetime, timezone
import hashlib
from html import escape
from io import BytesIO
import ipaddress
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from redloop.assessment.engine import AssessmentStore
from redloop.assessment.models import Severity
from redloop.assessment.reporting import ReportingEngine
from redloop.audit import AuditLogger
from redloop.chat import CHAT_SCRIPT_CSP_HASH, register_chat_routes
from redloop.dashboard import THEME_TOKENS_CSS, _SHARED_DASHBOARD_CSS, _MODULES, _details_text, _finding_breakdown, _finding_count, _is_module, _render_modules
from redloop.performance import TokenUsageStore
from redloop.reporting import AuditReader, MAX_DASHBOARD_ROWS, MAX_REPORT_ROWS
from redloop.scope import ScopeManager
from redloop.workbench import WORKBENCH_SCRIPT_CSP_HASH, register_workbench_routes



# ---------------------------------------------------------------------------
# DESIGN TOKENS & UNIFIED STATIC ASSETS (Cleanly separated from Python)
# ---------------------------------------------------------------------------
_STATIC_DIR = Path(__file__).resolve().parent / 'static'
UNIFIED_CSS = THEME_TOKENS_CSS + (_STATIC_DIR / 'redloop.css').read_text(encoding='utf-8')
UNIFIED_SCRIPT = (_STATIC_DIR / 'redloop.js').read_text(encoding='utf-8')

UNIFIED_SCRIPT_CSP_HASH = base64.b64encode(hashlib.sha256(UNIFIED_SCRIPT.encode("utf-8")).digest()).decode("ascii")


# ---------------------------------------------------------------------------
# SVG ICONS (NO EMOJIS - REAL VECTOR ART)
# ---------------------------------------------------------------------------
def _svg_icon(name: str) -> str:
    icons = {
        "overview": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>',
        "copilot": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M12 7v4M10 9h4"/></svg>',
        "chat": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>',
        "terminal": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
        "tools": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>',
        "workbench": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
        "investigations": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/><line x1="12" y1="11" x2="12" y2="17"/><line x1="9" y1="14" x2="15" y2="14"/></svg>',
        "tasks": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>',
        "evidence": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><path d="M11 8v6M8 11h6"/></svg>',
        "graph": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>',
        "osint": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1 4-10z"/></svg>',
        "assessments": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
        "findings": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
        "timeline": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
        "performance": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
        "system_health": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
        "system-health": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
        "settings": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
        "providers": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>',
        "network": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1 4-10z"/></svg>',
        "webapp": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
        "tls": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
        "dns": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/></svg>',
        "forensics": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>',
        "audit": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
        "scope": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
        "reports": '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><line x1="9" y1="15" x2="15" y2="15"/></svg>',
    }
    return icons.get(name, "")


# ---------------------------------------------------------------------------
# REPORT EXPORT BUILDERS (PDF & PPTX - STAGE 5)
# ---------------------------------------------------------------------------
def generate_pdf_report(target: str, findings: list[dict[str, Any]], audit_entries: list[dict[str, Any]]) -> bytes:
    """Generate professional PDF security assessment report using reportlab."""
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=colors.HexColor('#0d1322')
    )
    h2_style = ParagraphStyle(
        'H2Style',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor('#243044'),
        spaceBefore=14,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        'BodyStyle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#333333')
    )

    story = []
    story.append(Paragraph("RedLoop Security Assessment Report", title_style))
    story.append(Paragraph(f"<b>Target:</b> {escape(target)} | <b>Date:</b> {date.today().isoformat()} | <b>Classification:</b> Confidential", body_style))
    story.append(Spacer(1, 14))

    # Findings Tier Summary
    story.append(Paragraph("1. Vulnerability Findings & Risk Summary", h2_style))
    if not findings:
        story.append(Paragraph("No findings in this category. All evaluated endpoints appear secure.", body_style))
    else:
        table_data = [["Severity", "Title", "Asset", "Risk Score"]]
        for f in findings[:20]:
            table_data.append([
                str(f.get("severity", "INFO")),
                str(f.get("title", "Finding")),
                str(f.get("asset", target)),
                str(f.get("risk_score", "0.0")),
            ])
        t = Table(table_data, colWidths=[80, 240, 140, 60])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a2332')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cccccc')),
        ]))
        story.append(t)

    story.append(Spacer(1, 14))
    story.append(Paragraph("2. Cryptographic Audit Log Summary", h2_style))
    story.append(Paragraph(f"Total audit ledger records inspected: {len(audit_entries)}", body_style))

    doc.build(story)
    return buffer.getvalue()


def generate_pptx_report(target: str, findings: list[dict[str, Any]], scope_window: str = "Authorized") -> bytes:
    """Generate executive summary presentation deck using python-pptx."""
    from pptx import Presentation
    from pptx.util import Inches, Pt
    from pptx.dml.color import RGBColor

    prs = Presentation()

    # Slide 1: Title Slide
    slide_layout = prs.slide_layouts[0]
    slide = prs.slides.add_slide(slide_layout)
    title = slide.shapes.title
    subtitle = slide.placeholders[1]
    title.text = "RedLoop Security Assessment"
    subtitle.text = f"Target: {target}\nScope Window: {scope_window}\nScan Date: {date.today().isoformat()}"

    # Slide 2: Severity Tiers
    slide_layout = prs.slide_layouts[1]
    slide = prs.slides.add_slide(slide_layout)
    slide.shapes.title.text = "Findings by Severity Tier"
    tf = slide.placeholders[1].text_frame
    tf.text = "Executive Severity Breakdown:"
    tiers = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in tiers:
            tiers[sev] += 1
    for sev, count in tiers.items():
        p = tf.add_paragraph()
        p.text = f"• {sev}: {count} finding(s)"

    # Slide 3: Vulnerability Distribution
    slide_layout = prs.slide_layouts[1]
    slide = prs.slides.add_slide(slide_layout)
    slide.shapes.title.text = "Vulnerability Distribution"
    tf = slide.placeholders[1].text_frame
    if not findings:
        tf.text = "No findings in this category"
    else:
        tf.text = f"Total evaluated security findings: {len(findings)}"
        for f in findings[:5]:
            p = tf.add_paragraph()
            p.text = f"• [{f.get('severity')}] {f.get('title')} ({f.get('asset')})"

    # Slide 4: Remediation Recommendations
    slide_layout = prs.slide_layouts[1]
    slide = prs.slides.add_slide(slide_layout)
    slide.shapes.title.text = "Remediation Recommendations"
    tf = slide.placeholders[1].text_frame
    remediations = [f.get("remediation") for f in findings if f.get("remediation")]
    if not remediations:
        tf.text = "No findings in this category — all evaluated systems meet baseline security criteria."
    else:
        tf.text = "Prioritized Action Items:"
        for r in remediations[:4]:
            p = tf.add_paragraph()
            p.text = f"• {r}"

    out = BytesIO()
    prs.save(out)
    return out.getvalue()


def is_loopback_host(host: str | None) -> bool:
    """Return True if the specified host is strictly a loopback address."""
    if not host:
        return False
    h = host.strip().lower()
    if h in ("127.0.0.1", "localhost", "::1", "testserver"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def validate_server_host(host: str | None) -> None:
    """Enforce loopback-only server binding unless REDLOOP_ALLOW_REMOTE=1 and operator token is enabled."""
    if not host or is_loopback_host(host):
        return
    allow_remote = os.environ.get("REDLOOP_ALLOW_REMOTE") == "1"
    from redloop.assessment.soar_engine import is_operator_token_enabled
    token_enabled = is_operator_token_enabled()
    if not (allow_remote and token_enabled):
        raise RuntimeError(
            f"Refusing to bind on non-loopback host '{host}'. Server is loopback-only (127.0.0.1). "
            f"Remote binding requires env REDLOOP_ALLOW_REMOTE=1 AND operator token enabled "
            f"(REDLOOP_ALLOW_REMOTE={'1' if allow_remote else '0'}, operator_token_enabled={token_enabled})."
        )


# ---------------------------------------------------------------------------
# UNIFIED APPLICATION FACTORY
# ---------------------------------------------------------------------------
def create_unified_app(
    db_path: str,
    scope_manager: ScopeManager | None = None,
    bind_host: str = "127.0.0.1",
) -> FastAPI:
    """Build unified single-page application with all surfaces bound to real APIs."""
    validate_server_host(bind_host)
    from redloop.dashboard import create_app
    return create_app(db_path, scope_manager=scope_manager, bind_host=bind_host)


def get_app() -> FastAPI:
    """Zero-argument factory for ASGI servers like Uvicorn."""
    import sys
    for i, arg in enumerate(sys.argv):
        if arg == "--host" and i + 1 < len(sys.argv):
            validate_server_host(sys.argv[i + 1])
        elif arg.startswith("--host="):
            validate_server_host(arg.split("=", 1)[1])

    from redloop.config import settings
    scope_mgr = None
    try:
        secret = getattr(settings, "scope_secret", None) or None
        scope_file = getattr(settings, "scope_file", None)
        if scope_file and Path(scope_file).exists():
            scope_mgr = ScopeManager(scope_file, secret)
    except Exception:
        scope_mgr = None
    return create_unified_app(str(settings.audit_db), scope_manager=scope_mgr)

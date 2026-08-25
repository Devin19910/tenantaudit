"""PDF export — the format security/compliance reports actually get shared in.
Reuses the same HTML template as html_report.py, rendered to PDF via WeasyPrint."""
from __future__ import annotations

from pathlib import Path

from tenantaudit.models import AuditReport
from tenantaudit.report.html_report import render_html_report


def write_pdf_report(report: AuditReport, path: str | Path) -> Path:
    from weasyprint import HTML  # imported lazily — optional dependency, see pyproject extras

    path = Path(path)
    html = render_html_report(report)
    HTML(string=html).write_pdf(str(path))
    return path

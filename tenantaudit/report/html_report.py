"""Renders an AuditReport into a standalone HTML file."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from tenantaudit.models import AuditReport

_GRADE_COLORS = {
    "A": "#1a6b2e", "B": "#5a8a1a", "C": "#8a6d00", "D": "#a55a00", "F": "#a11",
}

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_html_report(report: AuditReport) -> str:
    env = Environment(loader=FileSystemLoader(_TEMPLATE_DIR))
    template = env.get_template("report.html.j2")
    check_count = len({f.check for f in report.findings}) or 4
    return template.render(
        report=report,
        grade_color=_GRADE_COLORS.get(report.grade, "#444"),
        check_count=check_count,
    )


def write_html_report(report: AuditReport, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(render_html_report(report))
    return path

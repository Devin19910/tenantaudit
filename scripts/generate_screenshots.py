"""Regenerates the terminal screenshot and sample HTML report used in the README.

Run after any output-affecting change:

    python scripts/generate_screenshots.py
"""
from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.report.html_report import write_html_report
from tenantaudit.scoring import run_audit

DOCS_DIR = Path(__file__).parent.parent / "docs"
SCREENSHOT_DIR = DOCS_DIR / "screenshots"
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)


def screenshot_cli_scan() -> None:
    console = Console(record=True, width=104)
    console.print("[bold]$[/bold] tenantaudit scan", style="bright_black")
    console.print()

    report = run_audit(DemoTenantSource(), tenant_label="demo.local (synthetic)")
    console.print(f"[bold]Grade: {report.grade}[/bold]  (risk score {report.score})\n")

    table = Table(title="Findings")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Remediation")
    for f in report.findings:
        color = {"critical": "red", "high": "red", "medium": "yellow", "low": "green"}.get(f.severity.value, "white")
        table.add_row(f"[{color}]{f.severity.value}[/{color}]", f.title, f.remediation)
    console.print(table)

    console.save_svg(str(SCREENSHOT_DIR / "cli-scan.svg"), title="tenantaudit")


def write_sample_report() -> None:
    report = run_audit(DemoTenantSource(), tenant_label="demo.local (synthetic)")
    write_html_report(report, DOCS_DIR / "sample-report.html")


if __name__ == "__main__":
    screenshot_cli_scan()
    write_sample_report()
    print(f"Wrote screenshot + sample report to {DOCS_DIR}")

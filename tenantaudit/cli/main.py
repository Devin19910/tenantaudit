"""CLI entrypoint. Defaults to the demo tenant so `tenantaudit scan` works
immediately after install, with zero configuration."""
from __future__ import annotations

import os

import typer
from rich.console import Console
from rich.table import Table

from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.report.html_report import write_html_report
from tenantaudit.scoring import run_audit


def _write_pdf(report, path):
    from tenantaudit.report.pdf_report import write_pdf_report
    return write_pdf_report(report, path)

app = typer.Typer(help="TenantAudit — zero-trust security posture scanner for Microsoft 365.")
console = Console()


def _get_source():
    if os.environ.get("TENANTAUDIT_TENANT_ID"):
        raise typer.Exit("Real-tenant wiring is intentionally left as an exercise — see docs/architecture.md")
    return DemoTenantSource()


@app.command()
def scan(html: str | None = None, pdf: str | None = None) -> None:
    """Run every check and print a summary. Pass --html to also write a full report."""
    source = _get_source()
    report = run_audit(source, tenant_label="demo.local (synthetic)")

    console.print(f"\n[bold]Grade: {report.grade}[/bold]  (risk score {report.score})\n")

    table = Table(title="Findings")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Remediation")
    for f in report.findings:
        color = {"critical": "red", "high": "red", "medium": "yellow", "low": "green"}.get(f.severity.value, "white")
        table.add_row(f"[{color}]{f.severity.value}[/{color}]", f.title, f.remediation)
    console.print(table)

    if html:
        path = write_html_report(report, html)
        console.print(f"\n[dim]HTML report written to {path}[/dim]")

    if pdf:
        path = _write_pdf(report, pdf)
        console.print(f"[dim]PDF report written to {path}[/dim]")


if __name__ == "__main__":
    app()

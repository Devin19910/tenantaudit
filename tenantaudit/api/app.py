"""FastAPI app exposing the audit as JSON and HTML, for the docker-compose demo."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.report.html_report import render_html_report
from tenantaudit.scoring import run_audit

app = FastAPI(title="TenantAudit (demo mode)")


@app.get("/")
def root():
    return {"service": "tenantaudit", "mode": "demo", "endpoints": ["/audit", "/audit/report"]}


@app.get("/audit")
def audit_json():
    report = run_audit(DemoTenantSource(), tenant_label="demo.local (synthetic)")
    return {
        "grade": report.grade,
        "score": report.score,
        "findings": [
            {"check": f.check, "severity": f.severity.value, "title": f.title,
             "detail": f.detail, "remediation": f.remediation}
            for f in report.findings
        ],
    }


@app.get("/audit/report", response_class=HTMLResponse)
def audit_report():
    report = run_audit(DemoTenantSource(), tenant_label="demo.local (synthetic)")
    return render_html_report(report)

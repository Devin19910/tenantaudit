"""Aggregates findings from every check into a single report with a letter grade.

The grade exists because "here's 11 findings, good luck" is not a deliverable —
a CISO wants to know "are we OK" in the first five seconds, then the detail.
"""
from __future__ import annotations

from tenantaudit.checks.email_auth import check_email_auth
from tenantaudit.checks.overprivileged_apps import check_overprivileged_apps
from tenantaudit.checks.sso_inventory import check_sso_inventory
from tenantaudit.checks.stale_accounts import check_stale_accounts
from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import SEVERITY_WEIGHT, AuditReport, Finding

ALL_CHECKS = [check_email_auth, check_sso_inventory, check_overprivileged_apps, check_stale_accounts]


def _grade_for_score(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 10:
        return "B"
    if score <= 25:
        return "C"
    if score <= 45:
        return "D"
    return "F"


def run_audit(source: TenantSource, tenant_label: str = "tenant") -> AuditReport:
    findings: list[Finding] = []
    for check_fn in ALL_CHECKS:
        findings.extend(check_fn(source))

    score = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return AuditReport(
        tenant_label=tenant_label,
        findings=sorted(findings, key=lambda f: list(SEVERITY_WEIGHT).index(f.severity), reverse=True),
        grade=_grade_for_score(score),
        score=score,
    )

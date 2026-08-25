"""Flags SaaS apps in active use (they've been granted real permission scopes)
that have no real SSO configured — the shadow-IT gap: an app nobody set up
properly, sitting outside the org's identity provider entirely.
"""
from __future__ import annotations

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import Finding, Severity


def check_sso_inventory(source: TenantSource) -> list[Finding]:
    findings: list[Finding] = []

    for app in source.list_saas_apps():
        if app.granted_scopes and not app.sso_enabled:
            findings.append(Finding(
                check="sso_inventory", severity=Severity.MEDIUM,
                title=f"'{app.name}' is in active use with no SSO configured",
                detail=f"Granted scopes: {', '.join(app.granted_scopes)}",
                remediation=f"Confirm whether '{app.name}' supports SAML/OIDC SSO and configure it, or confirm with the app owner whether this tool is still needed.",
            ))

    return findings

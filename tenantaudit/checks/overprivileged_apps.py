"""Flags apps holding broad write/delete scopes — the kind of permission that,
if the app is ever compromised or misconfigured, has tenant-wide blast radius.
"""
from __future__ import annotations

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import Finding, Severity

# Same category of scope IdentityOps treats as high-risk for consent review —
# kept as an independent copy here on purpose: these are two standalone tools,
# not a shared library, and each should be readable without the other.
HIGH_RISK_SCOPES: set[str] = {
    "Mail.ReadWrite", "Mail.ReadWrite.Shared", "Mail.Send", "Mail.Send.Shared",
    "MailboxSettings.ReadWrite",
    "Directory.ReadWrite.All", "User.ReadWrite.All",
    "Files.ReadWrite.All", "Sites.FullControl.All",
}


def check_overprivileged_apps(source: TenantSource) -> list[Finding]:
    findings: list[Finding] = []

    for app in source.list_saas_apps():
        flagged = [s for s in app.granted_scopes if s in HIGH_RISK_SCOPES]
        if flagged:
            findings.append(Finding(
                check="overprivileged_apps", severity=Severity.CRITICAL,
                title=f"'{app.name}' holds broad write/delete permissions",
                detail=f"Flagged scopes: {', '.join(flagged)}",
                remediation=f"Confirm with the vendor why '{app.name}' needs these scopes. If it only needs read access, request the app owner narrow the permission request.",
            ))

    return findings

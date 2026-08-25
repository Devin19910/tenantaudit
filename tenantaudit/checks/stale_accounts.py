"""Flags disabled/departed accounts that still hold an active role or resource
permission — the directory-account counterpart to IdentityOps' orphaned mailbox
scanner, for orgs that haven't deployed that yet."""
from __future__ import annotations

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import Finding, Severity


def check_stale_accounts(source: TenantSource) -> list[Finding]:
    findings: list[Finding] = []

    for account in source.list_accounts():
        if not account.enabled and account.has_active_role_or_permission:
            findings.append(Finding(
                check="stale_accounts", severity=Severity.HIGH,
                title=f"Disabled account '{account.upn}' still holds an active permission",
                detail=f"{account.display_name} is disabled but still shows an active role/resource assignment.",
                remediation="Run a full access review for this account — group-based offboarding often misses direct resource permissions. See IdentityOps' orphaned-access scanner for an automated fix to this exact gap.",
            ))

    return findings

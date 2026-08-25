"""SPF/DKIM/DMARC posture check.

Modeled directly on a real finding: an org's SPF was set to softfail (~all)
and DMARC to monitor-only (p=none), which meant spoofed mail that failed every
authentication check still landed in inboxes, because nothing was configured
to actually act on the failure.
"""
from __future__ import annotations

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import Finding, Severity


def check_email_auth(source: TenantSource) -> list[Finding]:
    posture = source.get_email_auth_posture()
    findings: list[Finding] = []

    if not posture.spf_record:
        findings.append(Finding(
            check="email_auth", severity=Severity.HIGH,
            title="No SPF record found",
            detail=f"{posture.domain} has no SPF TXT record at all.",
            remediation="Publish an SPF record listing every legitimate sender for this domain, ending in ~all or -all.",
        ))
    elif posture.spf_record.strip().endswith("~all"):
        findings.append(Finding(
            check="email_auth", severity=Severity.MEDIUM,
            title="SPF set to softfail (~all), not hardfail (-all)",
            detail=f"Current record: {posture.spf_record}",
            remediation="Once all legitimate senders are confirmed in the record, change ~all to -all so unauthorized senders are rejected rather than just flagged.",
        ))

    if not posture.dmarc_record:
        findings.append(Finding(
            check="email_auth", severity=Severity.HIGH,
            title="No DMARC record found",
            detail=f"_dmarc.{posture.domain} has no TXT record.",
            remediation="Publish a DMARC record starting at p=none to monitor, then move to p=quarantine or p=reject.",
        ))
    elif "p=none" in (posture.dmarc_record or ""):
        findings.append(Finding(
            check="email_auth", severity=Severity.HIGH,
            title="DMARC policy is monitor-only (p=none)",
            detail=f"Current record: {posture.dmarc_record}",
            remediation="Review DMARC aggregate reports to confirm all legitimate senders pass, then move the policy to p=quarantine and eventually p=reject. Monitor-only means spoofed mail that fails every check still gets delivered.",
        ))

    return findings

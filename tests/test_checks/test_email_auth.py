from tenantaudit.checks.email_auth import check_email_auth
from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.models import Severity


def test_demo_tenant_flags_softfail_spf_and_monitor_only_dmarc():
    findings = check_email_auth(DemoTenantSource())
    titles = {f.title for f in findings}

    assert "SPF set to softfail (~all), not hardfail (-all)" in titles
    assert "DMARC policy is monitor-only (p=none)" in titles
    assert all(f.severity in (Severity.MEDIUM, Severity.HIGH) for f in findings)


def test_missing_records_are_flagged_high():
    from tenantaudit.connectors.base import TenantSource
    from tenantaudit.models import EmailAuthPosture

    class NoRecordsSource(TenantSource):
        def list_saas_apps(self): return []
        def list_accounts(self): return []
        def get_email_auth_posture(self): return EmailAuthPosture("nodns.local", None, None)

    findings = check_email_auth(NoRecordsSource())
    assert len(findings) == 2
    assert all(f.severity == Severity.HIGH for f in findings)

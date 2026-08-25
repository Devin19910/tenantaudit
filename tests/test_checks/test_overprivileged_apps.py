from tenantaudit.checks.overprivileged_apps import check_overprivileged_apps
from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.models import Severity


def test_flags_mail_readwrite_app():
    findings = check_overprivileged_apps(DemoTenantSource())
    assert len(findings) == 1
    assert "Mail Insights Connector" in findings[0].title
    assert findings[0].severity == Severity.CRITICAL


def test_safe_apps_not_flagged():
    findings = check_overprivileged_apps(DemoTenantSource())
    flagged_names = {f.title for f in findings}
    assert not any("Salesforce" in t for t in flagged_names)
    assert not any("Notion" in t for t in flagged_names)

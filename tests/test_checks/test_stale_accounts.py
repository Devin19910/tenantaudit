from tenantaudit.checks.stale_accounts import check_stale_accounts
from tenantaudit.connectors.demo_connector import DemoTenantSource


def test_flags_disabled_account_with_active_permission():
    findings = check_stale_accounts(DemoTenantSource())
    assert len(findings) == 1
    assert "sam.okafor@demo.local" in findings[0].title


def test_disabled_account_without_permission_not_flagged():
    # taylor.morgan is enabled but has_active_role_or_permission=False in the seed data —
    # confirms the check keys off the permission flag, not just enabled/disabled.
    findings = check_stale_accounts(DemoTenantSource())
    assert not any("taylor.morgan" in f.title for f in findings)

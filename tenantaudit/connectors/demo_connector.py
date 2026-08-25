"""Synthetic demo tenant — lets anyone run a full audit with zero real credentials.

Plants four realistic findings on purpose, each modeled on a real incident class:
  1. SPF configured as softfail (~all) instead of hardfail — lets spoofed mail through.
  2. DMARC set to monitor-only (p=none) — the policy exists but enforces nothing.
  3. An OAuth app holding Mail.ReadWrite — full read/write on every mailbox, no user needed.
  4. A disabled/departed account that still holds an active role or resource permission.
"""
from __future__ import annotations

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import DirectoryAccount, EmailAuthPosture, SaaSApp


class DemoTenantSource(TenantSource):
    def list_saas_apps(self) -> list[SaaSApp]:
        return [
            SaaSApp(name="Salesforce", sso_enabled=True, sso_type="saml", granted_scopes=["openid", "profile"]),
            SaaSApp(name="Notion", sso_enabled=True, sso_type="saml", granted_scopes=["openid", "profile"]),
            SaaSApp(name="Security Awareness Trainer", sso_enabled=True, sso_type="saml", granted_scopes=["openid"]),
            # Shadow IT: in active use (has granted scopes) but no real SSO configured.
            SaaSApp(name="QuickInvoice", sso_enabled=False, sso_type=None, granted_scopes=["User.Read"]),
            # Overprivileged: holds broad write access with no signed-in user required.
            SaaSApp(
                name="Mail Insights Connector", sso_enabled=False, sso_type=None,
                granted_scopes=["Mail.ReadWrite", "User.Read"],
            ),
        ]

    def list_accounts(self) -> list[DirectoryAccount]:
        return [
            DirectoryAccount("alex.rivera@demo.local", "Alex Rivera", enabled=True, has_active_role_or_permission=True),
            DirectoryAccount("jamie.chen@demo.local", "Jamie Chen", enabled=True, has_active_role_or_permission=True),
            # Planted finding: disabled, but still holds an active permission somewhere.
            DirectoryAccount(
                "sam.okafor@demo.local", "Sam Okafor", enabled=False, has_active_role_or_permission=True,
            ),
            DirectoryAccount("taylor.morgan@demo.local", "Taylor Morgan", enabled=True, has_active_role_or_permission=False),
        ]

    def get_email_auth_posture(self) -> EmailAuthPosture:
        return EmailAuthPosture(
            domain="demo.local",
            spf_record="v=spf1 include:_spf.example.com ~all",
            dmarc_record="v=DMARC1; p=none; rua=mailto:dmarc@demo.local",
        )

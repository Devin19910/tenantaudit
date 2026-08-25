"""Microsoft Graph connector for a real tenant — app-only client-credentials auth.

Requires: Application.Read.All, User.Read.All (application permissions, admin-consented).
Set via IDENTITYOPS-style environment variables: TENANTAUDIT_TENANT_ID,
TENANTAUDIT_CLIENT_ID, TENANTAUDIT_CLIENT_SECRET. Never hardcode these.
"""
from __future__ import annotations

import os

import httpx

from tenantaudit.connectors.base import TenantSource
from tenantaudit.models import DirectoryAccount, EmailAuthPosture, SaaSApp

GRAPH_BASE = "https://graph.microsoft.com/v1.0"


class GraphConnector(TenantSource):
    def __init__(self) -> None:
        self.tenant_id = os.environ["TENANTAUDIT_TENANT_ID"]
        self.client_id = os.environ["TENANTAUDIT_CLIENT_ID"]
        self.client_secret = os.environ["TENANTAUDIT_CLIENT_SECRET"]
        self.domain = os.environ.get("TENANTAUDIT_DOMAIN", "")
        self._token: str | None = None

    def _get_token(self) -> str:
        if self._token:
            return self._token
        resp = httpx.post(
            f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
            timeout=15,
        )
        resp.raise_for_status()
        self._token = resp.json()["access_token"]
        return self._token

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._get_token()}"}

    def list_saas_apps(self) -> list[SaaSApp]:
        resp = httpx.get(
            f"{GRAPH_BASE}/servicePrincipals",
            headers=self._headers(),
            params={"$select": "displayName,preferredSingleSignOnMode", "$top": "999"},
            timeout=30,
        )
        resp.raise_for_status()
        apps = []
        for sp in resp.json().get("value", []):
            mode = sp.get("preferredSingleSignOnMode")
            apps.append(SaaSApp(
                name=sp["displayName"],
                sso_enabled=mode is not None,
                sso_type=mode,
                granted_scopes=[],  # see docs/architecture.md re: pulling real oauth2PermissionGrants
            ))
        return apps

    def list_accounts(self) -> list[DirectoryAccount]:
        resp = httpx.get(
            f"{GRAPH_BASE}/users",
            headers=self._headers(),
            params={"$select": "userPrincipalName,displayName,accountEnabled", "$top": "999"},
            timeout=30,
        )
        resp.raise_for_status()
        return [
            DirectoryAccount(
                upn=u["userPrincipalName"], display_name=u["displayName"],
                enabled=u["accountEnabled"], has_active_role_or_permission=False,
            )
            for u in resp.json().get("value", [])
        ]

    def get_email_auth_posture(self) -> EmailAuthPosture:
        spf = _find_txt_record(self.domain, prefix="v=spf1")
        dmarc = _find_txt_record(f"_dmarc.{self.domain}", prefix="v=DMARC1")
        return EmailAuthPosture(domain=self.domain, spf_record=spf, dmarc_record=dmarc)


def _find_txt_record(name: str, prefix: str) -> str | None:
    """Plain DNS TXT lookup — SPF/DMARC records are public by design, no auth needed."""
    try:
        import dns.resolver  # optional dependency, see pyproject extras
        for rdata in dns.resolver.resolve(name, "TXT"):
            text = b"".join(rdata.strings).decode() if hasattr(rdata, "strings") else str(rdata).strip('"')
            if text.startswith(prefix):
                return text
    except Exception:
        pass
    return None

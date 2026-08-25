"""Connector interface — same design principle as IdentityOps: checks/ and
scoring.py depend only on this abstraction, never on a concrete backend."""
from __future__ import annotations

from abc import ABC, abstractmethod

from tenantaudit.models import DirectoryAccount, EmailAuthPosture, SaaSApp


class TenantSource(ABC):
    @abstractmethod
    def list_saas_apps(self) -> list[SaaSApp]: ...

    @abstractmethod
    def list_accounts(self) -> list[DirectoryAccount]: ...

    @abstractmethod
    def get_email_auth_posture(self) -> EmailAuthPosture: ...

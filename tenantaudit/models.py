"""Core data models shared across connectors, checks, and scoring."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Rough point cost per severity, used to compute the overall letter grade.
SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 2,
    Severity.MEDIUM: 5,
    Severity.HIGH: 12,
    Severity.CRITICAL: 25,
}


@dataclass
class Finding:
    check: str
    severity: Severity
    title: str
    detail: str
    remediation: str


@dataclass
class SaaSApp:
    name: str
    sso_enabled: bool
    sso_type: str | None  # "saml", "oidc", or None
    granted_scopes: list[str] = field(default_factory=list)


@dataclass
class DirectoryAccount:
    upn: str
    display_name: str
    enabled: bool
    has_active_role_or_permission: bool


@dataclass
class EmailAuthPosture:
    domain: str
    spf_record: str | None
    dmarc_record: str | None


@dataclass
class AuditReport:
    tenant_label: str
    findings: list[Finding]
    grade: str
    score: int

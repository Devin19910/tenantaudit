from tenantaudit.connectors.demo_connector import DemoTenantSource
from tenantaudit.models import Finding, Severity
from tenantaudit.scoring import run_audit, _grade_for_score


def test_demo_tenant_produces_findings_and_a_grade_below_a():
    report = run_audit(DemoTenantSource(), tenant_label="test")
    assert len(report.findings) > 0
    assert report.grade != "A"
    assert report.score > 0


def test_findings_sorted_most_severe_first():
    report = run_audit(DemoTenantSource(), tenant_label="test")
    severities = [f.severity for f in report.findings]
    # CRITICAL (Mail.ReadWrite) must be first, given the demo data plants exactly one.
    assert severities[0] == Severity.CRITICAL


def test_grade_boundaries():
    assert _grade_for_score(0) == "A"
    assert _grade_for_score(10) == "B"
    assert _grade_for_score(25) == "C"
    assert _grade_for_score(45) == "D"
    assert _grade_for_score(46) == "F"

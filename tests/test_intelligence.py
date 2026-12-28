from intelligence.dedup import deduplicate
from intelligence.risk import prioritize, score
from scanner.adapters.gitleaks import GitleaksAdapter
from scanner.adapters.pip_audit import PipAuditAdapter
from scanner.adapters.trivy import TrivyAdapter
from scanner.models import Category, Finding, Severity

from conftest import gitleaks_item, pip_audit_payload, trivy_payload


def all_findings(context):
    return (GitleaksAdapter().parse([gitleaks_item()], context).findings
            + PipAuditAdapter().parse(pip_audit_payload(), context).findings
            + TrivyAdapter().parse(trivy_payload(), context).findings)


def test_cross_tool_duplicates_are_merged(context):
    merged = deduplicate(all_findings(context))
    assert len(merged) == 3
    dependency = next(f for f in merged if f.category is Category.DEPENDENCY)
    assert dependency.detected_by == ["pip-audit", "trivy"]
    assert dependency.severity is Severity.HIGH  # the only tool that rated it
    secret = next(f for f in merged if f.category is Category.SECRET)
    assert secret.detected_by == ["gitleaks", "trivy"] and secret.alias_fingerprints


def test_dependency_fingerprint_is_the_same_across_tools(context):
    pip = PipAuditAdapter().parse(pip_audit_payload(), context).findings[0]
    trivy = TrivyAdapter().parse(trivy_payload(), context).findings[0]
    assert pip.fingerprint == trivy.fingerprint


def test_different_packages_are_not_merged():
    findings = [Finding(title=name, tool="trivy", category=Category.DEPENDENCY, vulnerability_id="CVE-1",
                        affected_package=name, ecosystem="pypi", fingerprint=name) for name in ("a", "b")]
    assert len(deduplicate(findings)) == 2


def test_risk_score_is_explained_and_bounded():
    finding = score(Finding(title="s", tool="trivy", category=Category.SECRET, severity=Severity.CRITICAL,
                            detected_by=["gitleaks", "trivy"]))
    assert finding.risk_score == 100 and finding.priority == "P1"
    assert any("credential" in reason for reason in finding.risk_factors)


def test_test_paths_rank_lower_and_order_is_by_risk():
    def make(path, severity):
        return Finding(title=path, tool="bandit", category=Category.SAST, severity=severity, file_path=path)

    ordered = prioritize([make("tests/a.py", Severity.HIGH), make("low.py", Severity.LOW),
                          make("app.py", Severity.HIGH)])
    assert [f.title for f in ordered] == ["app.py", "tests/a.py", "low.py"]

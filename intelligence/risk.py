"""A transparent, rule-based risk score (0-100). Not a probability of exploit."""

from __future__ import annotations

from typing import List

from scanner.models import Category, Finding, Severity

BASE_SCORE = {
    Severity.CRITICAL: 85,
    Severity.HIGH: 65,
    Severity.MEDIUM: 45,
    # Unrated findings rank like medium so they are not buried.
    Severity.UNKNOWN: 45,
    Severity.LOW: 20,
    Severity.INFO: 5,
}
_NON_PRODUCTION = {"test", "tests", "docs", "examples", "fixtures"}


def score(finding: Finding) -> Finding:
    value = BASE_SCORE[finding.severity]
    factors = [f"severity {finding.severity.value}: {value}"]

    def adjust(points: int, reason: str) -> None:
        nonlocal value
        value += points
        factors.append(f"{reason}: {points:+d}")

    if finding.category is Category.SECRET:
        adjust(20, "exposed credential")
    if len(finding.detected_by) > 1:
        adjust(5, "confirmed by several tools")
    if finding.category is Category.DEPENDENCY and finding.fixed_version:
        adjust(5, "fix available")
    if finding.file_path and set(finding.file_path.lower().split("/")[:-1]) & _NON_PRODUCTION:
        adjust(-15, "non-production path")

    finding.risk_score = max(0, min(100, value))
    finding.priority = (
        "P1" if finding.risk_score >= 80 else
        "P2" if finding.risk_score >= 60 else
        "P3" if finding.risk_score >= 35 else
        "P4"
    )
    finding.risk_factors = factors
    return finding


def prioritize(findings: List[Finding]) -> List[Finding]:
    """Score every finding and sort the most urgent first."""
    for finding in findings:
        score(finding)
    return sorted(findings, key=lambda f: (-f.risk_score, f.file_path or "", f.line_number or 0, f.title))

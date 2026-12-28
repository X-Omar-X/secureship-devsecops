"""Merge the same problem reported twice (by one tool or by several)."""

from __future__ import annotations

from typing import List

from scanner.models import Category, Finding, Severity
from scanner.normalizer import package_name

_ORDER = [Severity.UNKNOWN, Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
# Which tool's record wins when two are merged (lower is preferred).
_PREFERENCE = {"gitleaks": 0, "trivy": 1, "bandit": 2, "pip-audit": 3}


def _keys(finding: Finding):
    yield ("fp", finding.fingerprint)
    if finding.category is Category.DEPENDENCY and finding.affected_package:
        package = package_name(finding.affected_package, finding.ecosystem)
        for identifier in [finding.vulnerability_id, *finding.aliases]:
            if identifier:
                yield ("dep", finding.ecosystem, package, identifier)
    if finding.category is Category.SECRET and finding.file_path and finding.line_number:
        # Different tools name rules differently; same file and line is one secret.
        yield ("secret", finding.file_path, finding.line_number)


def _union(*lists):
    return list(dict.fromkeys(item for values in lists for item in values if item))


def _merge(group: List[Finding]) -> Finding:
    group = sorted(group, key=lambda f: (_PREFERENCE.get(f.tool, 9), f.fingerprint or ""))
    merged = Finding.from_dict(group[0].to_dict())
    for other in group[1:]:
        if _ORDER.index(other.severity) > _ORDER.index(merged.severity):
            merged.severity, merged.severity_source = other.severity, other.severity_source
        for name in ("description", "remediation", "file_path", "line_number", "fixed_version", "affected_version"):
            if getattr(merged, name) is None:
                setattr(merged, name, getattr(other, name))
    identifiers = _union(*[[f.vulnerability_id, *f.aliases] for f in group])
    merged.aliases = [i for i in identifiers if i != merged.vulnerability_id]
    merged.references = _union(*[f.references for f in group])
    merged.scopes = sorted(_union(*[f.scopes for f in group]))
    merged.detected_by = sorted(_union(*[f.detected_by for f in group]))
    merged.alias_fingerprints = [
        fp for fp in _union(*[[f.fingerprint, *f.alias_fingerprints] for f in group])
        if fp != merged.fingerprint
    ]
    return merged


def deduplicate(findings: List[Finding]) -> List[Finding]:
    """Group findings that share any identity key (union-find)."""
    parent = list(range(len(findings)))

    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    owner = {}
    for index, finding in enumerate(findings):
        for key in _keys(finding):
            if key in owner:
                parent[root(index)] = root(owner[key])
            else:
                owner[key] = index
    groups: dict = {}
    for index, finding in enumerate(findings):
        groups.setdefault(root(index), []).append(finding)
    return [_merge(group) for group in groups.values()]

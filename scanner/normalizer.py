"""Turn raw adapter values into consistent, safe Finding fields."""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable, List, Optional

from .models import Category, Finding, Severity
from .redaction import redact

_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}
_TEXT_FIELDS = ("title", "description", "remediation")
MAX_TEXT = 2000


def normalize_severity(value: object) -> Severity:
    if not isinstance(value, str):
        return Severity.UNKNOWN
    return _SEVERITIES.get(value.strip().lower(), Severity.UNKNOWN)


def relative_path(path: Optional[str], root: Path) -> Optional[str]:
    """Return a forward-slash path relative to the scan target."""
    if not path:
        return None
    candidate = path.replace("\\", "/")
    base = str(root.resolve()).replace("\\", "/").rstrip("/")
    if os.path.isabs(candidate) and os.path.normcase(candidate).startswith(os.path.normcase(base + "/")):
        candidate = candidate[len(base) + 1:]
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return candidate


def is_excluded(path: Optional[str], excluded: Iterable[str]) -> bool:
    if not path:
        return False
    return bool(set(path.split("/")[:-1]) & set(excluded))


def package_name(name: str, ecosystem: Optional[str]) -> str:
    name = name.lower()
    return re.sub(r"[-_.]+", "-", name) if ecosystem == "pypi" else name


def digest(*parts: object) -> str:
    joined = "\x1f".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]


def canonical_id(ids: Iterable[str]) -> str:
    """Prefer CVE, then GHSA, so different tools agree on one identifier."""
    ranked = sorted(
        {item for item in ids if item},
        key=lambda item: (0 if item.startswith("CVE-") else 1 if item.startswith("GHSA-") else 2, item),
    )
    return ranked[0] if ranked else ""


def finalize(findings: List[Finding], scope: str, anchors: Optional[List[Optional[str]]] = None) -> List[Finding]:
    """Redact text, assign scope and compute stable fingerprints.

    ``anchors`` holds, per finding, a hash of the flagged code so a finding keeps
    its identity when unrelated edits move it to another line. Secrets never use
    an anchor: a stored hash of a secret could be brute-forced.
    """
    anchors = anchors or [None] * len(findings)
    ordinals: dict = defaultdict(int)
    order = sorted(range(len(findings)), key=lambda i: (findings[i].file_path or "", findings[i].line_number or 0))
    for index in order:
        finding = findings[index]
        for name in _TEXT_FIELDS:
            value = redact(getattr(finding, name))
            setattr(finding, name, value[:MAX_TEXT] if value else value)
        finding.scopes = [scope]
        finding.detected_by = [finding.tool]
        if finding.category is Category.DEPENDENCY:
            identifier = canonical_id([finding.vulnerability_id or "", *finding.aliases])
            finding.fingerprint = digest(
                "dependency", finding.ecosystem,
                package_name(finding.affected_package or "", finding.ecosystem), identifier,
            )
            continue
        key = (finding.tool, finding.category.value, finding.vulnerability_id, finding.file_path, anchors[index])
        # Without an anchor (secrets, hardcoded passwords) the line is the identity:
        # moving one raises it again, which is safer than a new secret inheriting
        # an earlier "false positive" decision.
        position = ordinals[key] if anchors[index] else finding.line_number
        finding.fingerprint = digest(*key, position)
        ordinals[key] += 1
    return findings

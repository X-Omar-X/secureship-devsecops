"""Data model shared by scanners, intelligence, storage and API."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    # The tool reported no severity. Never guess one.
    UNKNOWN = "unknown"


class Category(str, Enum):
    # B105 false positive: a category label.
    SECRET = "secret"  # nosec B105
    SAST = "sast"
    DEPENDENCY = "dependency"
    MISCONFIGURATION = "misconfiguration"


class ScannerStatus(str, Enum):
    SUCCESS = "success"
    NOT_INSTALLED = "not_installed"
    EXECUTION_ERROR = "execution_error"
    TIMEOUT = "timeout"
    INVALID_OUTPUT = "invalid_output"


@dataclass
class Finding:
    title: str
    tool: str
    category: Category
    severity: Severity = Severity.UNKNOWN
    # "scanner" or "secureship_policy" when SecureShip assigned the severity.
    severity_source: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    vulnerability_id: Optional[str] = None
    aliases: List[str] = field(default_factory=list)
    affected_package: Optional[str] = None
    affected_version: Optional[str] = None
    fixed_version: Optional[str] = None
    ecosystem: Optional[str] = None
    references: List[str] = field(default_factory=list)
    fingerprint: Optional[str] = None
    # Alternative fingerprints of the same problem (other tools' view of it).
    alias_fingerprints: List[str] = field(default_factory=list)
    # Every scanner scope that reported it, e.g. "trivy:image".
    scopes: List[str] = field(default_factory=list)
    detected_by: List[str] = field(default_factory=list)
    status: str = "open"
    risk_score: Optional[int] = None
    priority: Optional[str] = None
    risk_factors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        known = {item.name for item in fields(cls)}
        values = {key: value for key, value in data.items() if key in known}
        values["category"] = Category(values["category"])
        values["severity"] = Severity(values.get("severity", "unknown"))
        return cls(**values)


@dataclass
class ScannerResult:
    scanner: str
    status: ScannerStatus
    findings: List[Finding] = field(default_factory=list)
    message: Optional[str] = None
    version: Optional[str] = None
    scope: Optional[str] = None
    duration_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "findings_count": len(self.findings),
            "message": self.message,
            "version": self.version,
            "scope": self.scope or self.scanner,
            "duration_seconds": round(self.duration_seconds, 2),
        }


@dataclass
class ScanReport:
    project: str
    scan_id: str
    timestamp: str
    status: str
    target: str
    summary: Dict[str, int]
    scanners: Dict[str, Dict[str, Any]]
    findings: List[Finding]
    errors: List[Dict[str, str]]
    excluded_directories: List[str]
    schema_version: str = "1.0"

    def to_dict(self) -> Dict[str, Any]:
        data = {
            item.name: getattr(self, item.name)
            for item in fields(self)
            if item.name != "findings"
        }
        data["findings"] = [finding.to_dict() for finding in self.findings]
        return data

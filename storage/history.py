"""Record a scan report and update each finding's lifecycle.

A finding is marked resolved only when every scanner scope that reported it ran
successfully and no longer reports it. A missing or failed scanner proves nothing.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from intelligence.dedup import deduplicate
from intelligence.risk import prioritize
from scanner.models import Finding, ScannerStatus
from scanner.redaction import redact
from scanner.runner import summarize

from .database import FindingEvent, FindingRecord, Project, Scan

MAX_FINDINGS = 20000


class ReportError(ValueError):
    """The report is malformed."""


class ConflictError(ReportError):
    """The report was already recorded or is older than the latest one."""


def _text(value: Any, limit: int, name: str, required: bool = False):
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit or "\x00" in value:
        raise ReportError(f"invalid field: {name}")
    return value


def _parse_finding(raw: Any) -> Finding:
    if not isinstance(raw, dict):
        raise ReportError("each finding must be an object")
    try:
        finding = Finding.from_dict(raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise ReportError("invalid finding") from exc
    _text(finding.title, 2000, "title", required=True)
    _text(finding.tool, 40, "tool", required=True)
    _text(finding.fingerprint, 64, "fingerprint", required=True)
    for name in ("description", "remediation", "file_path", "vulnerability_id",
                 "affected_package", "affected_version", "fixed_version", "ecosystem", "severity_source"):
        _text(getattr(finding, name), 4000, name)
    for name in ("aliases", "references", "alias_fingerprints", "scopes", "detected_by"):
        values = getattr(finding, name)
        if not isinstance(values, list) or len(values) > 500:
            raise ReportError(f"invalid field: {name}")
        for value in values:
            _text(value, 2000, name, required=True)
    if not finding.scopes:
        raise ReportError("invalid field: scopes")
    if finding.line_number is not None and type(finding.line_number) is not int:
        raise ReportError("invalid field: line_number")
    # Never trust that the client redacted.
    finding.title = redact(finding.title)
    finding.description = redact(finding.description)
    finding.remediation = redact(finding.remediation)
    return finding


def _parse_report(report: Any):
    if not isinstance(report, dict) or report.get("schema_version") != "1.0":
        raise ReportError("expected a SecureShip report with schema_version 1.0")
    name = _text(report.get("project"), 200, "project", required=True)
    try:
        scan_id = str(uuid.UUID(report["scan_id"]))
        started = datetime.fromisoformat(report["timestamp"])
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ReportError("invalid scan_id or timestamp") from exc
    if started.tzinfo is None:
        raise ReportError("timestamp must include a timezone")
    scanners, findings = report.get("scanners"), report.get("findings")
    if not isinstance(scanners, dict) or not scanners or not isinstance(findings, list):
        raise ReportError("scanners and findings are required")
    if len(findings) > MAX_FINDINGS:
        raise ReportError("too many findings")
    valid = {status.value for status in ScannerStatus}
    clean_scanners = {}
    for key, info in scanners.items():
        if not isinstance(info, dict) or info.get("status") not in valid:
            raise ReportError("invalid scanner status")
        clean_scanners[_text(key, 40, "scanner", required=True)] = {
            "status": info["status"],
            "scope": _text(info.get("scope") or key, 300, "scope", required=True),
            "message": redact(_text(info.get("message"), 4000, "message")),
            "version": _text(info.get("version"), 200, "version"),
        }
    parsed = prioritize(deduplicate([_parse_finding(item) for item in findings]))
    return name, scan_id, started.astimezone(timezone.utc), clean_scanners, parsed


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)  # SQLite drops tzinfo


def _get_project(session: Session, name: str) -> Project:
    # The row lock serializes concurrent ingestions of one project.
    query = select(Project).where(Project.name == name).with_for_update()
    project = session.scalar(query)
    if project:
        return project
    try:
        with session.begin_nested():
            session.add(Project(name=name))
    except IntegrityError:
        pass  # another request created it first
    return session.scalars(query).one()


def record_report(session: Session, report: Dict[str, Any]) -> Scan:
    """Store one report. The caller owns the transaction."""
    name, scan_id, started, scanners, findings = _parse_report(report)
    project = _get_project(session, name)
    if session.get(Scan, scan_id):
        raise ConflictError("this scan was already recorded")
    latest = session.scalar(
        select(Scan.started_at).where(Scan.project_id == project.id).order_by(Scan.started_at.desc()).limit(1))
    if latest and started < _aware(latest):
        raise ConflictError("report is older than the latest recorded scan")

    statuses = [info["status"] for info in scanners.values()]
    succeeded = {info["scope"] for info in scanners.values() if info["status"] == "success"}
    status = "completed" if len(succeeded) == len(statuses) else "incomplete" if succeeded else "failed"

    scan = Scan(id=scan_id, project_id=project.id, started_at=started, status=status,
                scanners=scanners, summary=summarize(findings), open_counts={}, new_count=0, resolved_count=0)
    session.add(scan)
    session.flush()

    records = list(session.scalars(select(FindingRecord).where(FindingRecord.project_id == project.id)))
    by_fingerprint = {}
    for record in records:
        for fingerprint in record.alias_fingerprints:
            by_fingerprint.setdefault(fingerprint, record)
    for record in records:
        by_fingerprint[record.fingerprint] = record

    seen = set()

    def event(record, kind, note=None):
        session.add(FindingEvent(finding_id=record.id, scan_id=scan_id, kind=kind, at=started, note=note))

    for finding in findings:
        candidates = [finding.fingerprint, *finding.alias_fingerprints]
        record = next((by_fingerprint[fp] for fp in candidates if fp in by_fingerprint), None)
        if record is None:
            record = FindingRecord(
                project_id=project.id, fingerprint=finding.fingerprint, alias_fingerprints=[],
                scopes=finding.scopes, status="open", first_seen=started)
            is_new = True
            scan.new_count += 1
        else:
            is_new = False
        reopened = record.status == "resolved"
        if reopened:
            record.status, record.resolved_at = "open", None
        record.title = finding.title
        record.category = finding.category.value
        record.severity = finding.severity.value
        record.risk_score = finding.risk_score
        record.priority = finding.priority
        record.data = dict(finding.to_dict(), status=record.status)
        record.alias_fingerprints = sorted(
            (set(record.alias_fingerprints) | set(candidates)) - {record.fingerprint})
        # Keep scopes that did not run this time; replace the ones that did.
        record.scopes = sorted(set(finding.scopes) | (set(record.scopes) - succeeded))
        record.last_seen = started
        if is_new:
            session.add(record)
            session.flush()
            records.append(record)
        for fingerprint in candidates:
            by_fingerprint.setdefault(fingerprint, record)
        if is_new:
            event(record, "detected")
        elif reopened:
            event(record, "reopened")
        seen.add(record.id)

    for record in records:
        if record.id in seen or record.status == "resolved":
            continue
        if record.scopes and set(record.scopes) <= succeeded:
            record.status, record.resolved_at = "resolved", started
            record.data = dict(record.data, status="resolved")
            scan.resolved_count += 1
            event(record, "resolved")

    counts = {key: 0 for key in scan.summary if key != "total_findings"}
    for record in records:
        if record.status == "open":
            counts[record.severity] += 1
    scan.open_counts = counts
    session.flush()
    return scan

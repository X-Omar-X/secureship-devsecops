"""HTTP endpoints. All require `Authorization: Bearer <token>`."""

from __future__ import annotations

import hmac
from collections import Counter

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import HTTPException

from scanner.models import Category, Severity
from scanner.redaction import redact
from storage.database import FindingEvent, FindingRecord, Project, Scan
from storage.history import ConflictError, ReportError, record_report

api = Blueprint("api", __name__)

STATUSES = ("open", "resolved", "accepted_risk", "false_positive")
TRIAGE_STATUSES = ("open", "accepted_risk", "false_positive")
MAX_PAGE_SIZE = 200


def _error(message: str, code: int):
    return jsonify({"error": message}), code


def _sessions():
    return current_app.extensions["secureship_sessions"]


@api.before_request
def authenticate():
    header = request.headers.get("Authorization", "")
    expected = f"Bearer {current_app.config['SECURESHIP_API_TOKEN']}"
    if not hmac.compare_digest(header.encode("utf-8"), expected.encode("utf-8")):
        return _error("missing or invalid API token", 401)
    return None


@api.after_request
def no_store(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@api.errorhandler(HTTPException)
def http_error(exc):
    return _error(exc.description, exc.code)


@api.errorhandler(SQLAlchemyError)
def database_error(exc):
    current_app.logger.error("database error: %s", type(exc).__name__)
    return _error("database error", 500)


def _iso(value):
    if value is None:
        return None
    # SQLite returns naive values; everything is stored in UTC.
    return value.isoformat() if value.tzinfo else value.isoformat() + "+00:00"


def _scan(scan: Scan):
    return {
        "id": scan.id, "started_at": _iso(scan.started_at), "status": scan.status,
        "scanners": scan.scanners, "summary": scan.summary, "open_counts": scan.open_counts,
        "new_count": scan.new_count, "resolved_count": scan.resolved_count,
    }


def _finding(record: FindingRecord):
    return dict(
        record.data, id=record.id, project_id=record.project_id, status=record.status,
        first_seen=_iso(record.first_seen), last_seen=_iso(record.last_seen),
        resolved_at=_iso(record.resolved_at), detected_by=record.data.get("detected_by", []),
    )


@api.get("/projects")
def projects():
    with _sessions()() as session:
        open_counts = dict(session.execute(
            select(FindingRecord.project_id, func.count())
            .where(FindingRecord.status == "open").group_by(FindingRecord.project_id)).all())
        items = session.scalars(select(Project).order_by(Project.name)).all()
        return jsonify([{"id": p.id, "name": p.name, "open_findings": open_counts.get(p.id, 0)} for p in items])


@api.post("/scans")
def ingest():
    report = request.get_json(silent=True)
    if report is None:
        return _error("request body must be a JSON report", 400)
    try:
        with _sessions().begin() as session:
            scan = record_report(session, report)
            body = dict(_scan(scan), project_id=scan.project_id)
    except ConflictError as exc:
        return _error(str(exc), 409)
    except ReportError as exc:
        return _error(str(exc), 400)
    except RecursionError:
        return _error("report is nested too deeply", 400)
    return jsonify(body), 201


@api.get("/projects/<int:project_id>/scans")
def scans(project_id: int):
    with _sessions()() as session:
        if not session.get(Project, project_id):
            return _error("project not found", 404)
        items = session.scalars(select(Scan).where(Scan.project_id == project_id)
                                .order_by(Scan.started_at.desc()).limit(50)).all()
        return jsonify([_scan(item) for item in items])


@api.get("/projects/<int:project_id>/metrics")
def metrics(project_id: int):
    with _sessions()() as session:
        project = session.get(Project, project_id)
        if not project:
            return _error("project not found", 404)
        records = session.scalars(select(FindingRecord).where(FindingRecord.project_id == project_id)).all()
        history = session.scalars(select(Scan).where(Scan.project_id == project_id)
                                  .order_by(Scan.started_at.desc()).limit(30)).all()
        opened = [r for r in records if r.status == "open"]
        severity = Counter(r.severity for r in opened)
        category = Counter(r.category for r in opened)
        priority = Counter(r.priority for r in opened)
        durations = [(r.resolved_at - r.first_seen).total_seconds() / 3600
                     for r in records if r.status == "resolved" and r.resolved_at]
        top = sorted(opened, key=lambda r: (-r.risk_score, r.id))[:5]
        return jsonify({
            "project": {"id": project.id, "name": project.name},
            "open_total": len(opened),
            "by_severity": {s.value: severity.get(s.value, 0) for s in Severity},
            "by_category": {c.value: category.get(c.value, 0) for c in Category},
            "by_priority": {p: priority.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
            "by_status": {s: sum(r.status == s for r in records) for s in STATUSES},
            "mean_hours_to_resolve": round(sum(durations) / len(durations), 1) if durations else None,
            "top_risks": [_finding(r) for r in top],
            "latest_scan": _scan(history[0]) if history else None,
            "trend": [{"started_at": _iso(s.started_at), "status": s.status, "open_counts": s.open_counts,
                       "new_count": s.new_count, "resolved_count": s.resolved_count}
                      for s in reversed(history)],
        })


def _int_arg(name: str, default: int, maximum: int) -> int:
    value = request.args.get(name, default, type=int)
    return max(1, min(value, maximum))


@api.get("/projects/<int:project_id>/findings")
def findings(project_id: int):
    filters = [FindingRecord.project_id == project_id]
    allowed = {
        "status": (FindingRecord.status, STATUSES),
        "severity": (FindingRecord.severity, tuple(s.value for s in Severity)),
        "category": (FindingRecord.category, tuple(c.value for c in Category)),
    }
    for name, (column, values) in allowed.items():
        value = request.args.get(name)
        if value:
            if value not in values:
                return _error(f"invalid {name}", 400)
            filters.append(column == value)
    search = request.args.get("q", "").strip()
    if search:
        if len(search) > 200 or "\x00" in search:
            return _error("invalid q", 400)
        filters.append(FindingRecord.title.icontains(search, autoescape=True))
    page = _int_arg("page", 1, 100000)
    size = _int_arg("page_size", 25, MAX_PAGE_SIZE)
    with _sessions()() as session:
        if not session.get(Project, project_id):
            return _error("project not found", 404)
        total = session.scalar(select(func.count()).select_from(FindingRecord).where(*filters))
        items = session.scalars(
            select(FindingRecord).where(*filters)
            .order_by(FindingRecord.risk_score.desc(), FindingRecord.id)
            .offset((page - 1) * size).limit(size)).all()
        return jsonify({"total": total, "page": page, "page_size": size,
                        "items": [_finding(item) for item in items]})


@api.get("/findings/<int:finding_id>")
def finding_detail(finding_id: int):
    with _sessions()() as session:
        record = session.get(FindingRecord, finding_id)
        if not record:
            return _error("finding not found", 404)
        events = session.scalars(select(FindingEvent).where(FindingEvent.finding_id == finding_id)
                                 .order_by(FindingEvent.id)).all()
        return jsonify(dict(_finding(record), history=[
            {"kind": e.kind, "at": _iso(e.at), "scan_id": e.scan_id, "note": e.note} for e in events]))


@api.patch("/findings/<int:finding_id>")
def triage(finding_id: int):
    from datetime import datetime, timezone

    body = request.get_json(silent=True)
    if not isinstance(body, dict) or body.get("status") not in TRIAGE_STATUSES:
        return _error(f"status must be one of: {', '.join(TRIAGE_STATUSES)}", 400)
    note = body.get("note", "")
    if not isinstance(note, str) or len(note) > 1000 or "\x00" in note:
        return _error("note must be text up to 1000 characters", 400)
    status, note = body["status"], note.strip()
    # Silencing a finding must leave a reason behind.
    if status != "open" and not note:
        return _error("a note explaining the decision is required", 400)
    with _sessions().begin() as session:
        record = session.get(FindingRecord, finding_id, with_for_update=True)
        if not record:
            return _error("finding not found", 404)
        record.status, record.resolved_at = status, None
        record.data = dict(record.data, status=status)
        session.add(FindingEvent(finding_id=record.id, kind="triaged", at=datetime.now(timezone.utc),
                                 note=redact(f"{status}: {note}" if note else status)))
        response = _finding(record)
    return jsonify(response)

"""Run selected scanners and build one report."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Iterable, List, Optional

from intelligence.dedup import deduplicate
from intelligence.risk import prioritize

from .adapters import ADAPTERS
from .base import ScanContext, ScannerAdapter
from .models import Finding, ScannerResult, ScannerStatus, ScanReport, Severity
from .redaction import redact


def summarize(findings: List[Finding]) -> dict:
    summary = {"total_findings": len(findings)}
    summary.update({severity.value: 0 for severity in Severity})
    for finding in findings:
        summary[finding.severity.value] += 1
    return summary


def _safe_scan(adapter: ScannerAdapter, context: ScanContext) -> ScannerResult:
    try:
        return adapter.scan(context)
    except Exception as exc:  # one broken adapter must not hide the others
        return ScannerResult(adapter.name, ScannerStatus.EXECUTION_ERROR,
                             scope=adapter.scope(context),
                             message=f"internal adapter error ({type(exc).__name__}: {redact(str(exc))[:200]})")


def run_scan(context: ScanContext, project: str, scanners: Optional[Iterable[str]] = None) -> ScanReport:
    names = list(dict.fromkeys(scanners or ADAPTERS))
    unknown = [name for name in names if name not in ADAPTERS]
    if unknown:
        raise ValueError(f"unknown scanner(s): {', '.join(unknown)}")
    adapters = [ADAPTERS[name]() for name in names]
    with ThreadPoolExecutor(max_workers=len(adapters)) as pool:
        results = list(pool.map(lambda adapter: _safe_scan(adapter, context), adapters))

    findings = prioritize(deduplicate([f for result in results for f in result.findings]))
    failed = [r for r in results if r.status is not ScannerStatus.SUCCESS]
    if not failed:
        status = "completed"
    elif len(failed) == len(results):
        status = "failed"
    else:
        status = "incomplete"
    return ScanReport(
        project=project,
        scan_id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        status=status,
        target=context.image or context.target.resolve().name,
        summary=summarize(findings),
        scanners={r.scanner: r.to_dict() for r in results},
        findings=findings,
        errors=[{"scanner": r.scanner, "status": r.status.value, "message": r.message or ""} for r in failed],
        excluded_directories=list(context.excludes),
    )

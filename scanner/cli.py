"""Command line interface: python -m scanner.cli --target ."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

from .adapters import ADAPTERS
from .base import DEFAULT_EXCLUDES, ScanContext
from .models import ScanReport, Severity
from .runner import run_scan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

_THRESHOLDS = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _positive(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m scanner.cli", description="SecureShip security scanner")
    parser.add_argument("--target", default=".", help="directory to scan (default: current)")
    parser.add_argument("--scanner", action="append", choices=sorted(ADAPTERS), dest="scanners",
                        help="run only this scanner (repeatable; default: all)")
    parser.add_argument("--image", help="make Trivy scan this container image instead of the directory")
    parser.add_argument("--output", help="write the JSON report to this file")
    parser.add_argument("--project", help="project name (default: target directory name)")
    parser.add_argument("--timeout", type=_positive, default=300, help="seconds per scanner process (default: 300)")
    parser.add_argument("--fail-on", choices=[*_THRESHOLDS, "never"], default="low",
                        help="exit 1 when a finding is at least this severe (default: low). "
                             "Findings with unknown severity always count.")
    parser.add_argument("--exclude", action="append", default=[], metavar="NAME",
                        help="additional directory name to skip (repeatable)")
    parser.add_argument("--save", action="store_true",
                        help="store the report in the history database (DATABASE_URL)")
    return parser


def exit_code(report: ScanReport, fail_on: str) -> int:
    if report.status != "completed":
        return EXIT_INCOMPLETE
    if fail_on != "never":
        limit = _THRESHOLDS[fail_on]
        for finding in report.findings:
            if finding.severity is Severity.UNKNOWN or _THRESHOLDS[finding.severity.value] >= limit:
                return EXIT_FINDINGS
    return EXIT_OK


def format_summary(report: ScanReport, limit: int = 15) -> str:
    lines = [f"SecureShip scan {report.scan_id}", f"Project: {report.project}   Status: {report.status}", "", "Scanners:"]
    for name, info in report.scanners.items():
        detail = f"{info['findings_count']} finding(s)" if info["status"] == "success" else info["message"]
        lines.append(f"  {name:<10} {info['status']:<16} {detail}")
    counts = "  ".join(f"{s.value}={report.summary[s.value]}" for s in Severity)
    lines += ["", f"Findings: {report.summary['total_findings']}   {counts}"]
    for finding in report.findings[:limit]:
        where = f"{finding.file_path}:{finding.line_number}" if finding.line_number else (finding.file_path or "")
        lines.append(f"  [{finding.priority} {finding.risk_score:>3}] {finding.severity.value:<8} {finding.title}  {where}")
    if len(report.findings) > limit:
        lines.append(f"  ... {len(report.findings) - limit} more in the JSON report")
    if report.status != "completed":
        lines += ["", "WARNING: the scan is not complete. Missing results do not mean the target is clean."]
    return "\n".join(lines)


def _write_report(path: Path, report: ScanReport) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.target)
    if not target.is_dir():
        print(f"error: target is not a directory: {args.target}", file=sys.stderr)
        return EXIT_USAGE
    if args.save and not os.environ.get("DATABASE_URL"):
        print("error: --save requires the DATABASE_URL environment variable", file=sys.stderr)
        return EXIT_USAGE
    context = ScanContext(target=target.resolve(), timeout=args.timeout,
                          excludes=(*DEFAULT_EXCLUDES, *args.exclude), image=args.image)
    report = run_scan(context, args.project or context.target.name, args.scanners)

    # Old consoles (e.g. cp1252 on Windows) must not crash on unusual characters.
    text = format_summary(report)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, errors="replace").decode(encoding))

    if args.output:
        try:
            _write_report(Path(args.output), report)
        except OSError as exc:
            print(f"error: could not write report: {exc.strerror}", file=sys.stderr)
            return EXIT_USAGE
    if args.save:
        try:
            from storage.database import create_session_factory
            from storage.history import record_report

            sessions = create_session_factory(os.environ["DATABASE_URL"])
            with sessions.begin() as session:
                record_report(session, report.to_dict())
        except Exception as exc:  # report the class only: messages may hold the URL
            print(f"error: could not save history ({type(exc).__name__})", file=sys.stderr)
            return EXIT_INCOMPLETE
    return exit_code(report, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())

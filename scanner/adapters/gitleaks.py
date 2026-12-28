"""Gitleaks: secrets in the files of the target directory (not Git history)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from ..base import ParsedOutput, ProcessOutput, ScanContext, ScannerAdapter, ScannerFailure, error_tail, run_process
from ..models import Category, Finding, ScannerStatus, Severity
from ..normalizer import finalize, is_excluded, relative_path

# Distinguishes "secrets found" from a Gitleaks failure, which exits with 1.
LEAKS_EXIT_CODE = 42


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"
    executable = "gitleaks"

    def version_args(self):
        return ["version"]

    def execute(self, path, context):
        # `dir` arrived in 8.19; older releases use `detect --no-git`. Some
        # builds do not report a version, so ask the CLI which commands exist.
        help_text = run_process([path, "--help"], timeout=30).stdout
        has_dir = any(line.split()[:1] == ["dir"] for line in help_text.splitlines())
        with tempfile.TemporaryDirectory() as scratch:
            report = Path(scratch) / "gitleaks.json"
            command = [path, "dir", str(context.target)] if has_dir else [
                path, "detect", "--no-git", "--source", str(context.target)]
            command += [
                "--report-format", "json", "--report-path", str(report),
                "--redact", "--no-banner", "--exit-code", str(LEAKS_EXIT_CODE),
            ]
            output = run_process(command, timeout=context.timeout)
            text = report.read_text(encoding="utf-8", errors="replace") if report.is_file() else ""
        return text, output

    def check_exit(self, output: ProcessOutput) -> None:
        if output.returncode not in (0, LEAKS_EXIT_CODE):
            raise ScannerFailure(
                ScannerStatus.EXECUTION_ERROR,
                f"gitleaks exited with code {output.returncode}: {error_tail(output.stderr)}",
            )

    def parse(self, payload: object, context: ScanContext) -> ParsedOutput:
        if not isinstance(payload, list):
            raise ScannerFailure(ScannerStatus.INVALID_OUTPUT, "gitleaks report is not a JSON array")
        findings = []
        for item in payload:
            path = relative_path(item["File"], context.target)
            if is_excluded(path, context.excludes):
                continue
            rule = item["RuleID"]
            # "Match", "Secret", "Line" and commit author data are never read.
            findings.append(Finding(
                title=f"Potential secret ({rule})",
                tool=self.name,
                category=Category.SECRET,
                severity=Severity.HIGH,
                severity_source="secureship_policy",
                description=item.get("Description") or None,
                remediation="Revoke and rotate the credential, then remove it from the code and Git history.",
                file_path=path,
                line_number=item.get("StartLine") or None,
                vulnerability_id=rule,
            ))
        return ParsedOutput(finalize(findings, self.name))

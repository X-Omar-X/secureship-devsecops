"""Bandit: static analysis of Python source."""

from __future__ import annotations

import re

from ..base import ParsedOutput, ProcessOutput, ScanContext, ScannerAdapter, ScannerFailure, error_tail, run_process
from ..models import Category, Finding, ScannerStatus
from ..normalizer import digest, finalize, normalize_severity, relative_path

# These tests quote the suspected password in their message and code.
_PASSWORD_TESTS = {"B105", "B106", "B107"}


class BanditAdapter(ScannerAdapter):
    name = "bandit"
    executable = "bandit"

    def execute(self, path, context):
        excluded = ",".join(f"*/{name}/*" for name in context.excludes)
        command = [path, "-r", ".", "-f", "json", "-q"]
        if excluded:
            command += ["-x", excluded]
        output = run_process(command, timeout=context.timeout, cwd=context.target)
        return output.stdout, output

    def check_exit(self, output: ProcessOutput) -> None:
        # 0: no issues, 1: issues found. Anything else is a failure.
        if output.returncode not in (0, 1) or not output.stdout.strip():
            raise ScannerFailure(
                ScannerStatus.EXECUTION_ERROR,
                f"bandit exited with code {output.returncode}: {error_tail(output.stderr)}",
            )

    def parse(self, payload: object, context: ScanContext) -> ParsedOutput:
        findings, anchors = [], []
        for item in payload["results"]:
            test_id = item["test_id"]
            title = item.get("test_name") or test_id
            description = item.get("issue_text")
            if test_id in _PASSWORD_TESTS:
                description = "Possible hardcoded password (value withheld)."
            findings.append(Finding(
                title=f"{test_id}: {title}",
                tool=self.name,
                category=Category.SAST,
                severity=normalize_severity(item.get("issue_severity")),
                severity_source="scanner",
                description=description,
                file_path=relative_path(item["filename"], context.target),
                line_number=item.get("line_number"),
                vulnerability_id=test_id,
                references=[item["more_info"]] if item.get("more_info") else [],
            ))
            anchors.append(self._anchor(item))
        errors = payload.get("errors") or []
        reason = None
        if errors:
            names = ", ".join(str(relative_path(e.get("filename"), context.target)) for e in errors[:5])
            reason = f"bandit could not analyse {len(errors)} file(s): {names}"
        return ParsedOutput(finalize(findings, self.name, anchors), reason)

    @staticmethod
    def _anchor(item):
        """Hash the flagged line's text so line shifts do not create new findings."""
        if item["test_id"] in _PASSWORD_TESTS:
            return None
        for line in (item.get("code") or "").splitlines():
            match = re.match(r"^(\d+) (.*)$", line)
            if match and int(match.group(1)) == item.get("line_number"):
                return digest(match.group(2).strip())
        return None

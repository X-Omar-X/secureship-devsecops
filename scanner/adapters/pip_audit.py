"""pip-audit: known vulnerabilities in the target's Python dependencies."""

from __future__ import annotations

from ..base import ParsedOutput, ProcessOutput, ScanContext, ScannerAdapter, ScannerFailure, error_tail, run_process
from ..models import Category, Finding, ScannerStatus, Severity
from ..normalizer import finalize


class PipAuditAdapter(ScannerAdapter):
    name = "pip-audit"
    executable = "pip-audit"

    @staticmethod
    def requirement_files(context: ScanContext):
        """requirements*.txt at the root of the target."""
        return sorted(p for p in context.target.glob("requirements*.txt") if p.is_file())

    def execute(self, path, context):
        command = [path, "--format", "json", "--progress-spinner", "off"]
        files = self.requirement_files(context)
        if files:
            # One run per file: separate files may pin conflicting versions.
            return self._run_each(command, files, context)
        if (context.target / "pyproject.toml").is_file():
            output = run_process([*command, str(context.target)], timeout=context.timeout)
            return output.stdout, output
        raise ScannerFailure(
            ScannerStatus.EXECUTION_ERROR,
            "no requirements*.txt or pyproject.toml in the target; dependencies were not audited",
        )

    def _run_each(self, command, files, context):
        import json

        merged, last = [], None
        for requirements in files:
            last = run_process([*command, "-r", str(requirements)], timeout=context.timeout)
            self.check_exit(last)
            try:
                for dependency in json.loads(last.stdout)["dependencies"]:
                    merged.append(dict(dependency, manifest=requirements.name))
            except (ValueError, KeyError, TypeError) as exc:
                raise ScannerFailure(ScannerStatus.INVALID_OUTPUT, "pip-audit did not produce valid JSON") from exc
        return json.dumps({"dependencies": merged}), last

    def check_exit(self, output: ProcessOutput) -> None:
        # 1 means "vulnerabilities found" but is also used for fatal errors,
        # which leave stdout empty.
        if output.returncode not in (0, 1) or not output.stdout.strip():
            raise ScannerFailure(
                ScannerStatus.EXECUTION_ERROR,
                f"pip-audit exited with code {output.returncode}: {error_tail(output.stderr)}",
            )

    def parse(self, payload: object, context: ScanContext) -> ParsedOutput:
        findings, skipped, seen = [], [], set()
        for dependency in payload["dependencies"]:
            name = dependency["name"]
            if "skip_reason" in dependency:
                skipped.append(name)
                continue
            version = dependency.get("version")
            for vulnerability in dependency["vulns"]:
                identifier = vulnerability["id"]
                if (name, version, identifier) in seen:
                    continue
                seen.add((name, version, identifier))
                fixes = vulnerability.get("fix_versions") or []
                findings.append(Finding(
                    title=f"{name} {version}: {identifier}",
                    tool=self.name,
                    category=Category.DEPENDENCY,
                    severity=Severity.UNKNOWN,  # pip-audit reports none
                    description=vulnerability.get("description") or None,
                    remediation=f"Upgrade {name} to {' or '.join(fixes)}." if fixes else None,
                    file_path=dependency.get("manifest"),
                    vulnerability_id=identifier,
                    aliases=list(vulnerability.get("aliases") or []),
                    affected_package=name,
                    affected_version=version,
                    fixed_version=", ".join(fixes) or None,
                    ecosystem="pypi",
                ))
        reason = f"pip-audit skipped {len(skipped)} dependency(ies): {', '.join(skipped[:5])}" if skipped else None
        return ParsedOutput(finalize(findings, self.name), reason)

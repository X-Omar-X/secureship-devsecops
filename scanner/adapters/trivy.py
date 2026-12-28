"""Trivy: filesystem or container image vulnerabilities, secrets, misconfigurations."""

from __future__ import annotations

from ..base import ParsedOutput, ScanContext, ScannerAdapter, ScannerFailure, run_process
from ..models import Category, Finding, ScannerStatus
from ..normalizer import finalize, is_excluded, normalize_severity, relative_path

_PYTHON_TYPES = {"pip", "pipenv", "poetry", "uv", "python-pkg", "conda-pkg"}


class TrivyAdapter(ScannerAdapter):
    name = "trivy"
    executable = "trivy"

    def scope(self, context: ScanContext) -> str:
        if not context.image:
            return "trivy:fs"
        # One scope per repository (tag and digest removed), so scanning one
        # image never resolves another image's findings.
        repository = context.image.split("@")[0]
        head, slash, last = repository.rpartition("/")
        return f"trivy:image:{head}{slash}{last.split(':')[0]}"

    def execute(self, path, context):
        command = [
            path, "image" if context.image else "fs",
            "--format", "json", "--quiet", "--exit-code", "0",
            "--timeout", f"{max(int(context.timeout), 1)}s",
        ]
        if context.image:
            if context.image.startswith("-"):
                raise ScannerFailure(ScannerStatus.EXECUTION_ERROR, "image name must not start with '-'")
            command += ["--scanners", "vuln,secret", context.image]
        else:
            command += ["--scanners", "vuln,secret,misconfig"]
            for name in context.excludes:
                command += ["--skip-dirs", f"**/{name}"]
            command.append(str(context.target))
        output = run_process(command, timeout=context.timeout)
        return output.stdout, output

    def parse(self, payload: object, context: ScanContext) -> ParsedOutput:
        if not isinstance(payload, dict) or payload.get("SchemaVersion") != 2:
            raise ScannerFailure(ScannerStatus.INVALID_OUTPUT, "unsupported Trivy report schema")
        findings = []
        for result in payload.get("Results") or []:
            target = result.get("Target") or ""
            path = target if context.image else relative_path(target, context.target)
            if not context.image and is_excluded(path, context.excludes):
                continue
            kind = result.get("Type")
            ecosystem = "pypi" if kind in _PYTHON_TYPES else kind
            for item in result.get("Vulnerabilities") or []:
                findings.append(self._vulnerability(item, path, ecosystem))
            for item in result.get("Secrets") or []:
                # "Match" and "Code" hold file content and are never read.
                findings.append(Finding(
                    title=f"Potential secret ({item.get('Title') or item['RuleID']})",
                    tool=self.name,
                    category=Category.SECRET,
                    severity=normalize_severity(item.get("Severity")),
                    severity_source="scanner",
                    remediation="Revoke and rotate the credential, then remove it from the code and image.",
                    file_path=path.lstrip("/") or None,
                    line_number=item.get("StartLine") or None,
                    vulnerability_id=item["RuleID"],
                ))
            for item in result.get("Misconfigurations") or []:
                if item.get("Status") == "PASS":
                    continue
                cause = item.get("CauseMetadata") or {}
                findings.append(Finding(
                    title=item.get("Title") or item["ID"],
                    tool=self.name,
                    category=Category.MISCONFIGURATION,
                    severity=normalize_severity(item.get("Severity")),
                    severity_source="scanner",
                    description=item.get("Message") or item.get("Description"),
                    remediation=item.get("Resolution"),
                    file_path=path or None,
                    line_number=cause.get("StartLine") or None,
                    vulnerability_id=item["ID"],
                    references=[item["PrimaryURL"]] if item.get("PrimaryURL") else [],
                ))
        return ParsedOutput(finalize(findings, self.scope(context)))

    def _vulnerability(self, item, path, ecosystem):
        name = item["PkgName"]
        identifier = item["VulnerabilityID"]
        installed = item.get("InstalledVersion")
        fixed = item.get("FixedVersion") or None
        return Finding(
            title=item.get("Title") or f"{name} {installed}: {identifier}",
            tool=self.name,
            category=Category.DEPENDENCY,
            severity=normalize_severity(item.get("Severity")),
            severity_source="scanner",
            description=item.get("Description"),
            remediation=f"Upgrade {name} to {fixed}." if fixed else None,
            file_path=path or None,
            vulnerability_id=identifier,
            aliases=list(item.get("VendorIDs") or []),
            affected_package=name,
            affected_version=installed,
            fixed_version=fixed,
            ecosystem=ecosystem,
            references=[item["PrimaryURL"]] if item.get("PrimaryURL") else [],
        )

import json
import os

import pytest

# Importing app.py with this set would attach the API to a real database.
os.environ.pop("DATABASE_URL", None)

from scanner.base import ProcessOutput, ScanContext

# Built at runtime so secret scanners do not flag this repository.
FAKE_SECRET = "AKIA" + "Q3EGRTZKPL7XNMVB"
FAKE_PASSWORD = "hunter2-" + "not-a-real-password"


@pytest.fixture
def context(tmp_path):
    return ScanContext(target=tmp_path, timeout=5)


@pytest.fixture
def output():
    def make(returncode=0, stdout="", stderr=""):
        return ProcessOutput(returncode, stdout, stderr)
    return make


def gitleaks_item(**overrides):
    item = {
        "RuleID": "aws-access-token", "Description": "AWS access token", "StartLine": 3,
        "File": "config.py", "Match": FAKE_SECRET, "Secret": FAKE_SECRET,
        "Author": "Someone", "Email": "someone@example.com",
    }
    item.update(overrides)
    return item


def bandit_payload(line=2, code='x = eval(data)', test_id="B307", text="Use of possibly insecure function"):
    return {"errors": [], "results": [{
        "test_id": test_id, "test_name": "blacklist", "issue_text": text, "issue_severity": "MEDIUM",
        "filename": "./app.py", "line_number": line, "code": f"{line} {code}\n",
        "more_info": "https://bandit.readthedocs.io/",
    }]}


def pip_audit_payload():
    vulnerability = {"id": "PYSEC-2019-179", "fix_versions": ["1.0"],
                     "aliases": ["CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"], "description": "DoS"}
    return {"dependencies": [
        {"name": "flask", "version": "0.5", "vulns": [vulnerability, dict(vulnerability)]},
        {"name": "jinja2", "version": "3.1.6", "vulns": []},
    ]}


def trivy_payload():
    return {"SchemaVersion": 2, "Results": [
        {"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2019-1010083", "PkgName": "Flask", "InstalledVersion": "0.5",
            "FixedVersion": "1.0", "Severity": "HIGH", "Title": "flask: DoS"}]},
        {"Target": "config.py", "Class": "secret", "Secrets": [{
            "RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Title": "AWS Access Key ID",
            "StartLine": 3, "Match": "key = " + FAKE_SECRET,
            "Code": {"Lines": [{"Content": FAKE_SECRET}]}}]},
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [
            {"ID": "DS-0002", "Title": "root user", "Severity": "HIGH", "Status": "FAIL",
             "Resolution": "Add USER", "CauseMetadata": {"StartLine": 1}},
            {"ID": "DS-0001", "Title": "passing", "Severity": "LOW", "Status": "PASS"}]},
    ]}


@pytest.fixture
def report_dict():
    """Build a report as the CLI would, from adapter payloads."""
    from pathlib import Path

    from intelligence.dedup import deduplicate
    from intelligence.risk import prioritize
    from scanner.adapters import ADAPTERS
    from scanner.runner import summarize

    counter = {"n": 0}

    def make(payloads, project="demo", statuses=None, scan_id=None, timestamp=None):
        counter["n"] += 1
        statuses = statuses or {}
        context = ScanContext(target=Path(os.sep + "project"))
        findings, scanners = [], {}
        for name, payload in payloads.items():
            status = statuses.get(name, "success")
            if payload is not None:
                findings += ADAPTERS[name]().parse(json.loads(json.dumps(payload)), context).findings
            scanners[name] = {"status": status, "scope": ADAPTERS[name]().scope(context)}
        findings = prioritize(deduplicate(findings))
        return {
            "schema_version": "1.0", "project": project,
            "scan_id": scan_id or f"00000000-0000-4000-8000-{counter['n']:012d}",
            "timestamp": timestamp or f"2026-01-01T00:{counter['n']:02d}:00+00:00",
            "summary": summarize(findings), "scanners": scanners,
            "findings": [f.to_dict() for f in findings],
        }
    return make

import json

import pytest

from scanner.adapters import ADAPTERS
from scanner.adapters.bandit import BanditAdapter
from scanner.adapters.gitleaks import LEAKS_EXIT_CODE, GitleaksAdapter
from scanner.adapters.pip_audit import PipAuditAdapter
from scanner.adapters.trivy import TrivyAdapter
from scanner.base import ScanContext, ScannerFailure
from scanner.models import Category, ScannerStatus, Severity

from conftest import FAKE_PASSWORD, FAKE_SECRET, bandit_payload, gitleaks_item, pip_audit_payload, trivy_payload


def dump(findings):
    return json.dumps([f.to_dict() for f in findings])


def test_gitleaks_parser_never_keeps_secret_or_author(context):
    finding, = GitleaksAdapter().parse([gitleaks_item()], context).findings
    assert (finding.category, finding.file_path, finding.line_number) == (Category.SECRET, "config.py", 3)
    assert finding.severity_source == "secureship_policy"
    assert finding.title == "Potential secret (aws-access-token)"  # not over-redacted
    text = dump([finding])
    assert FAKE_SECRET not in text and "example.com" not in text


def test_gitleaks_skips_excluded_directories(context):
    items = [gitleaks_item(File=".venv/lib/x.py")]
    assert GitleaksAdapter().parse(items, context).findings == []


def test_gitleaks_identical_rules_in_one_file_stay_distinct(context):
    items = [gitleaks_item(StartLine=3), gitleaks_item(StartLine=9)]
    first, second = GitleaksAdapter().parse(items, context).findings
    assert first.fingerprint != second.fingerprint


def test_bandit_parser(context):
    parsed = BanditAdapter().parse(bandit_payload(), context)
    finding, = parsed.findings
    assert (finding.vulnerability_id, finding.severity, finding.file_path) == ("B307", Severity.MEDIUM, "app.py")
    assert parsed.incomplete_reason is None


def test_bandit_withholds_passwords(context):
    payload = bandit_payload(test_id="B105", code=f'PASSWORD = "{FAKE_PASSWORD}"',
                             text=f"Possible hardcoded password: '{FAKE_PASSWORD}'")
    findings = BanditAdapter().parse(payload, context).findings
    assert FAKE_PASSWORD not in dump(findings)


def test_bandit_fingerprint_survives_line_shift(context):
    first, = BanditAdapter().parse(bandit_payload(line=2), context).findings
    moved, = BanditAdapter().parse(bandit_payload(line=40), context).findings
    assert first.fingerprint == moved.fingerprint


def test_bandit_unparsable_file_marks_scan_incomplete(context):
    payload = {"results": [], "errors": [{"filename": "./bad.py", "reason": "syntax error"}]}
    assert "bad.py" in BanditAdapter().parse(payload, context).incomplete_reason


def test_pip_audit_parser_collapses_duplicates_and_invents_no_severity(context):
    finding, = PipAuditAdapter().parse(pip_audit_payload(), context).findings
    assert finding.severity is Severity.UNKNOWN
    assert (finding.affected_package, finding.affected_version, finding.fixed_version) == ("flask", "0.5", "1.0")
    assert "CVE-2019-1010083" in finding.aliases


def test_pip_audit_skipped_dependency_is_not_clean(context):
    payload = {"dependencies": [{"name": "private-pkg", "skip_reason": "not on PyPI"}]}
    assert "private-pkg" in PipAuditAdapter().parse(payload, context).incomplete_reason


def test_trivy_parser(context):
    findings = TrivyAdapter().parse(trivy_payload(), context).findings
    assert sorted(f.category.value for f in findings) == ["dependency", "misconfiguration", "secret"]
    assert FAKE_SECRET not in dump(findings)


def test_trivy_missing_optional_fields(context):
    payload = {"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "p"}]}]}
    finding, = TrivyAdapter().parse(payload, context).findings
    assert finding.fixed_version is None and finding.severity is Severity.UNKNOWN


def test_trivy_clean_report(context):
    assert TrivyAdapter().parse({"SchemaVersion": 2}, context).findings == []


def test_trivy_image_scope(tmp_path):
    context = ScanContext(target=tmp_path, image="app:1")
    assert TrivyAdapter().scope(context) == "trivy:image:app"
    registry = ScanContext(target=tmp_path, image="localhost:5000/team/app:abc123")
    assert TrivyAdapter().scope(registry) == "trivy:image:localhost:5000/team/app"


@pytest.mark.parametrize("name,payload", [("gitleaks", {}), ("trivy", []), ("trivy", {"SchemaVersion": 1})])
def test_wrong_top_level_shape(context, name, payload):
    with pytest.raises(ScannerFailure) as failure:
        ADAPTERS[name]().parse(payload, context)
    assert failure.value.status is ScannerStatus.INVALID_OUTPUT


def fake_adapter(monkeypatch, name, execute):
    adapter = ADAPTERS[name]()
    monkeypatch.setattr("scanner.base.find_executable", lambda *a: "/fake/tool")
    monkeypatch.setattr(adapter, "version", lambda path: "1.0")
    monkeypatch.setattr(adapter, "execute", execute)
    return adapter


@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_missing_executable(monkeypatch, context, name):
    monkeypatch.setattr("scanner.base.find_executable", lambda *a: None)
    result = ADAPTERS[name]().scan(context)
    assert result.status is ScannerStatus.NOT_INSTALLED and result.findings == []


@pytest.mark.parametrize("name", sorted(ADAPTERS))
@pytest.mark.parametrize("stdout", ["not json", '{"unexpected": true}', '"text"'])
def test_invalid_output(monkeypatch, context, output, name, stdout):
    adapter = fake_adapter(monkeypatch, name, lambda p, c: (stdout, output(0, stdout)))
    assert adapter.scan(context).status is ScannerStatus.INVALID_OUTPUT


@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_subprocess_error_is_reported_and_redacted(monkeypatch, context, output, name):
    failed = output(2, "", f"boom token={FAKE_PASSWORD}")
    result = fake_adapter(monkeypatch, name, lambda p, c: ("", failed)).scan(context)
    assert result.status is ScannerStatus.EXECUTION_ERROR
    assert "boom" in result.message and FAKE_PASSWORD not in result.message


def test_gitleaks_exit_one_is_an_error_not_findings(monkeypatch, context, output):
    adapter = fake_adapter(monkeypatch, "gitleaks", lambda p, c: ("[]", output(1, stderr="bad config")))
    assert adapter.scan(context).status is ScannerStatus.EXECUTION_ERROR


def test_gitleaks_leak_exit_code_is_success(monkeypatch, context, output):
    text = json.dumps([gitleaks_item()])
    adapter = fake_adapter(monkeypatch, "gitleaks", lambda p, c: (text, output(LEAKS_EXIT_CODE)))
    result = adapter.scan(context)
    assert result.status is ScannerStatus.SUCCESS and len(result.findings) == 1


@pytest.mark.parametrize("help_text,expected", [
    ("Available Commands:\n  dir         scan directories\n", "dir"),
    ("Available Commands:\n  detect      detect secrets\n", "detect"),
])
def test_gitleaks_chooses_command_by_version(monkeypatch, context, output, help_text, expected):
    calls = []

    def run(argv, timeout, cwd=None):
        calls.append(argv)
        return output(0, help_text)

    monkeypatch.setattr("scanner.adapters.gitleaks.run_process", run)
    GitleaksAdapter().execute("gitleaks", context)
    assert calls[-1][1] == expected and "--redact" in calls[-1]


def test_pip_audit_without_manifest_is_not_clean(monkeypatch, context):
    monkeypatch.setattr("scanner.base.find_executable", lambda *a: "/fake/pip-audit")
    monkeypatch.setattr(PipAuditAdapter, "version", lambda self, path: None)
    result = PipAuditAdapter().scan(context)
    assert result.status is ScannerStatus.EXECUTION_ERROR
    assert "not audited" in result.message


def test_pip_audit_audits_each_requirements_file(monkeypatch, context, output):
    for name in ("requirements.txt", "requirements-dev.txt"):
        (context.target / name).write_text("flask==0.5\n")
    calls = []

    def run(argv, timeout, cwd=None):
        calls.append(argv)
        return output(1, json.dumps(pip_audit_payload()))

    monkeypatch.setattr("scanner.adapters.pip_audit.run_process", run)
    text, _ = PipAuditAdapter().execute("pip-audit", context)
    assert len(calls) == 2 and len(json.loads(text)["dependencies"]) == 4


def test_trivy_rejects_option_like_image(tmp_path):
    with pytest.raises(ScannerFailure):
        TrivyAdapter().execute("trivy", ScanContext(target=tmp_path, image="--help"))

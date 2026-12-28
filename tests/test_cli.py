import json

import pytest

from scanner import cli, runner
from scanner.base import ScannerAdapter
from scanner.models import Category, Finding, ScannerResult, ScannerStatus, Severity


def adapter(name, status=ScannerStatus.SUCCESS, severity=None, boom=False):
    class Fake(ScannerAdapter):
        def execute(self, path, context):
            raise NotImplementedError

        def parse(self, payload, context):
            raise NotImplementedError

        def scan(self, context):
            if boom:
                raise RuntimeError("bug")
            findings = [] if severity is None else [Finding(
                title=f"{name} issue", tool=name, category=Category.SAST, severity=severity,
                fingerprint=name, detected_by=[name], scopes=[name])]
            return ScannerResult(name, status, findings=findings,
                                 message=None if status is ScannerStatus.SUCCESS else "nope")
    Fake.name = Fake.executable = name
    return Fake


@pytest.fixture
def adapters(monkeypatch):
    def install(**definitions):
        for name, options in definitions.items():
            monkeypatch.setitem(runner.ADAPTERS, name.replace("_", "-"),
                                adapter(name.replace("_", "-"), **options))
    install(gitleaks={}, bandit={}, pip_audit={}, trivy={})
    return install


def run(tmp_path, *args):
    out = tmp_path / "out" / "report.json"
    code = cli.main(["--target", str(tmp_path), "--output", str(out), *args])
    return code, json.loads(out.read_text())


def test_clean_scan(adapters, tmp_path):
    code, report = run(tmp_path)
    assert code == 0 and report["status"] == "completed"
    assert report["summary"]["total_findings"] == 0
    assert set(report["scanners"]) == {"gitleaks", "bandit", "pip-audit", "trivy"}


def test_findings_and_severity_totals(adapters, tmp_path):
    adapters(bandit={"severity": Severity.HIGH}, trivy={"severity": Severity.LOW})
    code, report = run(tmp_path)
    assert code == 1
    assert (report["summary"]["total_findings"], report["summary"]["high"], report["summary"]["low"]) == (2, 1, 1)


@pytest.mark.parametrize("severity,fail_on,expected", [
    (Severity.LOW, "high", 0), (Severity.CRITICAL, "high", 1),
    (Severity.UNKNOWN, "critical", 1), (Severity.CRITICAL, "never", 0),
])
def test_fail_on(adapters, tmp_path, severity, fail_on, expected):
    adapters(bandit={"severity": severity})
    assert run(tmp_path, "--fail-on", fail_on)[0] == expected


def test_missing_scanner_never_looks_clean(adapters, tmp_path, capsys):
    adapters(trivy={"status": ScannerStatus.NOT_INSTALLED})
    code, report = run(tmp_path, "--fail-on", "never")
    assert code == 3 and report["status"] == "incomplete"
    assert report["errors"] == [{"scanner": "trivy", "status": "not_installed", "message": "nope"}]
    assert "not complete" in capsys.readouterr().out


def test_adapter_crash_is_contained(adapters, tmp_path):
    adapters(bandit={"boom": True})
    code, report = run(tmp_path)
    assert code == 3 and report["scanners"]["bandit"]["status"] == "execution_error"


def test_select_scanner(adapters, tmp_path):
    _, report = run(tmp_path, "--scanner", "bandit")
    assert list(report["scanners"]) == ["bandit"]


def test_scan_ids_are_unique(adapters, tmp_path):
    assert run(tmp_path)[1]["scan_id"] != run(tmp_path)[1]["scan_id"]


@pytest.mark.parametrize("args", [["--target", "does-not-exist"]])
def test_bad_target(args):
    assert cli.main(args) == 2


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "x"])
def test_bad_timeout(value):
    with pytest.raises(SystemExit) as stop:
        cli.main(["--timeout", value])
    assert stop.value.code == 2


def test_save_requires_database_url(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert cli.main(["--target", str(tmp_path), "--save"]) == 2


def test_save_records_history(adapters, monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'h.db'}")
    adapters(bandit={"severity": Severity.HIGH})
    assert cli.main(["--target", str(tmp_path), "--save", "--fail-on", "never"]) == 0

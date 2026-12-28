import pytest

from scanner.models import Category, Finding, Severity
from scanner.normalizer import normalize_severity, relative_path
from scanner.redaction import MASK, redact

from conftest import FAKE_PASSWORD, FAKE_SECRET


def test_optional_fields_default_to_none():
    finding = Finding(title="t", tool="bandit", category=Category.SAST)
    assert finding.severity is Severity.UNKNOWN
    for name in ("description", "file_path", "line_number", "vulnerability_id", "fixed_version"):
        assert getattr(finding, name) is None


def test_round_trip():
    finding = Finding(title="t", tool="bandit", category=Category.SAST, severity=Severity.LOW)
    assert Finding.from_dict(finding.to_dict()) == finding


@pytest.mark.parametrize("raw,expected", [
    ("CRITICAL", Severity.CRITICAL), ("High", Severity.HIGH), ("MODERATE", Severity.MEDIUM),
    ("low", Severity.LOW), ("informational", Severity.INFO), ("UNKNOWN", Severity.UNKNOWN),
    ("UNDEFINED", Severity.UNKNOWN), ("nonsense", Severity.UNKNOWN), (None, Severity.UNKNOWN),
    (3, Severity.UNKNOWN),
])
def test_severity_normalization(raw, expected):
    assert normalize_severity(raw) is expected


def test_relative_path(tmp_path):
    assert relative_path(str(tmp_path / "a" / "b.py"), tmp_path) == "a/b.py"
    assert relative_path("./a.py", tmp_path) == "a.py"
    assert relative_path(None, tmp_path) is None


@pytest.mark.parametrize("text", [
    f"key {FAKE_SECRET} leaked",
    f"password = '{FAKE_PASSWORD}'",
    f"postgresql://user:{FAKE_PASSWORD}@db:5432/x",
    f"Authorization: Bearer {FAKE_PASSWORD}",
    "-----BEGIN RSA PRIVATE KEY-----\n" + FAKE_PASSWORD,
])
def test_redaction(text):
    cleaned = redact(text)
    assert MASK in cleaned
    assert FAKE_SECRET not in cleaned and FAKE_PASSWORD not in cleaned


def test_redaction_leaves_ordinary_text():
    text = "Upgrade flask to 1.0; see https://example.com/advisory"
    assert redact(text) == text

"""History and REST API. Set TEST_DATABASE_URL to run these on PostgreSQL."""

import os

import pytest
from flask import Flask

from api import register_api
from storage.database import Base

from conftest import FAKE_SECRET, bandit_payload, gitleaks_item, pip_audit_payload, trivy_payload

TOKEN = "test-token-" + "0123456789"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def client(tmp_path):
    url = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    app = Flask(__name__)
    register_api(app, url, TOKEN)
    engine = app.extensions["secureship_sessions"].kw["bind"]
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield app.test_client()
    engine.dispose()


def post(client, report):
    return client.post("/api/scans", json=report, headers=AUTH)


def get(client, path):
    return client.get(path, headers=AUTH).get_json()


def items(client, query=""):
    return get(client, f"/api/projects/1/findings{query}")["items"]


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer é"}])
def test_requires_token(client, headers):
    assert client.get("/api/projects", headers=headers).status_code == 401


@pytest.mark.parametrize("token", ["", "short", "é" * 20])
def test_refuses_weak_token(monkeypatch, token):
    monkeypatch.delenv("SECURESHIP_API_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        register_api(Flask(__name__), "sqlite://", token)


def test_lifecycle_detected_resolved_reopened(client, report_dict):
    first = post(client, report_dict({"bandit": bandit_payload()}))
    assert first.status_code == 201 and first.get_json()["new_count"] == 1
    clean = post(client, report_dict({"bandit": {"results": [], "errors": []}})).get_json()
    assert clean["resolved_count"] == 1
    again = post(client, report_dict({"bandit": bandit_payload(line=30)})).get_json()
    assert again["new_count"] == 0
    detail = get(client, "/api/findings/1")
    assert [e["kind"] for e in detail["history"]] == ["detected", "resolved", "reopened"]
    assert detail["status"] == "open"


@pytest.mark.parametrize("status", ["not_installed", "timeout", "execution_error", "invalid_output"])
def test_failed_scanner_resolves_nothing(client, report_dict, status):
    post(client, report_dict({"bandit": bandit_payload()}))
    body = post(client, report_dict({"bandit": None}, statuses={"bandit": status})).get_json()
    assert body["resolved_count"] == 0 and body["status"] == "failed"
    assert items(client)[0]["status"] == "open"


def test_unselected_scanner_resolves_nothing(client, report_dict):
    post(client, report_dict({"bandit": bandit_payload()}))
    body = post(client, report_dict({"gitleaks": []})).get_json()
    assert body["resolved_count"] == 0


def test_finding_from_two_tools_needs_both_to_clear_it(client, report_dict):
    empty = {"SchemaVersion": 2}
    post(client, report_dict({"pip-audit": pip_audit_payload(), "trivy": trivy_payload()}))
    only_trivy = post(client, report_dict({"trivy": empty})).get_json()
    dependency = items(client, "?category=dependency")[0]
    assert dependency["status"] == "open" and only_trivy["resolved_count"] == 2  # trivy-only ones
    post(client, report_dict({"pip-audit": {"dependencies": []}, "trivy": empty}))
    assert items(client, "?category=dependency")[0]["status"] == "resolved"


def test_merged_secret_keeps_identity_when_one_tool_is_absent(client, report_dict):
    post(client, report_dict({"gitleaks": [gitleaks_item()], "trivy": trivy_payload()}))
    total = get(client, "/api/projects/1/findings")["total"]
    body = post(client, report_dict({"trivy": trivy_payload()})).get_json()
    assert body["new_count"] == 0 and get(client, "/api/projects/1/findings")["total"] == total


def test_new_secret_does_not_inherit_a_triage_decision(client, report_dict):
    post(client, report_dict({"gitleaks": [gitleaks_item(StartLine=3)]}))
    client.patch("/api/findings/1", json={"status": "false_positive", "note": "dummy"}, headers=AUTH)
    both = [gitleaks_item(StartLine=2), gitleaks_item(StartLine=3)]
    assert post(client, report_dict({"gitleaks": both})).get_json()["new_count"] == 1
    assert [f["line_number"] for f in items(client, "?status=open")] == [2]


def test_triage_survives_rescans(client, report_dict):
    post(client, report_dict({"bandit": bandit_payload()}))
    url = "/api/findings/1"
    assert client.patch(url, json={"status": "false_positive"}, headers=AUTH).status_code == 400
    assert client.patch(url, json={"status": "resolved", "note": "x"}, headers=AUTH).status_code == 400
    done = client.patch(url, json={"status": "accepted_risk", "note": "reviewed"}, headers=AUTH)
    assert done.status_code == 200
    post(client, report_dict({"bandit": bandit_payload()}))
    assert get(client, url)["status"] == "accepted_risk"
    assert get(client, "/api/projects")[0]["open_findings"] == 0


def test_metrics_and_filters(client, report_dict):
    post(client, report_dict({"bandit": bandit_payload(), "gitleaks": [gitleaks_item()]}))
    post(client, report_dict({"bandit": {"results": [], "errors": []}, "gitleaks": [gitleaks_item()]}))
    metrics = get(client, "/api/projects/1/metrics")
    assert metrics["open_total"] == 1 and metrics["by_severity"]["high"] == 1
    assert metrics["mean_hours_to_resolve"] is not None
    assert [p["new_count"] for p in metrics["trend"]] == [2, 0]
    assert len(items(client, "?status=resolved")) == 1
    assert len(items(client, "?q=aws")) == 1
    assert items(client, "?q=%25") == []
    assert client.get("/api/projects/1/findings?severity=bad", headers=AUTH).status_code == 400
    assert client.get("/api/projects/9/metrics", headers=AUTH).status_code == 404


def test_duplicate_and_stale_reports_are_rejected(client, report_dict):
    newer = report_dict({"bandit": bandit_payload()}, timestamp="2026-05-01T00:00:00+00:00")
    assert post(client, newer).status_code == 201
    assert post(client, newer).status_code == 409
    older = report_dict({"bandit": bandit_payload()}, timestamp="2026-04-01T00:00:00+00:00")
    assert post(client, older).status_code == 409


@pytest.mark.parametrize("change", [
    {"schema_version": "9"}, {"project": ""}, {"project": 5}, {"scan_id": "x"}, {"timestamp": "yesterday"},
    {"timestamp": "2026-01-01T00:00:00"}, {"scanners": {}}, {"scanners": {"bandit": {"status": "ok"}}},
    {"findings": "none"}, {"findings": [5]}, {"findings": [{"title": "t"}]},
])
def test_invalid_reports(client, report_dict, change):
    report = dict(report_dict({"bandit": bandit_payload()}), **change)
    assert post(client, report).status_code == 400
    assert get(client, "/api/projects") == []  # nothing half-written


def test_server_redacts_and_rescores(client, report_dict):
    report = report_dict({"bandit": bandit_payload()})
    report["findings"][0].update(description=f"key {FAKE_SECRET}", risk_score=0, priority="P4")
    post(client, report)
    finding = items(client)[0]
    assert FAKE_SECRET not in finding["description"] and finding["risk_score"] == 45


def test_non_json_body(client):
    assert client.post("/api/scans", data="x", headers=AUTH).status_code == 400


def test_app_without_database_has_no_api():
    from app import app

    assert app.test_client().get("/api/projects").status_code == 404

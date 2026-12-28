"""Check analytics inputs, attribution, and separation across dashboard entry points."""
import json
from datetime import datetime, timezone

import pytest

from src.ui import security_analytics as analytics
from src.ui.defense_workflow import save_run
from src.ui.replay import load_fixture
from src.workload import ipsec_evidence

NOW = datetime(2026, 12, 28, 10, tzinfo=timezone.utc).timestamp()


def stamp(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def record(at, event, source, data):
    return {"ts": stamp(NOW + at), "event_type": event, "source": source, "data": data}


def values(report):
    return {item["label"]: item["value"] for item in report["metrics"]}


def test_live_analytics_excludes_synthetic_and_pairs_outcomes(tmp_path):
    path = tmp_path / "events.jsonl"
    raw = load_fixture("DNS_SPOOF_MITM")
    raw.update(alert_id="ALERT-LAB-01", timestamp_utc=stamp(NOW - 20))
    for field in ("source", "replay", "incident_id"):
        del raw[field]
    alert = record(-20, "alert", "sensor", raw)
    refs = {"policy_id": "POL-LAB-01", "alert_ref": "ALERT-LAB-01"}
    failed = record(-15, "health_check", "verifier",
                    {**refs, "probe_mode": "active", "passed": False, "rollback_triggered": True})
    rows = [
        alert, alert,
        record(-19, "alert", "sensor", {**raw, "replay": False, "source": "fixture", "alert_id": "REPLAY-FIXTURE"}),
        record(-18, "triage", "orchestrator", refs),
        record(-17, "enforcement", "enforcer", {**refs, "mac_isolation": True}),
        record(-16, "health_check", "verifier", {**refs, "probe_mode": "simulated", "passed": True}),
        failed, failed,
        record(-10, "health_check", "verifier", {**refs, "probe_mode": "active", "passed": True}),
        record(-9, "health_check", "verifier", {"probe_mode": "active", "passed": True, "policy_id": "TEST-01"}),
        record(-8, "ipsec_evidence", "dashboard", {"http_status": 200, "latency_ms": 9.0, "esp_directions": 2}),
        record(-7, "ipsec_evidence", "dashboard", {"http_status": 500, "latency_ms": 20, "esp_directions": 0}),
        record(-90000, "ipsec_evidence", "dashboard", {"http_status": 200, "latency_ms": 99, "esp_directions": 2}),
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    report = analytics.live_analytics(path, NOW, 24)
    assert values(report) == {
        "Live alerts": 1, "Alert-to-triage delay": 2000, "Verifier pass rate": 50,
        "Sampled HTTP success": 50, "Bidirectional ESP evidence": 50,
        "Successful HTTP latency": 9, "Verified defense success": 0,
        "Observed rollback rate": 100, "Mean recovery time": 5000,
    }
    assert sum(bucket["HTTP checks"] for bucket in report["trend"]) == 2
    assert values(analytics.live_analytics(path, NOW, 168))["Sampled HTTP success"] == pytest.approx(200 / 3)


def test_absent_and_unlinked_recovery_are_unavailable(tmp_path):
    path = tmp_path / "events.jsonl"
    assert values(analytics.live_analytics(path, NOW, 24))["Mean recovery time"] is None
    refs = {"policy_id": "POL-LAB-01", "alert_ref": "ALERT-LAB-01", "probe_mode": "active"}
    rows = [
        record(-15, "enforcement", "enforcer", {**refs, "mac_isolation": True}),
        record(-14, "health_check", "verifier", {**refs, "passed": False, "rollback_triggered": True}),
        record(-10, "health_check", "verifier", {**refs, "alert_ref": "ALERT-OTHER", "passed": True}),
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    result = values(analytics.live_analytics(path, NOW, 24))
    assert result["Observed rollback rate"] == 100 and result["Mean recovery time"] is None


def test_replay_recall_uses_counts_and_supports_old_reports(tmp_path):
    path = tmp_path / "benchmark.json"
    report = {"classes": {
        "DNS_SPOOF_MITM": {"hits": 1, "trials": 2, "replay_mttd_ms": 0.5},
        "UDP_FLOOD": {"hits": 8, "trials": 8, "replay_mttd_ms": None},
    }}
    path.write_text(json.dumps(report))
    result = analytics.replay_analytics(path, tmp_path / "missing-ablation.json")
    assert values(result) == {"Detector recall": 90}
    assert any("no benign-control counts" in note for note in result["notices"])
    path.write_text(json.dumps({**report, "benign_controls": 40, "false_positives": 2}))
    assert values(analytics.replay_analytics(path, tmp_path / "missing-ablation.json"))["Detector false-positive rate"] == 5


def test_simulated_workflows_ignore_live_preview_and_out_of_window(tmp_path):
    workflows, failures = tmp_path / "workflows.db", tmp_path / "failures.db"
    fields = {"mode": "assisted", "started_at": stamp(NOW - 30), "scope": "fixture"}
    save_run(workflows, {**fields, "id": "one", "status": "Simulated response kept"})
    save_run(workflows, {**fields, "id": "two", "status": "Simulated recovery verified"})
    save_run(workflows, {**fields, "id": "three", "status": "Awaiting approval"})
    save_run(workflows, {**fields, "id": "four", "status": "Simulated response kept", "scope": "live"})
    save_run(workflows, {**fields, "id": "five", "status": "Simulated recovery unconfirmed",
                         "scope": "simulation", "started_at": stamp(NOW - 100000)})
    result = values(analytics.simulated_analytics(workflows, failures, NOW, 24))
    assert result == {"Completed workflow simulations": 2, "Workflow rollback rate": 50,
                      "Simulated recovery verified": 100, "Standalone demo rollbacks": 0}


def test_api_publishes_only_explicit_http_measurements(tmp_path, monkeypatch):
    pytest.importorskip("flask")
    from src.ui.dashboard_api import create_app

    app = create_app()
    events = tmp_path / "events.jsonl"
    app.config.update(TESTING=True, EVENTS=events, DETECTORS=tmp_path / "detectors.json",
                      ABLATION=tmp_path / "ablation.json", FAILURES=tmp_path / "failures.db",
                      DEFENSE_WORKFLOWS=tmp_path / "workflows.db")
    obs = ipsec_evidence.Observation(200, 9.0, datetime.now(timezone.utc), {}, {})
    monkeypatch.setattr(ipsec_evidence, "collect_evidence", lambda: obs)
    client = app.test_client()
    assert client.get("/api/analytics?source=live&hours=no").status_code == 400
    assert client.post("/api/ipsec-evidence", json={}).status_code == 200
    live = client.get("/api/analytics?source=live&hours=24").json
    assert values(live)["Sampled HTTP success"] == 100
    assert values(live)["Bidirectional ESP evidence"] == 0
    replay = client.get("/api/analytics?source=replay").json
    simulated = client.get("/api/analytics?source=simulated").json
    assert replay["metrics"] == [] and values(simulated)["Completed workflow simulations"] == 0
    assert set(json.loads(events.read_text())["data"]) == {"http_status", "latency_ms", "esp_directions"}


def test_streamlit_analytics_source_switching(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("TEST_ANALYTICS", str(tmp_path))
    (tmp_path / "detectors.json").write_text(json.dumps({
        "classes": {"UDP_FLOOD": {"hits": 1, "trials": 1, "replay_mttd_ms": 0.3}}
    }))
    view = AppTest.from_string("""
import os
from pathlib import Path
from src.ui.analytics_view import render_analytics
base = Path(os.environ["TEST_ANALYTICS"])
render_analytics(events=base / "events.jsonl", detectors=base / "detectors.json",
                 workflows=base / "workflows.db", ablation=base / "ablation.json",
                 failures=base / "failures.db", class_labels={})
""").run()
    assert not view.exception
    assert any(metric.label == "Live alerts" for metric in view.metric)
    view.radio[0].set_value("Replay").run()
    assert [metric.label for metric in view.metric] == ["Detector recall"]
    view.radio[0].set_value("Simulated").run()
    assert any(metric.label == "Completed workflow simulations" for metric in view.metric)
    assert not view.exception

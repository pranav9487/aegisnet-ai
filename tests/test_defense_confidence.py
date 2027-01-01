"""Verify saved evidence, approval thresholds, and dashboard presentation."""
import json
from pathlib import Path
import subprocess

import pytest
from jsonschema import validate
from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.ui.defense_confidence import assess_confidence, score_band
from src.ui.replay import replay_alert

ROOT = Path(__file__).resolve().parents[1]
ROUTE = "/api/defense-workflows"
SCHEMA = json.loads((ROOT / "schemas/DefenseConfidence-v1.json").read_text())


@pytest.mark.parametrize(("score", "band"), [
    (0, "Record and reassess"), (39, "Record and reassess"),
    (40, "Increase monitoring"), (69, "Increase monitoring"),
    (70, "Operator approval required"), (89, "Operator approval required"),
    (90, "Automatic simulation eligible"), (100, "Automatic simulation eligible"),
])
def test_score_boundaries(score, band):
    assert score_band(score) == band


@pytest.fixture
def client(tmp_path, monkeypatch):
    def forbid_process(*args, **kwargs):
        pytest.fail("Confidence workflow tried to start a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbid_process)
    app = create_app()
    app.config.update(DEFENSE_WORKFLOWS=tmp_path / "workflow.db", EVENTS=tmp_path / "events.jsonl")
    return app.test_client()


def saved(client, ref, mode="autonomous", scope="fixture"):
    result = client.post(ROUTE, json={"ref": ref, "scope": scope, "mode": mode, "scenario": "Healthy connection"})
    assert result.status_code == 201, result.json
    run = result.json["run"]
    confidence = run["confidence"]
    validate(confidence, SCHEMA)
    assert confidence["score"] == sum(row["points"] for row in confidence["factors"])
    return run


def approve(client, run):
    return client.post(f"{ROUTE}/{run['id']}/decision", json={"decision": "approve", "confirm": True})


def test_saved_udp_is_automatic_only_in_autonomous_mode(client):
    auto = saved(client, "UDP_FLOOD")
    assisted = saved(client, "UDP_FLOOD", mode="assisted")
    monitor = saved(client, "UDP_FLOOD", mode="monitor")
    assert auto["confidence"]["score"] == 100 and auto["status"] == "Simulated response kept"
    assert assisted["status"] == "Awaiting approval" and monitor["status"] == "Observed"
    assert auto["confidence"] == assisted["confidence"] == monitor["confidence"]
    assert approve(client, assisted).json["run"]["status"] == "Simulated response kept"
    assert approve(client, monitor).status_code == 409


def test_saved_dns_requires_approval_and_loses_eligibility_without_rules(client, tmp_path):
    pending = saved(client, "DNS_SPOOF_MITM")
    assert pending["confidence"]["score"] == 80 and pending["status"] == "Awaiting approval"
    assert "Defense" not in {stage["name"] for stage in pending["stages"]}
    client.application.config["RULES"] = tmp_path / "empty"
    changed = approve(client, pending).json["run"]
    assert changed["status"] == "Plan changed"
    assert "Defense" not in {stage["name"] for stage in changed["stages"]}
    withheld = saved(client, "DNS_SPOOF_MITM", mode="assisted")
    assert withheld["confidence"]["score"] == 65 and withheld["status"] == "Increase monitoring"
    assert approve(client, withheld).status_code == 409


def test_saved_tcp_score_does_not_create_a_policy(client):
    run = saved(client, "TCP_SESSION_HIJACK", scope="simulation")
    assert run["confidence"]["score"] == 50
    assert run["status"] == "No eligible response" and approve(client, run).status_code == 409


def test_unsupplied_detector_measurement_earns_no_points():
    alert = replay_alert("UDP_FLOOD")
    alert["metric_value"] = None
    score = assess_confidence(alert, [], validated=False, impact=None)
    assert score["score"] == 0 and score["band"] == "Record and reassess"


def test_streamlit_saved_incidents_use_the_same_approval_flow(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DEFENSE_WORKFLOWS_FILE", str(tmp_path / "workflow.db"))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=15).run()
    selector = next(widget for widget in app.selectbox if widget.label == "Saved incident")
    workflow_mode = next(widget for widget in app.radio if widget.label == "Workflow mode")
    selector.set_value("DNS_SPOOF_MITM")
    workflow_mode.set_value("Autonomous")
    next(button for button in app.button if button.label == "Run workflow").click().run()
    assert not app.exception
    assert next(metric.value for metric in app.metric if metric.label == "Evidence score") == "80/100"
    assert any("Awaiting approval" in entry.value for entry in app.markdown)
    next(button for button in app.button if button.label == "Approve simulation").click().run()
    assert not app.exception
    assert any("Simulated response kept" in entry.value for entry in app.markdown)

    next(widget for widget in app.selectbox if widget.label == "Saved incident").set_value("UDP_FLOOD")
    next(button for button in app.button if button.label == "Run workflow").click().run()
    assert not app.exception
    assert next(metric.value for metric in app.metric if metric.label == "Evidence score") == "100/100"
    assert not any(button.label == "Approve simulation" for button in app.button)

"""Check the offline evaluation boundary, failures, and dashboard entry points."""
import json
import socket
import subprocess

import pytest

from src.agents import orchestrator
from src.enforcer.verifier import ActiveHealthVerifier
from src.sensor.offline_trials import DetectorTrial
from src.ui import evaluation_center as evaluation
from src.ui.event_normalizer import METRICS

RULES = evaluation.ROOT / "data/raw_rules"


def test_evaluation_checks_all_sources_without_live_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Offline evaluation attempted a live operation.")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(orchestrator.AegisNetOrchestrator, "run", forbidden)
    monkeypatch.setattr(ActiveHealthVerifier, "async_probe", forbidden)
    monkeypatch.setattr("src.events.emit_event", forbidden)
    report = evaluation.evaluate_offline(RULES)

    assert report["passed"]
    assert [row["attack_class"] for row in report["detectors"]] == list(METRICS)
    assert report["summary"] == {
        "detections": 140, "detector_trials": 140, "benign_alerted": 0, "benign_cases": 140,
        "policy_passed": 11, "policy_checks": 11, "recovery_passed": 3, "recovery_checks": 3,
    }
    assert all(row["valid"] == row["rule_matches"] == 20 for row in report["detectors"])
    probe = {row["scenario"]: row for row in report["recovery"]}
    assert probe["Healthy connection"]["policy_active"]
    assert probe["High latency"]["rollback"] and probe["High latency"]["follow_up_passed"]
    assert probe["Packet loss"]["rollback"] and probe["Packet loss"]["follow_up_passed"]
    assert "key_material_hex" not in json.dumps(report)


def test_detector_loss_and_benign_alert_do_not_pass(monkeypatch):
    original = evaluation.paired_trials

    def regressed(engine, count, rng):
        trials = original(engine, count, rng)
        if engine == "DNS_INVARIANT":
            for _ in range(3):
                next(trials)
                yield DetectorTrial(None, None, True)
        yield from trials

    monkeypatch.setattr(evaluation, "paired_trials", regressed)
    report = evaluation.evaluate_offline(RULES)
    assert not report["passed"]
    dns = next(row for row in report["detectors"] if row["attack_class"] == "DNS_SPOOF_MITM")
    assert dns["recall_pct"] == 85 and dns["benign_alerted"] == 3 and not dns["passed"]


def test_history_retains_recent_reports(tmp_path, monkeypatch):
    path = tmp_path / "evaluation.db"
    monkeypatch.setattr(evaluation, "HISTORY_LIMIT", 2)
    monkeypatch.setattr(evaluation, "_checkout_revision", lambda: "abc123")
    ids = iter(["one", "two", "three"])
    monkeypatch.setattr(evaluation, "evaluate_offline", lambda _: {"id": next(ids), "passed": True})
    assert evaluation.evaluation_history(path) == []
    for _ in range(3):
        evaluation.run_evaluation(path, RULES)
    history = evaluation.evaluation_history(path)
    assert [run["id"] for run in history] == ["three", "two"]
    assert all(run["revision"] == "abc123" for run in history)


def test_react_api_runs_and_lists_only_fixed_evaluations(tmp_path, monkeypatch):
    pytest.importorskip("flask")
    from src.ui.dashboard_api import create_app

    monkeypatch.setattr(evaluation, "_checkout_revision", lambda: "example")
    path = tmp_path / "evaluation.db"
    events = tmp_path / "events.jsonl"
    app = create_app()
    app.config.update(TESTING=True, EVALUATIONS=path, EVENTS=events)
    client = app.test_client()
    assert client.get("/api/evaluation").json["runs"] == []
    assert client.post("/api/evaluation", json={"trials": 5000}).status_code == 400
    assert client.post("/api/evaluation", json={}, headers={"Origin": "https://invalid.example"}).status_code == 403
    response = client.post("/api/evaluation", json={})
    assert response.status_code == 201
    report = response.json["run"]
    assert report["passed"] and report["revision"] == "example"
    assert client.get("/api/evaluation").json["runs"] == [report]
    assert not events.exists()


def test_streamlit_button_uses_shared_history(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    path = tmp_path / "evaluation.db"
    monkeypatch.setattr(evaluation, "_checkout_revision", lambda: "example")
    app = AppTest.from_string(f"""
from pathlib import Path
from src.ui.evaluation_view import render_evaluation
render_evaluation(Path({str(path)!r}), Path({str(RULES)!r}), {{}})
""").run()
    assert not app.exception
    assert not path.exists()
    app.button[0].click().run()
    assert not app.exception
    assert app.success[0].value == "Evaluation passed"
    assert [(item.label, item.value) for item in app.metric] == [
        ("Detector hits", "140/140"), ("Benign cases flagged", "0/140"),
        ("Policy safety checks passed", "11/11"), ("Simulated recovery checks passed", "3/3"),
    ]
    assert len(evaluation.evaluation_history(path)) == 1
    app.run()
    assert len(evaluation.evaluation_history(path)) == 1

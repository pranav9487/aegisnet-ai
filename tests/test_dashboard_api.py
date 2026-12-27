import json
import subprocess
from unittest.mock import patch

import pytest

pytest.importorskip("flask")

from src.ui.dashboard_api import create_app
from src.ui.replay import REPLAY_CLASSES, load_fixture


@pytest.fixture
def app(tmp_path):
    api = create_app()
    api.config.update(
        TESTING=True,
        EVENTS=tmp_path / "events.jsonl",
        DETECTORS=tmp_path / "extended.json",
        ABLATION=tmp_path / "ablation.json",
    )
    return api


def test_feed_waits_and_skips_replay_and_incomplete_records(app):
    client = app.test_client()
    assert client.get("/api/incidents").json == {"alerts": [], "feed_status": "waiting"}

    fixture = load_fixture("DNS_SPOOF_MITM")
    live = {**fixture, "alert_id": "LIVE-1", "replay": False, "key_hex": "private"}
    wrapped = {"event_type": "alert", "data": live}
    app.config["EVENTS"].write_text(
        json.dumps(wrapped) + "\n" + json.dumps(wrapped) + "\n" + json.dumps(fixture)
        + "\ninvalid\n" + json.dumps({**live, "alert_id": "PARTIAL"}),
        encoding="utf-8",
    )
    response = client.get("/api/incidents")
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json["feed_status"] == "ready"
    alert, = response.json["alerts"]
    assert alert["id"] == "LIVE-1"
    assert alert["attack_class"] == "DNS_SPOOF_MITM"
    assert alert["technique"] == "T1557"
    assert "private" not in response.get_data(as_text=True)


def test_topology_and_missing_benchmarks(app):
    client = app.test_client()
    assert client.get("/api/health").json == {"status": "ok"}
    assert len(client.get("/api/topology").json["nodes"]) == 5
    assert client.get("/api/benchmarks").json == {"detectors": [], "ablation": None}


def test_benchmark_projects_summary_only(app):
    app.config["DETECTORS"].write_text(json.dumps({"classes": {
        "UDP_FLOOD": {"hits": 19, "trials": 20, "recall_pct": 95, "replay_mttd_ms": 1}
    }}), encoding="utf-8")
    app.config["ABLATION"].write_text(json.dumps({"case_count": 29, "methods": {
        key: {"summary": {"guarded_response_correct": 19}, "cases": ["private"]}
        for key in ("rule_only", "vector_top_k", "diverse_symbolic")
    }}), encoding="utf-8")
    response = app.test_client().get("/api/benchmarks")
    assert response.json["detectors"][0]["recall_pct"] == 95
    assert response.json["ablation"]["methods"][2] == {"name": "SERA-IDS", "correct": 19}
    assert "private" not in response.get_data(as_text=True)


@pytest.mark.parametrize("scenario", sorted(REPLAY_CLASSES))
def test_saved_replay_returns_validated_dry_run_without_execution(app, scenario):
    with patch.object(subprocess, "run", side_effect=AssertionError("unexpected command")) as runner:
        response = app.test_client().get(f"/api/replays/{scenario}")
    assert response.status_code == 200
    assert response.json["mode"] == "dry_run"
    assert response.json["alert"]["id"].startswith("REPLAY-")
    assert response.json["alert"]["attack_class"] == scenario
    assert response.json["actions"]
    assert "dry_run" not in response.json["alert"]
    runner.assert_not_called()


def test_live_attack_and_invalid_replay_do_not_run(app, monkeypatch):
    client = app.test_client()
    assert client.get("/api/replays/TCP_SESSION_HIJACK").status_code == 404
    assert client.get("/api/replays/ARP_POISON_MITM").status_code == 404
    from src.ui import replay
    monkeypatch.setattr(replay, "FIXTURE_DIR", app.config["EVENTS"].parent)
    assert client.get("/api/replays/UDP_FLOOD").status_code == 422

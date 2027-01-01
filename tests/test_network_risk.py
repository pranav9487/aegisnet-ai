"""Verify saved risk, provenance, response timing, and both dashboard entry points."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

import pytest
from jsonschema import validate
from streamlit.testing.v1 import AppTest

from src.memory.network_graph import NetworkGraph
from src.ui.dashboard_api import create_app
from src.ui.network_risk import network_risk
from src.ui.replay import load_fixture

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/NetworkRisk-v1.json").read_text())
NOW = 1_800_000_000
DNS = "DNS_SPOOF_MITM"
ATTACKER = "172.28.0.66"
MAC = "02:42:ac:1c:00:42"


def assess(path, phase="observed", source="recorded", now=NOW):
    result = network_risk(path, NetworkGraph(ROOT / "data/topology_graph.json"),
                          source=source, hours=24, phase=phase, now=now)
    validate(result, SCHEMA)
    return result


def device(result, node=ATTACKER):
    return next(row for row in result["nodes"] if row["id"] == node)


def test_saved_incidents_and_modeled_response_are_distinct(tmp_path):
    path = tmp_path / "does-not-exist.jsonl"
    original = assess(path, source="saved")
    modeled = assess(path, source="saved", phase="modeled", now=NOW + 500)
    assert original["as_of"] == modeled["as_of"]
    assert [len(original["nodes"]), len(original["edges"])] == [5, 6]
    assert original["overall"] == device(original)["score"] == 80
    assert modeled["overall"] == device(modeled)["score"] == 67
    assert original["unattributed"] == modeled["unattributed"]
    assert original["unattributed"]["score"] == 53 and original["unattributed"]["count"] == 2
    assert all(row["score"] == 0 and row["level"] == "No recent evidence"
               for row in modeled["nodes"] if row["id"] != ATTACKER)
    assert {item["ref"] for item in device(modeled)["incidents"] if item["response"] == "Simulated containment"} == {
        "REPLAY-DNS-01",
    }
    assert original["trend"][:5] == modeled["trend"][:5]
    assert original["trend"][-1]["scores"][ATTACKER] > modeled["trend"][-1]["scores"][ATTACKER]
    assert not path.exists()


def alerted(ref, attack=DNS, at=NOW - 600, **overrides):
    data = load_fixture(attack)
    for key in ("source", "replay", "incident_id"):
        data.pop(key)
    return {"event_type": "alert", "source": "sensor", "data": {
        **data, "alert_id": ref, "timestamp_utc": datetime.fromtimestamp(at, timezone.utc).isoformat(), **overrides,
    }}


def response(kind, source, at, **fields):
    return {"event_type": kind, "source": source,
            "ts": datetime.fromtimestamp(at, timezone.utc).isoformat(), "data": fields}


def save(path, *rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows) + '{"incomplete":')


def test_recorded_risk_deduplicates_and_does_not_assign_aggregate_activity(tmp_path):
    path = tmp_path / "events.jsonl"
    dns = alerted("ALERT-1")
    save(path, dns, dns, alerted("ALERT-2", at=NOW - 1200),
         alerted("ALERT-3", attack="UDP_FLOOD", severity="CRITICAL"),
         alerted("ALERT-FUTURE", at=NOW + 1), alerted("ALERT-OLD", at=NOW - 88000),
         alerted("REPLAY-1", severity="CRITICAL"), alerted("ALERT-DEMO", simulated=True),
         alerted("ALERT-4", layer4_state={"src_ip": "172.28.0.10"}))
    result = assess(path)
    assert device(result)["count"] == 2 and device(result)["score"] == 40
    assert {row["ref"] for row in device(result)["incidents"] if row["counted"]} == {"ALERT-1"}
    assert result["unattributed"]["count"] == 2
    # A critical UDP alert plus an unattributed high-severity DNS alert exceeds the cap.
    assert {row["severity"] for row in result["unattributed"]["incidents"]} == {"HIGH", "CRITICAL"}
    assert result["overall"] == result["unattributed"]["score"] == 100
    assert device(result, "172.28.0.10")["count"] == 0
    assert device(assess(path, now=NOW + 43200))["score"] < device(result)["score"]
    assert device(assess(path, now=NOW + 86400))["score"] == 0


def test_recorded_isolation_requires_a_matching_node_and_active_pass_then_honors_rollback(tmp_path):
    path = tmp_path / "events.jsonl"
    dns = alerted("ALERT-1")
    applied = response("enforcement", "enforcer", NOW - 500, alert_ref="ALERT-1", policy_id="POL-1",
                       mac_isolation=True, target_attacker_mac=MAC)
    checked = response("health_check", "verifier", NOW - 490, policy_id="POL-1",
                       probe_mode="active", passed=True, http_ok=True)
    save(path, dns, applied, checked)
    verified = device(assess(path))
    assert verified["score"] == 20
    assert verified["incidents"][0]["response"] == "Recorded isolation and passing probe"
    before_probe = device(assess(path, now=NOW - 495))
    assert before_probe["score"] == 40
    kicked = response("rollback", "enforcer", NOW - 440, reason="atomic_rollback_triggered")
    for invalid in [
        (applied, {**checked, "data": {**checked["data"], "simulated": True}}),
        ({**applied, "data": {**applied["data"], "target_attacker_mac": "02:42:ac:1c:00:10"}}, checked),
        (applied, checked, kicked),
        (applied, checked, response("health_check", "verifier", NOW - 450, policy_id="POL-1",
                                    passed=False, probe_mode="active")),
        (applied, checked, response("health_check", "verifier", NOW - 450, policy_id="POL-1", alert_ref="OTHER",
                                    passed=True, http_ok=True, probe_mode="active")),
    ]:
        save(path, dns, *invalid)
        assert device(assess(path))["score"] == 40


def test_api_is_read_only_and_validates_risk_options(tmp_path, monkeypatch):
    def forbid_docker(*args, **kwargs):
        pytest.fail("Risk heatmap attempted a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbid_docker)
    app = create_app()
    path = tmp_path / "events.jsonl"
    app.config["EVENTS"] = path
    client = app.test_client()
    response = client.get("/api/topology/risk?source=saved&phase=modeled")
    assert response.status_code == 200 and response.json == assess(path, source="saved", phase="modeled")
    assert client.get("/api/topology/risk?source=recorded").json["feed"] == "Waiting for event log"
    assert client.get("/api/topology/risk?source=recorded&phase=modeled").status_code == 400
    assert client.get("/api/topology/risk?hours=-1").status_code == 400
    assert not path.exists()


def test_streamlit_topology_shows_and_updates_saved_heatmap(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(ROOT / "src/ui/pages/1_Topology.py"), default_timeout=15).run()
    assert not app.exception
    assert next(metric.value for metric in app.metric if metric.label == "Overall risk") == "80/100"
    next(item for item in app.checkbox if item.label == "Show simulated DNS containment").check().run()
    assert not app.exception
    assert next(metric.value for metric in app.metric if metric.label == "Overall risk") == "67/100"
    picker = next(widget for widget in app.selectbox if widget.label == "Inspect risk evidence")
    picker.set_value("unattributed").run()
    assert not app.exception
    assert set(app.dataframe[0].value["Detector"]) == {"MAC flooding", "UDP flooding"}

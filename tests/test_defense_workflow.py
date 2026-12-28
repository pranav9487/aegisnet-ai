"""Exercise all workflow modes through the local dashboard API."""
import json
import subprocess

import pytest

pytest.importorskip("flask")

from src.ui.dashboard_api import create_app
from src.ui.defense_workflow import decide_run
from src.ui.replay import load_fixture

ROUTE = "/api/defense-workflows"


@pytest.fixture
def client(tmp_path, monkeypatch):
    def forbid_process(*args, **kwargs):
        pytest.fail("A dashboard workflow tried to start a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbid_process)
    app = create_app()
    app.config.update(TESTING=True, DEFENSE_WORKFLOWS=tmp_path / "workflow.db",
                      EVENTS=tmp_path / "events.jsonl")
    return app.test_client()


def start(client, mode="autonomous", ref="DNS_SPOOF_MITM", scenario="Healthy connection", scope="fixture"):
    response = client.post(ROUTE, json={"mode": mode, "scope": scope, "ref": ref, "scenario": scenario})
    assert response.status_code == 201, response.json
    return response.json["run"]


def test_modes_and_explicit_approval(client):
    monitor = start(client, mode="monitor")
    assert monitor["status"] == "Observed"
    assert monitor["impact"]["verdict"] == "Review"
    assert monitor["actions"] == ["EBTABLES_DROP_UDP_SRC_PORT"]
    assert monitor["rules"] and "Defense" not in {stage["name"] for stage in monitor["stages"]}

    pending = start(client, mode="assisted", scenario="High latency")
    assert pending["status"] == "Awaiting approval"
    route = f"{ROUTE}/{pending['id']}/decision"
    assert client.post(route, json={"decision": "approve"}).status_code == 400
    approved = client.post(route, json={"decision": "approve", "confirm": True}).json["run"]
    assert approved["status"] == "Simulated recovery verified"
    assert [stage["name"] for stage in approved["stages"]][-3:] == [
        "Post-policy health", "Rollback", "Recovery verification"
    ]
    assert client.post(route, json={"decision": "approve", "confirm": True}).status_code == 409
    assert client.get(ROUTE).json["runs"][0] == approved
    assert "plan_signature" not in approved and "key_material_hex" not in json.dumps(approved)
    assert "ebtables -" not in json.dumps(approved)


def test_autonomous_run_keeps_healthy_policy_and_rolls_back_packet_loss(client):
    assert start(client, ref="UDP_FLOOD")["status"] == "Simulated response kept"
    rollback = start(client, ref="UDP_FLOOD", scenario="Packet loss")
    assert rollback["status"] == "Simulated recovery verified"
    assert any("HTTP failed" in stage["detail"] for stage in rollback["stages"])


def test_uncertain_impact_requires_review_and_can_be_declined(client):
    pending = start(client, ref="ICMP_REDIRECT_POISON")
    assert pending["impact"]["verdict"] == "Review"
    assert pending["status"] == "Awaiting approval"
    result = client.post(f"{ROUTE}/{pending['id']}/decision", json={"decision": "reject"}).json["run"]
    assert result["status"] == "Declined"
    assert "Defense" not in {stage["name"] for stage in result["stages"]}


@pytest.mark.parametrize("ref,scope", [
    ("ARP_POISON_MITM", "simulation"), ("TCP_SESSION_HIJACK", "simulation"),
    ("ROGUE_DHCP_MITM", "fixture"), ("UDP_FLOOD", "fixture"),
    ("MAC_FLOOD_CAM_OVERFLOW", "fixture"),
])
def test_other_saved_observations(client, ref, scope):
    run = start(client, ref=ref, scope=scope)
    assert run["attack_class"] == ref
    if ref == "TCP_SESSION_HIJACK":
        assert run["status"] == "No eligible response" and run["impact"] is None
    else:
        assert run["impact"]
        assert run["status"] in ("Awaiting approval", "Simulated response kept")


def test_live_feed_is_monitor_only(client):
    raw = load_fixture("DNS_SPOOF_MITM")
    for key in ("replay", "source", "incident_id"):
        raw.pop(key)
    raw["alert_id"] = "ALERT-LAB-1"
    with client.application.config["EVENTS"].open("w") as stream:
        stream.write(json.dumps({"event_type": "alert", "data": raw}) + "\n")
    response = client.post(ROUTE, json={"mode": "autonomous", "scope": "live", "ref": raw["alert_id"]})
    assert response.status_code == 400
    run = start(client, mode="monitor", scope="live", ref=raw["alert_id"])
    assert run["scope"] == "live" and run["status"] == "Observed"
    assert not run["actions"] and run["impact"] is None
    assert client.post(f"{ROUTE}/{run['id']}/decision",
                       json={"decision": "approve", "confirm": True}).status_code == 409


def test_protected_impact_blocks_even_assisted(client, monkeypatch):
    from dataclasses import replace
    from src.ui import defense_workflow

    original = defense_workflow.simulate_impact

    def blocked(topology, preview):
        return replace(original(topology, preview), verdict="Blocked", reason="Protected source targeted.")

    monkeypatch.setattr(defense_workflow, "simulate_impact", blocked)
    run = start(client, mode="assisted")
    assert run["status"] == "Blocked"
    assert client.post(f"{ROUTE}/{run['id']}/decision",
                       json={"decision": "approve", "confirm": True}).status_code == 409


def test_changed_proposal_cannot_use_existing_approval(client):
    run = start(client, mode="assisted")
    path = client.application.config["DEFENSE_WORKFLOWS"]

    def changed(record):
        return {**record, "plan_signature": "new"}

    result = decide_run(path, run["id"], "approve", changed)
    assert result["status"] == "Plan changed"
    assert "Defense" not in {stage["name"] for stage in result["stages"]}


def test_post_requires_local_origin_and_known_source(client):
    body = {"mode": "monitor", "scope": "fixture", "ref": "DNS_SPOOF_MITM"}
    assert client.post(ROUTE, json=body, headers={"Origin": "https://invalid.example"}).status_code == 403
    assert client.post(ROUTE, json={**body, "ref": "Unknown"}).status_code == 404
    assert client.get(ROUTE).json["runs"] == []

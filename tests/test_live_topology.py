"""Verify live topology attribution and read-only Docker status through Flask."""
from types import SimpleNamespace
import json
import time

import pytest

pytest.importorskip("flask")

from src.ui import live_topology
from src.ui.dashboard_api import create_app
from src.ui.replay import load_fixture
from src.workload import ipsec_evidence, tunnel_health

ROUTE = "/api/topology/live"
MAC = "02:42:ac:1c:00:42"
SERVICES = "\n".join(f"{name}|running|" for name in sorted(live_topology.SERVICES))


@pytest.fixture
def client(tmp_path, monkeypatch):
    app = create_app()
    app.config.update(TESTING=True, EVENTS=tmp_path / "events.jsonl")
    monkeypatch.setattr(tunnel_health, "check", lambda: tunnel_health.Sample(
        "Protected", "HTTP 200 and bidirectional ESP growth"
    ))
    return app.test_client()


def fake_docker(monkeypatch, *, services=SERVICES, ipv4="", frames="", fail_frames=False) -> list:
    calls = []

    def docker(args):
        calls.append(args)
        if args[:2] == ["compose", "ps"]:
            return services
        if args[:2] == ["network", "ls"]:
            return "aegisnet-bridge|bridge\n"
        if args[4:] == ["iptables", "-S", "INPUT"]:
            return ipv4
        if args[4:] == ["ebtables", "-t", "filter", "-L", "INPUT", "--Lx", "--Lmac2"]:
            if fail_frames:
                raise ipsec_evidence.EvidenceError("Unavailable")
            return frames
        pytest.fail(f"Unexpected Docker action: {args}")

    monkeypatch.setattr(live_topology, "_docker", docker)
    return calls


def record(attack_class, ref, when) -> dict:
    alert = load_fixture(attack_class)
    for key in ("source", "replay", "incident_id"):
        alert.pop(key)
    alert.update(alert_id=ref, timestamp_utc=when)
    return {"event_type": "alert", "data": alert}


def write_alerts(client, rows) -> None:
    client.application.config["EVENTS"].write_text("".join(json.dumps(row) + "\n" for row in rows))


def nodes(payload: dict) -> dict:
    return {node["hostname"]: node for node in payload["nodes"]}


def test_status_uses_docker_and_inventory_and_caches_checks(client, monkeypatch):
    calls = fake_docker(monkeypatch)
    first = client.get(ROUTE)
    assert first.status_code == 200
    data = nodes(first.json)
    assert data["victim-client"]["health"] == "Running"
    assert data["aegisnet-gateway"]["health"] == "Bridge present"
    assert data["blue-ai-defender"]["namespace"] == "Shares target-server networking"
    assert first.json["tunnel"]["status"] == "Protected"
    assert first.json["feed_state"] == "Waiting for events"
    assert first.json["isolation_state"] == "Checked"
    assert client.get(ROUTE).json["checked_at"] == first.json["checked_at"]
    assert len(calls) == 4


def test_alerts_stay_separate_from_isolation_and_replay(client, monkeypatch):
    fake_docker(monkeypatch, ipv4=f"-A INPUT -m mac --mac-source {MAC.upper()} -j DROP",
                frames="-s 2:42:ac:1c:0:42 -j DROP")
    now = time.time()
    fresh = record("DNS_SPOOF_MITM", "ALERT-SOURCE", now)
    fresh["data"]["layer2_state"]["observed_mac"] = MAC
    fresh["data"]["layer4_state"]["src_ip"] = "172.28.0.20"
    replay = record("DNS_SPOOF_MITM", "ALERT-REPLAY", now + 1)
    replay["data"].update(source="fixture", replay=False)
    synthetic = record("DNS_SPOOF_MITM", "DEMO-FIXTURE", now + 1)
    stale = record("ICMP_REDIRECT_POISON", "ALERT-STALE", now - 61)
    aggregate = record("MAC_FLOOD_CAM_OVERFLOW", "ALERT-UNATTRIBUTED", now)
    write_alerts(client, [fresh, stale, replay, synthetic, aggregate])
    response = client.get(ROUTE).json
    data = nodes(response)
    assert data["red-attacker"]["alert"]["id"] == "ALERT-SOURCE"
    assert "IP differs" in data["red-attacker"]["alert"]["evidence"]
    assert data["red-attacker"]["isolation"] == ["IPv4 input", "Ethernet input"]
    assert not data["target-server"]["alert"] and not data["target-server"]["isolation"]
    assert response["unattributed"] == 1

    write_alerts(client, [stale, replay, synthetic])
    assert not nodes(client.get(ROUTE).json)["red-attacker"]["alert"]


def test_partial_and_conditional_rules_do_not_imply_isolation(client, monkeypatch):
    fake_docker(monkeypatch, ipv4=f"-A INPUT -p udp -m mac --mac-source {MAC} -j DROP\n"
                                f"-A INPUT -m mac ! --mac-source {MAC} -j DROP",
                fail_frames=True)
    response = client.get(ROUTE).json
    assert response["isolation_state"] == "Partial"
    assert nodes(response)["red-attacker"]["isolation"] == []


def test_missing_peer_skips_tunnel_check(client, monkeypatch):
    fake_docker(monkeypatch, services="victim-client|exited|\ntarget-server|running|unhealthy")
    monkeypatch.setattr(tunnel_health, "check", lambda: pytest.fail("Should not probe a stopped peer"))
    response = client.get(ROUTE).json
    data = nodes(response)
    assert data["victim-client"]["health"] == "Offline"
    assert data["target-server"]["health"] == "Unhealthy"
    assert data["blue-ai-defender"]["health"] == "Offline"
    assert response["tunnel"]["status"] == "Unverified"
    assert response["isolation_state"] == "Unavailable"


def test_unreachable_docker_keeps_inventory_visible(client, monkeypatch):
    def failed(_):
        raise ipsec_evidence.EvidenceError("Docker unavailable")

    monkeypatch.setattr(live_topology, "_docker", failed)
    response = client.get(ROUTE).json
    assert not response["docker_available"]
    assert len(response["nodes"]) == 5 and all(node["health"] == "Unknown" for node in response["nodes"])
    assert response["tunnel"]["status"] == "Unverified"


def test_isolation_clears_on_next_docker_read(client, monkeypatch):
    times = iter((0, 10, 11))
    monkeypatch.setattr(live_topology, "time", SimpleNamespace(monotonic=lambda: next(times)))
    fake_docker(monkeypatch, ipv4=f"-A INPUT -m mac --mac-source {MAC} -j DROP")
    old = nodes(client.get(ROUTE).json)["red-attacker"]
    fake_docker(monkeypatch)
    new = nodes(client.get(ROUTE).json)["red-attacker"]
    assert old["isolation"] and not new["isolation"]

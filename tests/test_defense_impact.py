import json
import random
import subprocess
from pathlib import Path
from unittest.mock import Mock

import networkx as nx
import pytest
from streamlit.testing.v1 import AppTest

from src.agents.orchestrator import preview_defense
from src.memory.defense_impact import simulate_impact
from src.memory.network_graph import NetworkGraph
from src.sensor.observation_replay import SCENARIOS, replay
from src.ui.replay import preview_replay, replay_alert

ROOT = Path(__file__).resolve().parents[1]
CLIENT, SERVER, GATEWAY, SOURCE = ("172.28.0." + n for n in ("10", "20", "1", "66"))


@pytest.fixture
def graph():
    return NetworkGraph(str(ROOT / "data/topology_graph.json"))


def isolation(graph, source):
    return {"status": "Would isolate source MAC", "target_mac": graph.get_node(source)["mac"]}


def test_unattributed_tcp_preview_preserves_all_paths(graph):
    engine, _ = SCENARIOS["TCP_SESSION_HIJACK"]
    alert = next(a for a in replay(engine, True, random.Random(42)) if a["detection_engine"] == engine)
    preview = preview_defense(alert)
    assert preview["status"] == "Monitor only" and preview["target_mac"] is None
    impact = simulate_impact(graph, preview)
    assert not impact.sources and not impact.removed_edges
    assert all(p.before == p.after for p in impact.paths)


def test_arp_preview_only_removes_server_input_on_the_copy(graph):
    engine, _ = SCENARIOS["ARP_POISON_MITM"]
    alert = next(a for a in replay(engine, True, random.Random(42)) if a["detection_engine"] == engine)
    preview = preview_defense(alert)
    graph.graph.add_edge(SOURCE, CLIENT, label="other-service")
    original = graph.graph.copy()
    impact = simulate_impact(graph, preview)
    assert nx.utils.graphs_equal(graph.graph, original)
    assert impact.sources == ("red-attacker",) and not impact.protected
    assert impact.removed_edges == 1
    assert [p.after for p in impact.paths] == ["Available", "Available", "Not modeled", "Filtered"]
    assert any("IPsec" in effect for effect in impact.effects) == preview["ipsec_proposed"]


@pytest.mark.parametrize("attack,description,verdict", [
    ("ICMP_REDIRECT_POISON", "redirect", "Review"),
    ("DNS_SPOOF_MITM", "port 53", "Review"),
    ("ROGUE_DHCP_MITM", "port 67", "Review"),
    ("MAC_FLOOD_CAM_OVERFLOW", "frames/s", "Review"),
    ("UDP_FLOOD", "UDP/9000", "Low impact"),
])
def test_extended_preview_scopes_without_execution(attack, description, verdict, graph, monkeypatch):
    run = Mock(side_effect=AssertionError("A digital twin cannot run a command"))
    monkeypatch.setattr(subprocess, "run", run)
    preview = preview_replay(replay_alert(attack))
    preview["dry_run"] = "untrusted output is never a model input"
    impact = simulate_impact(graph, preview)
    assert impact.verdict == verdict and description in impact.effects[0]
    assert not impact.protected and impact.removed_edges == 0
    assert all(p.after == "Available" for p in impact.paths[:2])
    assert impact.paths[-1].after == ("UDP/9000 limited" if attack == "UDP_FLOOD" else "Available")
    run.assert_not_called()


@pytest.mark.parametrize("ip", [CLIENT, GATEWAY, SERVER, "172.28.0.2"])
def test_protected_source_is_blocked_even_when_no_path_is_modeled(graph, ip):
    impact = simulate_impact(graph, isolation(graph, ip))
    assert impact.verdict == "Blocked"
    assert impact.protected == (graph.get_node(ip)["hostname"],)
    if ip == CLIENT:
        assert impact.removed_edges == 2
        assert [p.after for p in impact.paths[:2]] == ["Filtered", "Filtered"]
    baseline = simulate_impact(graph, {"status": "No change"})
    assert all(p.before == p.after for p in baseline.paths)


def test_no_cross_service_or_instrumentation_shortcuts(graph):
    graph.graph.add_edge(CLIENT, GATEWAY, label="monitor")
    graph.graph.add_edge(CLIENT, SOURCE, label="http-workload")
    graph.graph.add_edge(SOURCE, SERVER, label="http-workload")
    impact = simulate_impact(graph, isolation(graph, CLIENT))
    assert [p.after for p in impact.paths[:3]] == ["Available", "Filtered", "Not modeled"]
    graph.graph.add_edge(CLIENT, GATEWAY, label="gateway")
    assert simulate_impact(graph, {"status": "No change"}).paths[2].after == "Available"


def test_incomplete_model_and_unknown_actions_never_give_low_impact(graph):
    graph.graph.remove_edges_from([(CLIENT, SERVER, k) for k in list(graph.graph[CLIENT][SERVER])])
    assert simulate_impact(graph, {"status": "No change"}).verdict == "Review"
    with pytest.raises(ValueError, match="uniquely"):
        simulate_impact(graph, {"status": "Would isolate source MAC", "target_mac": "00:00:00:00:00:00"})
    with pytest.raises(ValueError, match="unsupported"):
        simulate_impact(graph, {"status": "Mitigation planned",
                                "mitigations": [{"action": "UNKNOWN", "params": {}}]})


def dashboard(monkeypatch, tmp_path, events=()):
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(record) + "\n" for record in events))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    return AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=10).run()


def projections(app):
    assert not app.exception
    return next(t.value["Projected"].tolist() for t in app.table if "Projected" in t.value)


def test_dashboard_changes_incidents_and_resets_the_twin(tmp_path, monkeypatch):
    app = dashboard(monkeypatch, tmp_path)
    run = Mock(side_effect=AssertionError("No subprocess"))
    monkeypatch.setattr(subprocess, "run", run)
    for attack in ("UDP_FLOOD", "DNS_SPOOF_MITM"):
        app.selectbox[0].select(attack)
        app.button[0].click().run()
        assert projections(app)[-1] == ("UDP/9000 limited" if attack == "UDP_FLOOD" else "Available")
    app.selectbox(key="incident_selection_replay").select("ALERT-UDPFLOOD-00000005").run()
    assert projections(app)[-1] == "UDP/9000 limited"
    assert any("Aggregate alert" in c.value for c in app.caption)
    app.radio(key="twin_mode").set_value("Test MAC isolation").run()
    assert projections(app)[-1] == "Filtered"
    app.selectbox(key="twin_source").select(CLIENT).run()
    assert projections(app)[:2] == ["Filtered", "Filtered"]
    assert any("Blocked" in e.value for e in app.error)
    app.radio(key="twin_mode").set_value("No change").run()
    assert projections(app)[:2] == ["Available", "Available"]
    assert not app.error
    run.assert_not_called()
    assert not (tmp_path / "events.jsonl").read_text()


@pytest.mark.parametrize("validated_id", ["policy-one", "policy-other"])
def test_live_legacy_proposal_requires_linked_validation(tmp_path, monkeypatch, validated_id):
    records = [
        {"event_type": "alert", "data": {"alert_id": "first", "detection_engine": "ARP_INVARIANT",
                                         "timestamp_utc": "2026-01-02T00:00:00Z"}},
        {"event_type": "policy", "data": {
            "alert_ref": "first", "policy_id": "policy-one", "mac_isolation": {"drop_attacker_mac": True},
            "target_attacker_mac": "02:42:ac:1c:00:42",
            "ipsec_configuration": {"apply_ipsec": True, "key_material_hex": "sensitive-test-value"},
        }},
        {"event_type": "policy_validated", "data": {"alert_ref": "first", "policy_id": validated_id}},
    ]
    app = dashboard(monkeypatch, tmp_path, records)
    assert not app.exception and "sensitive-test-value" not in str(app.session_state["soc_feeds"])
    if validated_id == "policy-one":
        assert projections(app)[-1] == "Filtered"
    else:
        assert not any("Projected" in t.value for t in app.table)

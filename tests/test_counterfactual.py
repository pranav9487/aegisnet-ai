"""Verify saved alternatives use the same model and cannot execute a response."""
import json
from pathlib import Path
import subprocess

import networkx as nx
import pytest
from jsonschema import validate
from streamlit.testing.v1 import AppTest

from src.memory.network_graph import NetworkGraph
from src.ui.counterfactual import compare_responses
from src.ui.dashboard_api import create_app
from src.ui.replay import REPLAY_CLASSES

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/CounterfactualAnalysis-v1.json").read_text())
UDP = "UDP_FLOOD"
DNS = "DNS_SPOOF_MITM"
ROUTE = "/api/counterfactual"


@pytest.fixture(autouse=True)
def disallow_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Saved counterfactual analysis attempted a process or model request")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("src.agents.orchestrator._llm_call_with_fallback", forbidden)


def compare(ref, *, scope="fixture", topology=None):
    topology = topology if topology is not None else NetworkGraph(ROOT / "data/topology_graph.json")
    graph_before = topology.graph.copy()
    result = compare_responses(scope, ref, topology)
    validate(result, SCHEMA)
    assert nx.utils.graphs_equal(graph_before, topology.graph)
    payload = json.dumps(result)
    assert "key_material_hex" not in payload and "-j DROP" not in payload
    return result, {row["id"]: row for row in result["responses"]}


@pytest.mark.parametrize(("scope", "ref"), [
    *[("fixture", key) for key in sorted(REPLAY_CLASSES)],
    ("simulation", "ARP_POISON_MITM"), ("simulation", "TCP_SESSION_HIJACK"),
])
def test_saved_coverage_and_protected_client_rejection(scope, ref):
    result, rows = compare(ref, scope=scope)
    assert result["attack_class"] == ref
    assert result["outcome_basis"] == "Topology projection"
    assert rows["protected_client"]["safety"] == "Rejected"
    assert rows["protected_client"]["paths"] == [] and rows["protected_client"]["actions"] == []
    assert all(path["before"] == path["after"] for path in rows["baseline"]["paths"])


def test_udp_caps_share_the_baseline_and_hold_source_scope():
    result, rows = compare(UDP)
    assert result["preferred"] == "defender"
    assert rows["source_mac"]["safety"] == "Unavailable"
    assert rows["defender"]["safety"] == rows["tighter_rate"]["safety"] == "Low impact"
    assert rows["defender"]["paths"] == rows["tighter_rate"]["paths"]
    assert any(path["after"] == "UDP/9000 limited" for path in rows["defender"]["paths"])
    assert "50 packets/s" in rows["defender"]["actions"][0]
    assert "25 packets/s" in rows["tighter_rate"]["actions"][0]
    assert "cannot establish" in result["recommendation"]


def test_dns_model_gap_and_dhcp_server_filter_scope():
    result, rows = compare(DNS)
    assert result["preferred"] is None
    assert rows["defender"]["safety"] == "Review"
    assert rows["defender"]["effect"] == "Client reply path is absent from the model"
    assert rows["source_mac"]["safety"] == "Unavailable"
    _, dhcp = compare("ROGUE_DHCP_MITM")
    assert dhcp["source_mac"]["safety"] == "Low impact"
    assert dhcp["source_mac"]["effect"] == "Server filter does not cover the client-side observation"
    assert dhcp["defender"]["effect"] == "Client reply path is absent from the model"


def test_missing_client_service_blocks_a_model_preference():
    topology = NetworkGraph(ROOT / "data/topology_graph.json")
    for src, dst, key, data in list(topology.graph.edges(keys=True, data=True)):
        if data["label"] == "http-workload":
            topology.graph.remove_edge(src, dst, key)
    result, rows = compare(UDP, topology=topology)
    assert result["preferred"] is None
    assert rows["defender"]["safety"] == "Review"


def test_alternative_validation_failure_has_no_projection(monkeypatch):
    from src.ui import counterfactual

    def reject(self, policy):
        assert self.live_execution is False
        raise ValueError("Invalid test proposal")

    monkeypatch.setattr(counterfactual.MitigationEnforcer, "apply", reject)
    _, rows = compare("ARP_POISON_MITM", scope="simulation")
    assert rows["source_mac"]["safety"] == "Rejected"
    assert not rows["source_mac"]["paths"]


def test_api_accepts_saved_refs_and_returns_shared_read_only_result(tmp_path):
    app = create_app()
    log = tmp_path / "events.jsonl"
    app.config["EVENTS"] = log
    client = app.test_client()
    response = client.get(f"{ROUTE}/fixture/{UDP}")
    assert response.status_code == 200 and response.json == compare(UDP)[0]
    assert client.get(f"{ROUTE}/live/{UDP}").status_code == 404
    assert client.get(f"{ROUTE}/simulation/{UDP}").status_code == 404
    assert client.post(f"{ROUTE}/fixture/{UDP}", json={"live": True}).status_code == 405
    assert not log.exists()


def test_streamlit_compares_saved_responses_and_clears_stale_result(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=15).run()
    app.selectbox[0].select(UDP)
    app.button[0].click().run()
    app.button(key="counterfactual_compare").click().run()
    assert not app.exception
    table = next(result.value for result in app.table if "Projected effect" in result.value)
    assert set(table["Safety"]) == {"Low impact", "Unavailable", "Rejected"}
    assert table["Response"].tolist()[-2:] == ["Tighter rate cap", "Isolate protected client"]

    app.selectbox[0].select(DNS)
    app.button[0].click().run()
    assert not app.exception
    assert not any("Projected effect" in result.value for result in app.table)
    app.button(key="counterfactual_compare").click().run()
    table = next(result.value for result in app.table if "Projected effect" in result.value)
    assert "Client reply path is absent from the model" in table["Projected effect"].tolist()

import json
import subprocess
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.memory.network_graph import NetworkGraph
from src.ui.correlation_view import guided_replay
from src.ui.event_normalizer import normalize_alert
from src.ui.incident_correlation import correlate
from src.ui.replay import replay_alert

ROOT = Path(__file__).resolve().parents[1]
DNS = "DNS_SPOOF_MITM"
DHCP = "ROGUE_DHCP_MITM"
ICMP = "ICMP_REDIRECT_POISON"


@pytest.fixture
def topology():
    return NetworkGraph(str(ROOT / "data/topology_graph.json"))


def observation(attack, stamp, ref):
    raw = replay_alert(attack)["raw_payload"]
    for key in ("source", "replay", "incident_id"):
        raw.pop(key)
    raw.update(timestamp_utc=stamp, alert_id=ref)
    return normalize_alert(raw)


def test_unsorted_and_duplicate_events_link_once_without_mutation(topology):
    first = observation(DHCP, 5, "offer")
    second = observation(DNS, 15, "answer")
    third = observation(ICMP, 65, "redirect")
    third["severity"] = "CRITICAL"
    alerts = [third, second, first, deepcopy(second)]
    original = deepcopy(alerts)
    case, = correlate(alerts, topology, replay_enabled=False)
    assert alerts == original
    assert case.classes == (DHCP, DNS, ICMP)
    assert case.ip == "172.28.0.66" and case.hostname == "red-attacker"
    assert case.duration == 60 and case.severity == "CRITICAL"
    assert [s.ref for s in case.stages] == ["offer", "answer", "redirect"]
    assert case.stages[1].evidence == "IP 172.28.0.66"
    assert "IP differs" in case.stages[2].evidence
    assert case.stages[0].destination == "victim-client"
    assert correlate(list(reversed(alerts)), topology, replay_enabled=False) == [case]


def test_window_is_bounded_and_repeat_can_join_next_case(topology):
    alerts = [observation(DNS, 0, "one"), observation(DNS, 59, "two"),
              observation(DHCP, 61, "three"), observation(ICMP, 120, "four"),
              observation(DNS, 121, "five")]
    later, earlier = correlate(alerts, topology, replay_enabled=False)
    assert [s.ref for s in earlier.stages] == ["two", "three"]
    assert [s.ref for s in later.stages] == ["four", "five"]
    assert earlier.case_id != later.case_id
    assert not correlate(alerts[:2], topology, replay_enabled=False)
    assert not correlate([alerts[0], alerts[2]], topology, replay_enabled=False)


def test_ambiguous_ids_and_missing_times_are_excluded(topology):
    dns = observation(DNS, 5, "shared")
    dhcp = observation(DHCP, 9, "shared")
    other = observation(ICMP, 12, "other")
    assert not correlate([dns, dhcp, other], topology, replay_enabled=False)
    for stamp in (None, float("nan"), float("inf"), 1e30):
        assert not correlate([{**dns, "timestamp": stamp}, other], topology, replay_enabled=False)
    with pytest.raises(ValueError):
        correlate([dns, other], topology, window_seconds=0, replay_enabled=False)


def test_sources_must_be_known_and_same_not_just_a_common_destination(topology):
    topology.graph.add_node("172.28.0.67", mac="02:42:ac:1c:00:43", role="UNTRUSTED",
                            hostname="other", can_block_ip=True)
    offer = observation(DHCP, 1, "offer")
    for source in ("172.28.0.10", "172.28.0.67", "172.28.0.99"):
        dns = observation(DNS, 2, "answer")
        dns["raw_payload"]["layer4_state"]["src_ip"] = source
        assert not correlate([offer, dns], topology, replay_enabled=False)
    for mac in ("02:42:ac:1c:00:01", "02:42:ac:1c:00:ff"):
        assert not correlate([{**offer, "src_mac": mac}, observation(DNS, 2, "answer")],
                             topology, replay_enabled=False)


def test_claims_and_aggregate_detectors_never_create_an_identity(topology):
    dns = observation(DNS, 2, "dns")
    for attack in ("UDP_FLOOD", "MAC_FLOOD_CAM_OVERFLOW"):
        event = observation(attack, 4, "aggregate")
        event["raw_payload"]["layer4_state"]["src_ip"] = "172.28.0.66"
        assert not correlate([dns, event], topology, replay_enabled=False)
    tcp = normalize_alert({"alert_id": "tcp", "timestamp": 3, "detection_engine": "TCP_SEQUENCE_DRIFT",
                           "layer2_state": {"claimed_ip": "172.28.0.66"}})
    assert not correlate([dns, tcp], topology, replay_enabled=False)
    arp = normalize_alert({"alert_id": "arp", "timestamp": 5, "detection_engine": "ARP_INVARIANT",
                           "layer2_state": {"observed_mac": "02:42:ac:1c:00:42", "claimed_ip": "172.28.0.20"}})
    case, = correlate([dns, arp], topology, replay_enabled=False)
    assert case.classes == (DNS, "ARP_POISON_MITM")


def test_fixtures_never_join_live_or_docker_alerts(topology):
    fixtures = [replay_alert(DNS), replay_alert(DHCP)]
    other = observation(ICMP, fixtures[0]["timestamp"], "docker")
    assert not correlate([*fixtures, other], topology, replay_enabled=False)
    assert not correlate([fixtures[0], other], topology, replay_enabled=True)
    case, = correlate([*fixtures, other], topology, replay_enabled=True)
    assert case.origin == "Fixture" and len(case.stages) == 2
    assert case.duration == 0


def test_guided_replay_window_does_not_change_original_fixtures(topology):
    events = guided_replay()
    case, = correlate(events, topology, replay_enabled=True)
    assert case.classes == (DHCP, DNS, ICMP) and case.duration == 12
    short, = correlate(events, topology, replay_enabled=True, window_seconds=10)
    assert short.classes == (DHCP, DNS) and short.duration == 4
    assert replay_alert(DHCP)["timestamp"] > 12


def dashboard(tmp_path, monkeypatch, records=()):
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps({"event_type": "alert", "data": e["raw_payload"]}) + "\n"
                            for e in records))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    return AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=12).run()


def timeline(app):
    assert not app.exception
    return next(t.value for t in app.table if "Source evidence" in t.value)


def test_dashboard_guided_replay_is_isolated(tmp_path, monkeypatch):
    app = dashboard(tmp_path, monkeypatch)
    run = Mock(side_effect=AssertionError("No subprocess"))
    monkeypatch.setattr(subprocess, "run", run)
    app.radio(key="correlation_source").set_value("Guided replay").run()
    assert timeline(app)["Demo time"].tolist() == ["+0 s", "+4 s", "+12 s"]
    app.selectbox(key="correlation_window").select(10).run()
    assert timeline(app)["Detector"].tolist() == ["Rogue DHCP", "DNS spoofing"]
    assert app.dataframe[0].value["Alerts"].sum() == 0
    assert not (tmp_path / "events.jsonl").read_text()
    app.radio(key="correlation_source").set_value("Current feed").run()
    assert not app.exception and not any("Source evidence" in t.value for t in app.table)
    run.assert_not_called()


def test_dashboard_live_log_drilldown_and_mode_switch(tmp_path, monkeypatch):
    first = observation(DHCP, 1700000000, "ALERT-DHCP-00000003")
    second = observation(DNS, 1700000003, "ALERT-DNS-00000002")
    app = dashboard(tmp_path, monkeypatch, [second, first, second])
    assert timeline(app)["Detector"].tolist() == ["Rogue DHCP", "DNS spoofing"]
    app.button(key="open_linked_alert").click().run()
    assert not app.exception
    assert app.selectbox(key="incident_selection_live").value == "ALERT-DHCP-00000003"
    assert any("port 67" in m.value for m in app.markdown)
    app.toggle(key="soc_replay_enabled").set_value(True).run()
    assert not any("Source evidence" in t.value for t in app.table)
    for attack in (DHCP, DNS):
        app.selectbox[0].select(attack)
        app.button[0].click().run()
    assert len(timeline(app)) == 2
    assert any("Equal timestamps" in c.value for c in app.caption)
    assert any("Fixture · CORR-" in c.value for c in app.caption)

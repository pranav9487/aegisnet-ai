"""Verify deterministic defensive decisions without changing the kernel."""
import json
import subprocess
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest

from src.agents.validator import validate_policy
from src.enforcer.defenses import run_defense
from src.enforcer.kernel_xfrm import KernelEnforcementEngine
from src.enforcer.mitigations import MitigationEnforcer
from src.ui.replay import load_fixture, validate_fixture


@pytest.fixture(autouse=True)
def no_subprocess(monkeypatch):
    runner = Mock(side_effect=AssertionError("A dry run attempted to execute a command"))
    monkeypatch.setattr(subprocess, "run", runner)
    yield
    runner.assert_not_called()


@pytest.mark.parametrize(("attack_class", "action", "group", "field", "benign_value"), [
    ("ICMP_REDIRECT_POISON", "SYSCTL_SET", "layer3_state", "claimed_gateway", "172.28.0.1"),
    ("DNS_SPOOF_MITM", "EBTABLES_DROP_UDP_SRC_PORT", "dns_state", "dns_answer_mismatch", False),
    ("ROGUE_DHCP_MITM", "EBTABLES_DROP_UDP_SRC_PORT", "dhcp_state", "rogue_offer_detected", False),
    ("MAC_FLOOD_CAM_OVERFLOW", "EBTABLES_RATE_LIMIT_NEW_MACS", "layer2_state", "unique_macs_per_second", 200),
    ("UDP_FLOOD", "IPTABLES_HASHLIMIT_UDP", "layer4_state", "packets_per_second", 50),
])
def test_defense_from_fixture(attack_class, action, group, field, benign_value):
    alert = load_fixture(attack_class)
    validate_fixture(alert)
    result = run_defense(alert)
    assert result["status"] == "Mitigation planned"
    assert [item["action"] for item in result["policy"]["mitigations"]] == [action]
    assert result["policy"]["alert_ref"].startswith("REPLAY-")
    validate_policy(result["policy"])
    assert "DRY RUN" in result["output"]

    normal = deepcopy(alert)
    normal[group][field] = benign_value
    benign = run_defense(normal)
    assert benign["policy"]["mitigations"] == []
    assert benign["output"] == "DRY RUN · No mitigations proposed."


def test_bad_rate_rejected_before_command():
    policy = run_defense(load_fixture("UDP_FLOOD"))["policy"]
    params = policy["mitigations"][0]["params"]
    for value in (0, 1001, True, "50"):
        params["rate"] = value
        with pytest.raises(ValueError, match="rate must be an integer"):
            MitigationEnforcer().apply(policy)


@pytest.mark.parametrize("protected_ip", ["172.28.0.1", "172.28.0.20", "172.28.0.10", "172.28.0.2"])
def test_protected_ip_cannot_be_blocked(protected_ip):
    alert = load_fixture("DNS_SPOOF_MITM")
    policy = run_defense(alert)["policy"]
    policy["mitigations"][0]["params"]["source_ip"] = protected_ip
    with pytest.raises(ValueError, match="source IP is unknown, invalid, or protected"):
        MitigationEnforcer().apply(policy)

    alert["layer4_state"]["src_ip"] = protected_ip
    assert run_defense(alert)["policy"]["mitigations"] == []


def test_aggregate_udp_policy_targets_only_unprotected_lab_sources():
    policy = run_defense(load_fixture("UDP_FLOOD"))["policy"]
    assert policy["mitigations"][0]["params"]["source_ip"] == "172.28.0.66"
    assert policy["mac_isolation"]["drop_attacker_mac"] is False
    assert policy["ipsec_configuration"]["apply_ipsec"] is False


def test_unknown_class_reports_no_defense_and_legacy_enforcer_rejects_extended_policies():
    assert run_defense({"attack_class": "BENIGN_SPIKE"}) == {
        "status": "NO_DEFENSE_DEFINED", "policy": None, "output": "",
    }
    assert run_defense({"detection_engine": "FUTURE_ENGINE"})["status"] == "NO_DEFENSE_DEFINED"
    policy = run_defense(load_fixture("ICMP_REDIRECT_POISON"))["policy"]
    with pytest.raises(ValueError, match="Extended policies require the typed mitigation enforcer"):
        KernelEnforcementEngine().enforce_defense_policy(policy)


def test_dashboard_routes_live_observation_to_dry_run(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    alert = load_fixture("DNS_SPOOF_MITM")
    for key in ("replay", "source", "incident_id"):
        del alert[key]
    log = tmp_path / "events.jsonl"
    log.write_text(json.dumps({"event_type": "alert", "data": alert}) + "\n")
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(log))
    dashboard = Path(__file__).resolve().parents[1] / "src" / "ui" / "dashboard.py"
    app = AppTest.from_file(str(dashboard)).run()
    assert not app.exception
    assert app.dataframe[0].value.iloc[0]["Response"] == "Mitigation planned"
    assert "DRY RUN" in app.code[0].value

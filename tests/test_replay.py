import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.agents.orchestrator import AegisNetOrchestrator
from src.ui import replay
from src.ui.event_normalizer import normalize_alert

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("attack_class", "technique"), [
    ("ICMP_REDIRECT_POISON", "T1557"),
    ("DNS_SPOOF_MITM", "T1557"),
    ("ROGUE_DHCP_MITM", "T1557.003"),
    ("MAC_FLOOD_CAM_OVERFLOW", "T1498"),
    ("UDP_FLOOD", "T1498.001"),
])
def test_fixture_replay(attack_class, technique, monkeypatch):
    run_command = Mock(side_effect=AssertionError("Fixture replay attempted a command"))
    monkeypatch.setattr(subprocess, "run", run_command)

    fixture = replay.load_fixture(attack_class)
    replay.validate_fixture(fixture)
    assert fixture["incident_id"].startswith("REPLAY-")
    normalized = normalize_alert(fixture)
    assert normalized["attack_class"] == attack_class
    assert normalized["mitre_technique"] == technique

    event = replay.replay_alert(attack_class)
    assert event["replay"] is True and event["source"] == "fixture"
    assert event["incident_id"] == fixture["incident_id"]
    with pytest.raises(ValueError, match="Monitor-only alert does not authorize kernel enforcement"):
        AegisNetOrchestrator().run(event["raw_payload"])

    preview = replay.preview_replay(event)
    assert preview["status"] == "Mitigation planned"
    assert preview["target_mac"] is None and preview["ipsec_proposed"] is False
    assert "DRY RUN" in preview["dry_run"]
    run_command.assert_not_called()


def test_missing_fixture_includes_path(tmp_path, monkeypatch):
    monkeypatch.setattr(replay, "FIXTURE_DIR", tmp_path)
    path = (tmp_path / "dns_spoof.json").as_posix()
    with pytest.raises(replay.FixtureNotFoundError) as exc:
        replay.load_fixture("DNS_SPOOF_MITM")
    assert str(exc.value) == f"Fixture not found: {path}"


def test_invalid_fixture_reports_missing_fields_and_out_of_lab_addresses():
    alert = replay.load_fixture("DNS_SPOOF_MITM")
    del alert["dns_state"]["observed_ip"]
    del alert["dns_state"]["trusted_ip"]
    with pytest.raises(replay.FixtureSchemaError, match=r"dns_state.observed_ip, dns_state.trusted_ip"):
        replay.validate_fixture(alert)
    alert["dns_state"].update(observed_ip="192.0.2.10", trusted_ip="172.28.0.20")
    with pytest.raises(replay.FixtureSchemaError, match=r"dns_state.observed_ip must be inside"):
        replay.validate_fixture(alert)


def test_dashboard_replay_shows_badge_and_missing_fixture(tmp_path, monkeypatch):
    event_log = tmp_path / "live.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(event_log))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    app.selectbox[0].select("UDP_FLOOD")
    run_command = Mock(side_effect=AssertionError("Fixture replay attempted a command"))
    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", run_command)
        app.button[0].click().run()
    assert not app.exception
    assert any("Replay (no live traffic)" in item.value for item in app.markdown)
    assert any("DRY RUN" in item.value for item in app.code)
    latest = app.dataframe[0].value.iloc[0]
    assert (latest["Class"], latest["ATT&CK"], latest["Response"]) == ("UDP_FLOOD", "T1498.001", "Mitigation planned")
    run_command.assert_not_called()
    assert not event_log.exists()

    monkeypatch.setattr(replay, "FIXTURE_DIR", tmp_path)
    app.button[0].click().run()
    assert app.error[0].value == f"Fixture not found: {(tmp_path / 'udp_flood.json').as_posix()}"

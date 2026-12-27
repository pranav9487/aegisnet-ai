import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.workload import ipsec_evidence as evidence, tunnel_health as health, viva_ipsec as viva

DASHBOARD = Path(__file__).resolve().parents[1] / "src/ui/dashboard.py"
FULL = viva.PeerEntries(viva.ALL_FLOWS, viva.ALL_FLOWS)
EMPTY = viva.PeerEntries(frozenset(), frozenset())
PROOF = viva.Verification(
    evidence.Observation(200, 1.25, datetime.now(timezone.utc), {}, {}),
    (evidence.Counters(248, 5), evidence.Counters(335, 5)),
)


@pytest.fixture(autouse=True)
def lab(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events"))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    monkeypatch.setattr(viva, "LOCK_PATH", tmp_path / "setup.lock")
    monkeypatch.setattr(health, "RECOVERY_LOG", tmp_path / "recoveries.jsonl")
    monkeypatch.setattr(evidence, "_docker_exec", Mock(side_effect=AssertionError("No Docker in unit tests")))
    monkeypatch.setattr(viva, "_inspect_peer", Mock(return_value=FULL))
    monkeypatch.setattr(viva, "_verify", Mock(return_value=PROOF))
    monkeypatch.setattr(viva, "_prepare_and_verify", Mock(return_value=(True, PROOF)))


def test_watch_is_read_only_and_throttles_reruns(monkeypatch):
    clock = Mock(return_value=10)
    monkeypatch.setattr(health.time, "monotonic", clock)
    monitor = health.Monitor()
    monitor.tick()
    assert monitor.last.verification == PROOF
    assert [call.args[0] for call in viva._inspect_peer.call_args_list] == list(viva.PEERS)
    clock.return_value = 12
    monitor.tick()
    viva._verify.assert_called_once()
    viva._inspect_peer.return_value = EMPTY
    for clock.return_value in (20, 30, 40):
        monitor.tick()
    assert monitor.last.status == "Incomplete"
    viva._verify.assert_called_once()
    viva._prepare_and_verify.assert_not_called()


@pytest.mark.parametrize("reason", ["Docker unavailable", "overlapping XFRM policy"])
def test_unreadable_peer_blocks_repairs_even_when_other_peer_missing(reason):
    viva._inspect_peer.side_effect = [EMPTY, evidence.EvidenceError(reason)] * 3
    monitor = health.Monitor(armed=True)
    monitor.tick()
    monitor.tick(force=True)
    assert monitor.last.status == "Unverified"
    assert monitor.missing_since is None
    monitor.tick(manual=True)
    assert reason in monitor.last.detail
    viva._prepare_and_verify.assert_not_called()


@pytest.mark.parametrize("error", ["HTTP 503", "ESP counters did not rise"])
def test_failed_verification_is_not_a_reason_to_reinstall(error):
    viva._verify.side_effect = evidence.EvidenceError(error)
    monitor = health.Monitor(armed=True, missing_since=0)
    monitor.tick()
    assert monitor.last.status == "Unverified" and error in monitor.last.detail
    assert monitor.missing_since is None
    monitor.tick(manual=True)
    viva._prepare_and_verify.assert_not_called()


def test_repair_rechecks_and_serializes_with_cli():
    with viva.setup_lock():
        assert health.check().status == "Unverified"
        assert health.recover("manual").sample.status == "Unverified"
    assert health.recover("manual").outcome == "Already healthy"
    viva._prepare_and_verify.assert_not_called()


def test_auto_requires_two_spaced_checks_then_disarms_and_records_failure(monkeypatch):
    clock = Mock(return_value=100)
    monkeypatch.setattr(health.time, "monotonic", clock)
    viva._inspect_peer.return_value = EMPTY
    viva._prepare_and_verify.side_effect = evidence.EvidenceError("Setup failed")
    monitor = health.Monitor(armed=True)
    monitor.tick()
    clock.return_value = 102
    monitor.tick(force=True)
    viva._prepare_and_verify.assert_not_called()
    clock.return_value = 112
    monitor.tick()
    assert monitor.attempts == 1 and not monitor.armed
    assert monitor.last.status == "Unverified"
    assert monitor.last_recovery.outcome == "Failed"
    for clock.return_value in (130, 145):
        monitor.tick()
    assert health.recover("automatic").outcome == "Cooldown"
    viva._prepare_and_verify.assert_called_once()
    started, finished = map(json.loads, health.RECOVERY_LOG.read_text().splitlines())
    assert started["mode"] == "automatic"
    assert finished["outcome"] == "Failed" and finished["elapsed_ms"] >= 0


def test_dashboard_manual_restore_then_watch_and_replay_disarms():
    app = AppTest.from_file(str(DASHBOARD), default_timeout=12).run()
    assert not app.exception and not app.toggle(key="watch_tunnel").value
    viva._inspect_peer.assert_not_called()
    viva._inspect_peer.side_effect = lambda peer: EMPTY if peer == viva.CLIENT else FULL
    app.button(key="check_tunnel").click().run()
    assert any("victim-client: 0/2" in w.value for w in app.warning)
    app.button(key="restore_tunnel").click().run()
    assert not app.exception
    viva._prepare_and_verify.assert_called_once()
    assert any("Protected" in s.value for s in app.success)
    assert any("manual recovery · Restored" in m.value for m in app.markdown)
    assert any(m.delta == "+335 bytes" for m in app.metric)
    app.toggle(key="watch_tunnel").set_value(True).run()
    app.button(key="arm_tunnel").click().run()
    assert app.session_state["tunnel_monitor"].armed
    app.button(key="cancel_tunnel").click().run()
    assert not app.session_state["tunnel_monitor"].armed
    app.button(key="arm_tunnel").click().run()
    viva._inspect_peer.reset_mock()
    app.toggle(key="soc_replay_enabled").set_value(True).run()
    assert not app.exception and not app.session_state["tunnel_monitor"].armed
    assert not any(b.key == "restore_tunnel" for b in app.button)
    app.toggle(key="soc_replay_enabled").set_value(False).run()
    assert not app.toggle(key="watch_tunnel").value
    viva._inspect_peer.assert_not_called()


def test_armed_monitor_recovers_once_then_continues_read_only(monkeypatch):
    clock = Mock(return_value=5)
    monkeypatch.setattr(health.time, "monotonic", clock)
    viva._inspect_peer.return_value = EMPTY
    monitor = health.Monitor(armed=True)
    monitor.tick()
    clock.return_value = 15
    monitor.tick()
    assert monitor.last.status == "Protected"
    assert monitor.last_recovery.outcome == "Restored"
    assert not monitor.armed
    clock.return_value = 30
    monitor.tick()
    assert monitor.last.status == "Incomplete"
    viva._prepare_and_verify.assert_called_once()


def test_monitor_off_cancels_pending_repair_and_removes_arm_button():
    viva._inspect_peer.return_value = EMPTY
    app = AppTest.from_file(str(DASHBOARD), default_timeout=12).run()
    app.toggle(key="watch_tunnel").set_value(True).run()
    app.button(key="arm_tunnel").click().run()
    app.button(key="check_tunnel").click().run()
    monitor = app.session_state["tunnel_monitor"]
    assert monitor.armed and monitor.missing_since is not None
    app.toggle(key="watch_tunnel").set_value(False).run()
    assert not app.exception and not monitor.armed and monitor.missing_since is None
    assert not any(b.key == "arm_tunnel" for b in app.button)
    viva._prepare_and_verify.assert_not_called()


def test_log_failure_prevents_unrecorded_repair():
    viva._inspect_peer.return_value = EMPTY
    health.RECOVERY_LOG.mkdir()
    result = health.recover("manual")
    assert result.sample.status == "Unverified"
    assert result.outcome == "Check or log error"
    viva._prepare_and_verify.assert_not_called()

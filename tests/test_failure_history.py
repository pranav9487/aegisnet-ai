from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from src.memory.failure_history import DemoFailure, load_demo_failures, save_demo_failure
from src.ui.recovery_demo import DEMO_POLICY_ID

DASHBOARD = Path(__file__).resolve().parents[1] / "src/ui/dashboard.py"


def test_history_deduplicates_and_matches_both_case_and_policy(tmp_path):
    path = tmp_path / "failures.db"
    first = DemoFailure("FAIL-001", "High latency", DEMO_POLICY_ID, "2026-01-01T10:00:00+00:00",
                        2500.0, 2000.0, True, True, True, 0.20)
    assert load_demo_failures(path) == []
    assert not path.exists()
    save_demo_failure(path, first)
    save_demo_failure(path, replace(first, latency_ms=3000.0))
    second = replace(first, failure_id="FAIL-002", recorded_at="2026-01-01T10:01:00+00:00")
    save_demo_failure(path, second)
    other_policy = replace(second, failure_id="FAIL-003", policy_id="OTHER")
    save_demo_failure(path, other_policy)

    history = load_demo_failures(path)
    assert history == [other_policy, second, first]
    assert load_demo_failures(path, match=("High latency", DEMO_POLICY_ID)) == [second]
    assert load_demo_failures(path, match=("Packet loss", DEMO_POLICY_ID)) == []
    assert load_demo_failures(path, match=("High latency", "OTHER")) == [other_policy]


def test_dashboard_persists_rollback_and_explains_repeat_case(tmp_path, monkeypatch):
    history_path = tmp_path / "failures.db"
    events_path = tmp_path / "live.jsonl"
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(history_path))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(events_path))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    blocked = Mock(side_effect=AssertionError("Recovery history must stay offline"))
    for target in ("subprocess.run", "asyncio.create_subprocess_exec",
                   "src.events.emit_event", "src.enforcer.verifier.KernelEnforcementEngine"):
        monkeypatch.setattr(target, blocked)

    app = AppTest.from_file(str(DASHBOARD)).run()
    assert any("No failures recorded" in item.value for item in app.info)

    def click(app, label):
        next(button for button in app.button if button.label == label).click().run()
        assert not app.exception

    app.selectbox(key="recovery_scenario").select("Healthy connection")
    click(app, "Run recovery demo")
    assert not history_path.exists()

    app.selectbox(key="recovery_scenario").select("High latency")
    click(app, "Run recovery demo")
    saved, = load_demo_failures(history_path)
    assert saved.failure_id.startswith(f"FAIL-{DEMO_POLICY_ID}-")
    assert saved.recovery_passed
    assert "2,500 ms" in saved.reason
    assert saved.failure_id in next(frame.value["Failure ID"].tolist()
                                    for frame in app.dataframe if "Failure ID" in frame.value)

    # A new dashboard session can use stored memory without re-running enforcement.
    repeat = AppTest.from_file(str(DASHBOARD)).run()
    recovery = Mock(side_effect=AssertionError("Repeating a case must only read the stored failure"))
    monkeypatch.setattr("src.ui.recovery_demo.run_recovery_demo", recovery)
    repeat.selectbox(key="failure_repeat_case").select("High latency")
    click(repeat, "Run repeat case")
    assert any("MONITOR_ONLY recommended" in item.value for item in repeat.success)
    assert any(saved.failure_id in item.value and "2,500 ms" in item.value for item in repeat.markdown)

    repeat.selectbox(key="failure_repeat_case").select("Packet loss")
    click(repeat, "Run repeat case")
    assert any("No matching rollback" in item.value for item in repeat.info)
    assert not any("MONITOR_ONLY recommended" in item.value for item in repeat.success)
    assert load_demo_failures(history_path) == [saved]
    assert not events_path.exists()
    blocked.assert_not_called()
    recovery.assert_not_called()

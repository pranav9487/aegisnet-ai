from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.ui.recovery_demo import run_recovery_demo

DASHBOARD = Path(__file__).resolve().parents[1] / "src/ui/dashboard.py"


@pytest.fixture
def block_side_effects(monkeypatch):
    blocked = Mock(side_effect=AssertionError("Recovery demo must stay in memory"))
    for target in ("subprocess.run", "asyncio.create_subprocess_exec",
                   "src.events.emit_event", "src.enforcer.verifier.KernelEnforcementEngine"):
        monkeypatch.setattr(target, blocked)
    yield
    blocked.assert_not_called()


@pytest.mark.parametrize(
    ("scenario", "rollback", "connectivity_ok"),
    [("High latency", True, True), ("Packet loss", True, False), ("Healthy connection", False, True)],
)
def test_recovery_demo_uses_verifier_without_external_side_effects(
    scenario, rollback, connectivity_ok, block_side_effects
):
    result = run_recovery_demo(scenario)

    assert result.baseline["passed"] is True
    assert result.post_policy["passed"] is not rollback
    assert result.post_policy["rollback_triggered"] is rollback
    assert result.post_policy["icmp_ok"] is connectivity_ok
    assert result.post_policy["http_ok"] is connectivity_ok
    assert result.policy_active is not rollback
    if rollback:
        assert result.follow_up["passed"] is True
        assert result.follow_up["rollback_triggered"] is False
        assert result.failure_confidence == pytest.approx(0.20)
    else:
        assert result.follow_up is None
        assert result.failure_confidence is None


def test_dashboard_runs_recovery_scenarios_without_mixing_live_feed(tmp_path, monkeypatch, block_side_effects):
    log = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(log))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    app = AppTest.from_file(str(DASHBOARD)).run()
    assert any(link.value.startswith("[Recovery and rollback demo]") for link in app.sidebar.markdown)

    def run(scenario):
        app.selectbox(key="recovery_scenario").select(scenario)
        next(button for button in app.button if button.label == "Run recovery demo").click().run()
        assert not app.exception
        return next(table.value.set_index("Stage") for table in app.table if "Stage" in table.value)

    high_latency = run("High latency")
    assert high_latency.index.tolist() == [
        "Baseline health check", "Apply demo policy", "Post-policy health check",
        "Automatic rollback", "Follow-up health check",
    ]
    assert high_latency.loc["Post-policy health check", "Outcome"] == "Failed"
    assert "2,500 ms" in high_latency.loc["Post-policy health check", "Evidence"]
    assert high_latency.loc["Automatic rollback", "Outcome"] == "Finished in memory"
    assert high_latency.loc["Follow-up health check", "Outcome"] == "Passed"
    assert any("Simulated service health restored" in item.value for item in app.success)

    packet_loss = run("Packet loss")
    assert "ICMP failed · HTTP failed" in packet_loss.loc["Post-policy health check", "Evidence"]
    assert "Automatic rollback" in packet_loss.index

    healthy = run("Healthy connection")
    assert "Automatic rollback" not in healthy.index
    assert healthy.loc["Post-policy health check", "Outcome"] == "Passed"
    assert any("Demo policy kept" in item.value for item in app.success)
    assert not any("Failure signature captured" in item.value for item in app.caption)
    counters = {metric.label: metric.value for metric in app.metric}
    assert counters["Sensor alerts"] == counters["Enforcement events"] == "0"
    assert not log.exists()

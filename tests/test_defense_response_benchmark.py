"""Verify report timing, failure accounting and the analytics integration."""
import json
from unittest.mock import MagicMock

import pytest
from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.workload import defense_response_benchmark as benchmark


def test_receive_only_decisions_cover_all_seven_detectors(monkeypatch):
    run = MagicMock(side_effect=AssertionError("Replay must not start subprocesses"))
    monkeypatch.setattr("subprocess.run", run)
    rows = benchmark.measure_replay(2, 42)

    assert {row["attack_class"] for row in rows} == set(benchmark.SCENARIOS)
    assert all(len(row["detection_ms"]) == len(row["decision_ms"]) == 2 for row in rows)
    assert sum(row["benign_alerted"] for row in rows) == 0
    run.assert_not_called()


@pytest.mark.parametrize(("follow_up", "recovered"), [([None, 0.5], True), ([None] * 3, False)])
def test_failed_probe_rolls_back_before_follow_up(monkeypatch, follow_up, recovered):
    lab = MagicMock()
    timeline = []
    replies = iter([0.3, None, *follow_up])

    def request():
        timeline.append("HTTP")
        return next(replies)

    lab.request.side_effect = request
    lab.lifecycle.side_effect = lambda args, **_: timeline.append(args[0])
    monkeypatch.setattr(benchmark, "sleep", lambda _: None)
    result = benchmark.measure_recovery(lab)

    assert timeline == ["HTTP", "pause", "HTTP", "unpause", *(["HTTP"] * len(follow_up))]
    assert result["follow_up"] == [value is not None for value in follow_up]
    assert (result["recovery_ms"] is not None) is recovered
    assert result["rollback_ms"] >= 0


def test_unverified_docker_fault_is_rejected_and_unpaused():
    lab = MagicMock()
    lab.request.return_value = 0.5

    with pytest.raises(benchmark.BenchmarkError, match="could not be confirmed"):
        benchmark.measure_recovery(lab)

    assert [call.args[0][0] for call in lab.lifecycle.call_args_list] == ["pause", "unpause"]


def test_measured_report_in_react_api_and_streamlit(tmp_path):
    path = tmp_path / "report.json"
    app = create_app()
    app.config["RESPONSE_BENCHMARK"] = path
    client = app.test_client()
    assert client.get("/api/analytics?source=response").json["tables"] == []

    recovered = {"pause_ms": 100, "health_probe_ms": 3100, "rollback_ms": 200,
                 "recovery_ms": 500, "follow_up": [True]}
    unconfirmed = {**recovered, "recovery_ms": None, "follow_up": [False, False, False]}
    report = {"schema_version": 1, "completed_at": "2026-12-28T16:00:00Z", "seed": 42,
              "replay": benchmark.measure_replay(2, 42), "docker": [recovered, unconfirmed]}
    benchmark.write_report(path, report)
    response = client.get("/api/analytics?source=response")
    assert response.status_code == 200
    assert [item["value"] for item in response.json["metrics"]] == [0, 50, 37.5]
    assert response.json["tables"][1]["rows"][-1][1:] == [2, 1, 500, 500, 500]

    streamlit = AppTest.from_string(f"""
from pathlib import Path
from src.ui.analytics_view import render_analytics
p = Path({str(path)!r})
render_analytics(events=p, detectors=p, ablation=p, workflows=p, failures=p, class_labels={{}}, response=p)
""").run()
    streamlit.radio[0].set_value("Defense response benchmark").run()
    assert not streamlit.exception
    assert len(streamlit.dataframe[0].value) == 14
    assert streamlit.dataframe[1].value["Timed samples"].tolist() == [2, 2, 2, 1]

    recovered["follow_up"] = [False]
    with pytest.raises(ValueError, match="first successful"):
        benchmark.write_report(path, report)
    assert json.loads(path.read_text())["docker"][0]["follow_up"] == [True]

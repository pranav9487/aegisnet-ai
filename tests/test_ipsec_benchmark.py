"""Verify benchmark accounting and the shared analytics entry points without Docker."""
from unittest.mock import Mock

import pytest

from src.ui.dashboard_api import create_app
from src.workload import ipsec_benchmark as benchmark, ipsec_evidence as evidence, viva_ipsec as viva


class FakeLab:
    def __init__(self, *, stuck_direction: bool = False) -> None:
        self.protected = False
        self.requests = []
        self.transitions = []
        self.stuck_direction = stuck_direction

    def assert_off(self) -> None:
        assert not self.protected

    def enable(self) -> None:
        self.protected = True
        self.transitions.append("enable")

    def disable(self) -> None:
        self.protected = False
        self.transitions.append("disable")

    def request(self) -> float | None:
        self.requests.append(self.protected)
        # Each block has 3 warm-ups and 10 measured attempts. The last measured attempt fails.
        position = (len(self.requests) - 1) % 13
        if position < benchmark.WARMUP:
            return 100.0
        if position == 12:
            return None
        return float(position - 2) + self.protected

    def counters(self) -> dict[evidence.Association, evidence.Counters]:
        assert self.protected
        return {
            evidence.Association(flow.source, flow.destination, flow.spi, viva.REQID, "transport", "start"):
            evidence.Counters(50, 10) if index == 1 and self.stuck_direction
            else evidence.Counters(80 * len(self.requests), len(self.requests))
            for index, flow in enumerate(benchmark.FLOWS)
        }


def test_measurement_balances_order_excludes_warmups_and_counts_failures():
    lab = FakeLab()
    result = benchmark.measure(lab, 20)
    assert lab.transitions == ["enable", "disable"]
    assert lab.requests == [False] * 13 + [True] * 26 + [False] * 13
    assert benchmark.summarize(result["off_ms"]) == (20, 18, 90.0, 5.0, 9.0)
    assert benchmark.summarize(result["on_ms"]) == (20, 18, 90.0, 6.0, 10.0)
    assert result["esp"]["client_to_server"] == {"packets": 20, "bytes": 1600}


def test_missing_esp_in_one_direction_rejects_measurement():
    with pytest.raises(benchmark.BenchmarkError, match="server_to_client"):
        benchmark.measure(FakeLab(stuck_direction=True), 20)


def test_failed_benchmark_tears_down_its_project(monkeypatch):
    lab = Mock()
    lab.request.return_value = 1.0
    monkeypatch.setattr(benchmark, "BenchmarkLab", lambda: lab)

    with pytest.raises(benchmark.BenchmarkError, match="forced failure"):
        with benchmark.disposable_lab():
            raise benchmark.BenchmarkError("forced failure")

    assert [call.args[0] for call in lab.lifecycle.call_args_list] == [
        ["up", "-d", "--build"], ["down", "--timeout", "3"],
    ]


def test_analytics_loads_existing_report_in_both_dashboards(tmp_path):
    from streamlit.testing.v1 import AppTest

    path = tmp_path / "report.json"
    app = create_app()
    app.config["IPSEC_BENCHMARK"] = path
    client = app.test_client()

    assert client.get("/api/analytics?source=ipsec").json["tables"] == []
    measured = benchmark.measure(FakeLab(), 20)
    benchmark.write_report(path, measured)
    result = client.get("/api/analytics?source=ipsec")
    assert result.status_code == 200
    assert result.json["tables"][0]["rows"] == [
        ["IPsec off", 20, 18, 90.0, 5.0, 9.0],
        ["IPsec on", 20, 18, 90.0, 6.0, 10.0],
    ]

    streamlit = AppTest.from_string(f"""
from pathlib import Path
from src.ui.analytics_view import render_analytics
p = Path({str(path)!r})
render_analytics(events=p, detectors=p, ablation=p, workflows=p, failures=p, class_labels={{}}, ipsec=p)
""").run()
    streamlit.radio[0].set_value("IPsec benchmark").run()
    assert not streamlit.exception
    assert streamlit.dataframe[0].value["Mode"].tolist() == ["IPsec off", "IPsec on"]


def test_invalid_report_does_not_replace_previous_measurement(tmp_path):
    path = tmp_path / "report.json"
    report = benchmark.measure(FakeLab(), 20)
    benchmark.write_report(path, report)
    original = path.read_bytes()
    report["off_ms"][0] = float("nan")
    with pytest.raises(ValueError):
        benchmark.write_report(path, report)
    assert path.read_bytes() == original

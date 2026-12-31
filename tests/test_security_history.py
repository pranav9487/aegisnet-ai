"""Verify benchmark retention and historical analytics through both dashboards."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.memory import benchmark_history
from src.ui.dashboard_api import create_app
from src.ui.security_history import benchmark_trends, incident_trends
from src.workload import ipsec_benchmark

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 29, 12, tzinfo=timezone.utc)


def _alert(ref, days=0, *, severity="HIGH", engine="ARP_INVARIANT", **data):
    return {"event_type": "alert", "source": "sensor", "data": {
        "alert_id": ref, "timestamp_utc": (NOW - timedelta(days=days)).isoformat(),
        "detection_engine": engine, "severity": severity, **data,
    }}


def _saved_detector_report(hits=18, completed_at=None):
    report = {"classes": {"ARP_POISON_MITM": {"hits": hits, "trials": 20, "replay_mttd_ms": 0.3}},
              "benign_controls": 20, "false_positives": 1}
    if completed_at:
        report["completed_at"] = completed_at.isoformat()
    return report


def test_incidents_include_old_records_and_filter_replay_and_duplicates(tmp_path):
    path = tmp_path / "events.jsonl"
    events = [_alert("old", 29), _alert("outside", 30), _alert("future", -1), _alert("REPLAY-fixture"),
              _alert("flagged", replay=True), _alert("simulated", simulated=True),
              {**_alert("other-source"), "source": "orchestrator"},
              _alert("repeat", 1, severity="MEDIUM"), _alert("repeat", severity="HIGH"),
              _alert("dns", engine="DNS_INVARIANT")]
    with path.open("w", encoding="utf-8") as output:
        for row in events[:2]:
            output.write(json.dumps(row) + "\n")
        # Older alerts are outside the 512 KiB used by the existing live analytics view.
        output.write("malformed\n" * 60000)
        for row in events[2:]:
            output.write(json.dumps(row) + "\n")
        output.write(json.dumps(_alert("incomplete")))
    data = incident_trends(path, 30, now=NOW.timestamp())
    assert data["total"] == 3 and [row["alerts"] for row in data["trend"]] == [1, 1, 1]
    assert [row["high_critical"] for row in data["trend"]] == [1, 0, 1]
    assert data["detectors"][0] == {"detector": "ARP_POISON_MITM", "alerts": 2, "high_critical": 1}
    assert incident_trends(path, 7, now=NOW.timestamp())["total"] == 2
    assert incident_trends(tmp_path / "missing", 30, now=NOW.timestamp())["missing"]


def test_archives_previous_report_and_repeated_reads_are_read_only(tmp_path, monkeypatch):
    path = tmp_path / "extended.json"
    path.write_text(json.dumps(_saved_detector_report()), encoding="utf-8")
    legacy_mtime = (NOW - timedelta(days=1)).timestamp()
    os.utime(path, (legacy_mtime, legacy_mtime))
    initial = benchmark_history.read_history(path, "detectors")
    assert initial[0]["time_source"] == "Report file time"
    assert not (tmp_path / "extended.json.history.db").exists()

    benchmark_history.publish_report(path, "detectors", _saved_detector_report(20, NOW))
    assert json.loads(path.read_text())["classes"]["ARP_POISON_MITM"]["hits"] == 20
    runs = benchmark_history.read_history(path, "detectors")
    assert len(runs) == 2
    assert next(run for run in runs if run["time_source"] == "Report file time") == initial[0]
    benchmark_history.publish_report(path, "detectors", _saved_detector_report(20, NOW))
    assert benchmark_history.read_history(path, "detectors") == runs

    monkeypatch.setattr(benchmark_history, "RUN_LIMIT", 2)
    for offset in (1, 2):
        benchmark_history.publish_report(path, "detectors", _saved_detector_report(20, NOW + timedelta(days=offset)))
    assert [row["at"][:10] for row in benchmark_history.read_history(path, "detectors")] == ["2026-12-30", "2026-12-31"]


def test_ipsec_writer_keeps_failed_samples_out_of_latency_but_in_success_rate(tmp_path):
    path = tmp_path / "ipsec.json"
    report = {"schema_version": 1, "completed_at": NOW.isoformat(), "samples_per_mode": 20,
              "off_ms": [1] * 20, "on_ms": [2] * 18 + [None] * 2,
              "esp": {key: {"packets": 1, "bytes": 1} for key in ipsec_benchmark.DIRECTIONS}}
    ipsec_benchmark.write_report(path, report)
    results = benchmark_trends(path, "ipsec")["runs"][0]["metrics"]
    assert results["on_p95"] == {"value": 2, "samples": 18}
    assert results["on_success"] == {"value": 90, "samples": 20}

    invalid = {**report, "on_ms": [2] * 19}
    with pytest.raises(ValueError):
        ipsec_benchmark.write_report(path, invalid)
    assert len(benchmark_trends(path, "ipsec")["runs"]) == 1


def test_history_in_flask_and_streamlit(tmp_path, monkeypatch):
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps(_alert("one")) + "\n", encoding="utf-8")
    report = tmp_path / "detectors.json"
    benchmark_history.publish_report(report, "detectors", _saved_detector_report(18, NOW))
    benchmark_history.publish_report(report, "detectors", _saved_detector_report(20, NOW + timedelta(days=1)))
    app = create_app()
    app.config.update(EVENTS=events, DETECTORS=report)
    client = app.test_client()
    monkeypatch.setattr("src.ui.dashboard_workflows.time.time", lambda: NOW.timestamp())
    assert client.get("/api/history/incidents?days=7").json["total"] == 1
    assert client.get("/api/history/incidents?days=15").status_code == 400
    assert client.get("/api/history/benchmarks/unknown").status_code == 404
    data = client.get("/api/history/benchmarks/detectors").json
    assert [run["metrics"]["recall"] for run in data["runs"]] == [
        {"value": 90, "samples": 20}, {"value": 100, "samples": 20},
    ]

    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(events))
    monkeypatch.setenv("AEGIS_BENCHMARK_FILE", str(report))
    stream = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    next(widget for widget in stream.radio if widget.label == "Analytics source").set_value("History").run()
    assert not stream.exception
    tables = [table.value for table in stream.dataframe]
    assert any("Detector recall (%)" in frame and frame["Detector recall (%)"].tolist() == [100, 90]
               for frame in tables)
    assert any("High or critical" in frame and frame["High or critical"].tolist() == [1]
               for frame in tables if "Detector" in frame)
    specs = [json.loads(chart.proto.spec) for chart in stream.get("vega_lite_chart")]
    assert any(spec.get("encoding", {}).get("x", {}).get("scale", {}).get("type") == "utc" for spec in specs)

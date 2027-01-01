"""Test telemetry coverage, forecast eligibility, and dashboard read paths."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.sensor.health import DAY_SECONDS, SensorHeartbeat, coverage_path, covered_seconds, read_segments, sensor_health
from src.ui.dashboard_api import create_app
from src.ui.threat_forecast import forecast_series

START = DAY_SECONDS * 20


def test_quiet_capture_restart_gap_and_stale_heartbeat(tmp_path):
    path = coverage_path(tmp_path / "events.jsonl")
    assert sensor_health(path, now=START)["status"] == "Waiting for heartbeat"
    assert not path.exists()

    first = SensorHeartbeat(path, "eth0")
    first.record(0, 0, stamp=START, tick=0)
    first.record(0, 0, stamp=START + 5, tick=5)
    result = sensor_health(path, now=START + 6)
    assert result["status"] == "Capturing"
    assert result["latest"]["packets"] == 0
    assert result["coverage_24h"] == 5 / DAY_SECONDS
    assert result["days"][0]["covered_seconds"] == 5
    assert sensor_health(path, now=START + 20)["status"] == "Heartbeat stale"
    assert sensor_health(path, now=START + 4)["status"] == "Clock mismatch"

    second = SensorHeartbeat(path, "eth0")
    second.record(0, 0, stamp=START + 21, tick=1)
    second.record(9, 0, stamp=START + 26, tick=6)
    result = sensor_health(path, now=START + 27)
    assert result["status"] == "Capturing"
    assert result["latest"]["session"] != first.session
    assert result["latest"]["packets"] == 9
    assert result["days"][0]["covered_seconds"] == 10
    assert result["days"][0]["window_seconds"] == 27
    assert result["days"][1]["covered_seconds"] == 0


def test_clock_shift_delay_and_processing_error_do_not_extend_coverage(tmp_path):
    path = tmp_path / "health.db"
    heartbeat = SensorHeartbeat(path, "eth0")
    for wall, tick, errors in [(0, 0, 0), (5, 5, 0), (11, 15, 0), (16, 20, 1)]:
        heartbeat.record(20, errors, stamp=START + wall, tick=tick)
    assert sensor_health(path, now=START + 17)["status"] == "Degraded"
    heartbeat.record(24, 1, stamp=START + 21, tick=25)
    heartbeat.record(30, 1, stamp=START + 26, tick=30)
    heartbeat.record(40, 1, stamp=START + 36, tick=40)
    assert sensor_health(path, now=START + 37)["days"][0]["covered_seconds"] == 10
    assert sensor_health(path, now=START + 37)["latest"]["errors"] == 1


def test_coverage_is_clipped_and_never_double_counts(tmp_path):
    path = tmp_path / "health.db"
    for offset in (-3, -1):
        heartbeat = SensorHeartbeat(path, "eth0")
        heartbeat.record(0, 0, stamp=START + offset, tick=0)
        heartbeat.record(0, 0, stamp=START + offset + 5, tick=5)
    rows = read_segments(path, START - 5)
    assert covered_seconds(rows, START - 10, START) == 3
    assert covered_seconds(rows, START, START + 10) == 4


def test_coverage_filtered_holdout_keeps_the_same_predictions():
    counts = [int(index % 5 < 2) for index in range(60)]
    baseline = forecast_series(counts, 20)
    selected = baseline["holdout"][:2]
    result = forecast_series(counts, 20, covered_days=frozenset(row["date"] for row in selected))
    assert result["holdout"] == baseline["holdout"]
    assert result["evaluation"] == baseline["evaluation"]
    assert result["covered_evaluation"]["days"] == 2
    assert result["covered_evaluation"]["brier"] == pytest.approx(
        sum((row["probability"] - row["alert_recorded"]) ** 2 for row in selected) / 2
    )


def test_dashboard_api_and_streamlit_read_the_same_sensor(tmp_path, monkeypatch):
    events = tmp_path / "events.jsonl"
    monkeypatch.setattr("time.time", lambda: START + 6)
    app = create_app()
    app.config["EVENTS"] = events
    client = app.test_client()
    assert client.get("/api/sensor-health").json["status"] == "Waiting for heartbeat"
    path = coverage_path(events)
    heartbeat = SensorHeartbeat(path, "eth0")
    heartbeat.record(0, 0, stamp=START, tick=0)
    heartbeat.record(24, 0, stamp=START + 5, tick=5)
    response = client.get("/api/sensor-health")
    assert response.status_code == 200
    assert response.json["latest"]["packets"] == 24
    assert response.json["status"] == "Capturing"

    root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(events))
    dashboard = AppTest.from_file(str(root / "src/ui/dashboard.py"), default_timeout=15).run()
    analytics = next(radio for radio in dashboard.radio if radio.label == "Analytics source")
    analytics.set_value("Sensor health").run()
    assert not dashboard.exception
    metrics = {metric.label: metric.value for metric in dashboard.metric}
    assert metrics["Capture status"] == "Capturing"
    assert metrics["Packets this session"] == "24"


def test_corrupt_file_is_reported_as_unavailable(tmp_path):
    path = tmp_path / "health.db"
    path.write_text("invalid")
    assert sensor_health(path, now=START)["status"] == "Unavailable"

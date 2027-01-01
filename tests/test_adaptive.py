import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from jsonschema import ValidationError
from streamlit.testing.v1 import AppTest

from src.sensor import adaptive, packet_engine
from src.ui.adaptive_view import comparison, example_windows, read_snapshot

ROOT = Path(__file__).resolve().parents[1]


def test_warmup_uses_prior_eligible_windows_and_handles_zero_spread():
    model = adaptive.Baseline(50)
    assert comparison(model.observe(51), 50) == "Fixed exceeded during warm-up"
    for n in range(20):
        rate = model.observe(0)
        assert rate == {"samples": n, "median": None, "limit": None, "count": 0}
        assert comparison(rate, 50) == "Learning"
    assert model.observe(4) == {"samples": 20, "median": 0, "limit": 3, "count": 4}
    assert len(model.history) == 20
    assert comparison(model.observe(3), 50) == "Within limits"
    assert len(model.history) == 21


def test_mad_limit_and_sustained_outliers_are_excluded():
    model = adaptive.Baseline(50)
    for count in [1, 3] * 10:
        model.observe(count)
    for _ in range(130):
        rate = model.observe(8)
        assert comparison(rate, 50) == "Adaptive only"
    assert rate["limit"] == 6.45 and rate["median"] == 2 and rate["samples"] == 20
    assert comparison(model.observe(51), 50) == "Both limits exceeded"
    assert len(model.history) == 20


def test_gradual_change_and_rolling_bound():
    model = adaptive.Baseline(50)
    for count in [1] * 20 + [3] * 130:
        model.observe(count)
    rate = model.observe(4)
    assert rate["median"] == 3 and rate["limit"] == 6
    assert rate["samples"] == 120
    for bad in (True, -1, 1.5):
        with pytest.raises(ValueError):
            model.observe(bad)


def test_windows_are_complete_private_and_reset_after_a_clock_gap(tmp_path, monkeypatch):
    now = 0.0
    monkeypatch.setattr(adaptive, "time", SimpleNamespace(monotonic=lambda: now, time=lambda: 100 + now))
    path = tmp_path / "rates.json"
    monitor = adaptive.AdaptiveMonitor(50, 200, path)
    monitor.record("02:42:ac:1c:00:0A", True)
    monitor.record("02:42:ac:1c:00:0a", False)
    monitor.complete()
    assert not path.exists()
    now = 1.0
    monitor.record("02:42:ac:1c:00:14", False)
    monitor.record("02:42:ac:1c:00:0a", True)
    monitor.record(None, True)
    now = 3.25
    monitor.complete()
    end, rows = read_snapshot(path)
    assert end == 103
    assert [(r["udp"]["count"], r["mac"]["count"]) for r in rows] == [(1, 1), (2, 2), (0, 0)]
    assert "02:42" not in path.read_text()
    now = 40
    monitor.complete()
    assert not monitor.windows and not monitor.udp.history
    assert read_snapshot(path)[0] == 103  # Last complete snapshot will be marked stale.
    for now in range(41, 110):
        monitor.complete()
    end, rows = read_snapshot(path)
    assert end == 209 and len(rows) == 60
    assert rows[-1]["udp"]["samples"] == 68


def test_only_live_capture_starts_and_stops_observation(monkeypatch):
    from scapy import all as scapy
    from src.sensor import health

    monitor = Mock()
    monkeypatch.setattr(adaptive, "AdaptiveMonitor", Mock(return_value=monitor))
    engine = packet_engine.PacketEngine(alert_callback=Mock())
    assert engine.adaptive is None

    socket = Mock(closed=False)
    from unittest.mock import MagicMock
    listener = MagicMock()
    listener.__enter__.return_value = socket
    monkeypatch.setattr(scapy.conf, "L2listen", Mock(return_value=listener))
    heartbeat = Mock()
    monkeypatch.setattr(health, "SensorHeartbeat", Mock(return_value=heartbeat))

    def capture(*, opened_socket, prn, store, started_callback, timeout, chainCC):
        assert opened_socket is socket and not store and prn == engine.process_packet
        assert timeout == health.HEARTBEAT_SECONDS and chainCC
        started_callback()
        assert engine.adaptive is monitor
        raise OSError("Interface stopped")

    monkeypatch.setattr(scapy, "sniff", capture)
    with pytest.raises(OSError, match="Interface stopped"):
        packet_engine.start_sniffing(engine)
    monitor.start.assert_called_once()
    heartbeat.publish.assert_called_once_with(0, 0)
    monitor.stop.assert_called_once()
    assert engine.adaptive is None
    engine._alert_callback.assert_not_called()


def test_example_compares_both_metrics_without_training_on_spikes():
    windows = example_windows()
    for metric, fixed in (("udp", 50), ("mac", 200)):
        assert comparison(windows[29][metric], fixed) == "Both limits exceeded"
        assert comparison(windows[-1][metric], fixed) == "Adaptive only"
        assert windows[-1][metric]["samples"] == 38
        assert windows[-1][metric]["limit"] == windows[28][metric]["limit"]


def test_snapshot_rejects_unexpected_fields_or_inconsistent_warmup(tmp_path):
    path = tmp_path / "adaptive_rates.json"
    rows = example_windows()
    data = {"version": 1, "windows": rows, "ended_at": 1234}
    for bad in ({**data, "payload": "invalid"}, {**data, "windows": []}, {**data, "version": 2}):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValidationError):
            read_snapshot(path)
    rows[-1]["udp"]["samples"] = 0
    path.write_text(json.dumps(data))
    with pytest.raises(ValidationError):
        read_snapshot(path)


def dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    return AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=12).run()


def test_dashboard_sensor_states_and_feed_isolation(tmp_path, monkeypatch):
    app = dashboard(tmp_path, monkeypatch)
    assert any("Waiting for adaptive" in m.value for m in app.info)
    path = tmp_path / "adaptive_rates.json"
    path.write_text("broken")
    app.run()
    assert any("snapshot unavailable" in m.value for m in app.warning)
    rows = example_windows()
    for ts, windows in [(time.time(), rows[:5]), (time.time(), rows[:25]), (1, rows)]:
        path.write_text(json.dumps({"version": 1, "ended_at": ts, "windows": windows}))
        app.run()
        assert not app.exception
        if len(windows) == 5:
            assert any("Learning" in p.proto.text for p in app.get("progress"))
        elif len(windows) == 25:
            assert any("Within limits" in s.value for s in app.success)
        else:
            assert any("Stale sensor" in w.value for w in app.warning)
            assert not any("Within limits" in s.value for s in app.success)
    app.toggle(key="soc_replay_enabled").set_value(True).run()
    assert not app.exception
    assert any("Synthetic counts" in m.value for m in app.info)
    assert not any("Stale sensor" in w.value for w in app.warning)
    assert not (tmp_path / "events.jsonl").exists()


def test_dashboard_example_switch_and_fixed_overlay(tmp_path, monkeypatch):
    app = dashboard(tmp_path, monkeypatch)
    app.radio(key="adaptive_source").set_value("Guided example").run()
    app.radio(key="adaptive_metric").set_value("Distinct source MACs").run()
    assert not app.exception
    rows = next(t.value for t in app.table if "Comparison" in t.value)
    assert rows["Count"].tolist() == [12, 201]
    assert rows["Comparison"].tolist() == ["Adaptive only", "Both limits exceeded"]
    assert any(m.label == "Fixed limit" and m.value == "200" for m in app.metric)
    app.toggle(key="adaptive_scale_True").set_value(False).run()
    fig = json.loads(app.get("plotly_chart")[-1].proto.spec)
    assert [s["name"] for s in fig["data"]] == ["Observed", "Baseline", "Learned limit"]
    assert app.dataframe[0].value["Alerts"].sum() == 0

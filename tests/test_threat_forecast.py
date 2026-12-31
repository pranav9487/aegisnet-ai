"""Evaluate forecasts on chronological and saved incident samples."""
from datetime import datetime, timezone
import json

import pytest

from streamlit.testing.v1 import AppTest

from src.memory.network_graph import NetworkGraph
from src.ui.dashboard_api import create_app
from src.ui.security_history import DAY
from src.ui.threat_forecast import ROOT, forecast_series, load_forecast

START = int(datetime(2026, 10, 1, tzinfo=timezone.utc).timestamp() // DAY)


def test_forecast_uses_only_preceding_evidence_and_freezes_heldout_fit():
    # Bursty days followed by gaps. Replacing the last label cannot affect any held-out estimate.
    counts = [4 if index % 10 in (0, 1, 2) else 0 for index in range(60)]
    result = forecast_series(counts, START)
    edited = forecast_series([*counts[:-1], 7], START)
    assert result["training_days"] == 31
    assert result["evaluation"]["days"] == 15
    assert result["evaluation"]["alert_days"] == 3
    assert [row["probability"] for row in result["holdout"]] == [row["probability"] for row in edited["holdout"]]
    assert edited["evaluation"]["alert_days"] == 4
    assert result["probability"] != edited["probability"]
    assert result["evaluation"]["brier"] == pytest.approx(sum(
        (row["probability"] - row["alert_recorded"]) ** 2 for row in result["holdout"]
    ) / len(result["holdout"]))


def _record(index, *, ref=None, **extra):
    return {"event_type": "alert", "source": "sensor", "data": {
        "alert_id": ref or f"ALERT-LAB-{index}", "detection_engine": "DNS_INVARIANT", "severity": "HIGH",
        "timestamp": (START + index) * DAY + 60, "layer4_state": {"src_ip": "172.28.0.66"}, **extra,
    }}


def _save(path, records):
    path.write_text("".join(json.dumps(record) + "\n" for record in records) + '{"partial_record": true}')


def test_saved_history_uses_completed_days_and_safe_attribution(tmp_path):
    path = tmp_path / "events.jsonl"
    data = [_record(index) for index in range(60) if index % 10 in (0, 1, 2)]
    data.extend([
        _record(42, ref="ALERT-LAB-2"), _record(55, replay=True), _record(59, simulated=True),
        _record(57, ref="REPLAY-TEST"), _record(85), _record(60),
        _record(2, ref="ALERT-AGGREGATE", detection_engine="UDP_FLOOD_INVARIANT"),
    ])
    _save(path, data)
    graph = NetworkGraph(ROOT / "data/topology_graph.json")
    result = load_forecast(path, graph, now=(START + 60) * DAY + 120)
    views = {row["id"]: row for row in result["series"]}
    assert not result["historical"]
    assert result["forecast_date"] == datetime.fromtimestamp((START + 60) * DAY, timezone.utc).date().isoformat()
    assert views["lab"]["total_alerts"] == 19
    assert views["source:172.28.0.66"]["total_alerts"] == 18
    assert views["detector:UDP_FLOOD"]["total_alerts"] == 1
    assert views["detector:UDP_FLOOD"]["probability"] is None
    assert set(views["lab"]["holdout"][0]) == {"date", "alert_recorded", "probability"}
    archived = load_forecast(path, graph, now=(START + 68) * DAY)
    assert archived["historical"]


def test_no_history_and_insufficient_training_are_explicit(tmp_path):
    graph = NetworkGraph(ROOT / "data/topology_graph.json")
    path = tmp_path / "empty.jsonl"
    assert load_forecast(path, graph, now=START * DAY)["series"] == []
    assert forecast_series([0] * 30, START)["notice"].startswith("More recorded")
    missing_labels = forecast_series([0] * 60, START)
    assert missing_labels["probability"] is None
    assert "Training needs both" in missing_labels["notice"]


def test_api_and_streamlit_show_the_same_held_out_results(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    _save(path, [_record(i) for i in range(59) if i % 5 in (0, 1)])
    monkeypatch.setattr("time.time", lambda: (START + 61) * DAY)
    app = create_app()
    app.config["EVENTS"] = path
    result = app.test_client().get("/api/threat-forecast")
    assert result.status_code == 200 and result.json["series"][0]["evaluation"]

    page = AppTest.from_string(f"""
from pathlib import Path
from src.ui.threat_forecast_view import render_threat_forecast
render_threat_forecast(Path({str(path)!r}), Path({str(ROOT / "data/topology_graph.json")!r}), {{}})
""").run()
    assert not page.exception
    assert result.json["series"][0]["id"] == "lab"
    score = result.json["series"][0]["evaluation"]
    assert any(f"{score['days']} held-out days" in line.value for line in page.caption)
    assert len(page.dataframe[0].value) == score["days"]

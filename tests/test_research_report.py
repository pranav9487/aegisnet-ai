"""Verify the research report on both dashboard entry points."""
from datetime import datetime, timezone
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from streamlit.testing.v1 import AppTest

from src.memory.benchmark_history import publish_report
from src.ui.dashboard_api import create_app
from src.ui.research_report import BENCHMARK_CONFIG

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 29, 12, tzinfo=timezone.utc)


def _fixture(tmp_path):
    paths = {key: tmp_path / filename for key, filename in BENCHMARK_CONFIG.items()}
    events = tmp_path / "incidents.jsonl"
    raw = {"alert_id": "one", "timestamp_utc": NOW.isoformat(), "detection_engine": "ARP_INVARIANT",
           "severity": "HIGH", "raw_private": "do-not-export"}
    rows = [raw, raw, {**raw, "alert_id": "REPLAY-fixture"}, {**raw, "alert_id": "simulated", "simulated": True}]
    events.write_text("".join(json.dumps({"event_type": "alert", "source": "sensor", "data": row}) + "\n"
                              for row in rows), encoding="utf-8")
    for day, hits in [(27, 18), (28, 20)]:
        publish_report(paths["detectors"], "detectors", {
            "completed_at": f"2026-12-{day}T08:00:00+00:00",
            "classes": {"ARP_POISON_MITM": {"hits": hits, "trials": 20}},
            "false_positives": 1, "benign_controls": 20, "raw_private": "do-not-export",
        })
    return events, paths


def test_api_preview_and_downloads_share_the_report_contract(tmp_path, monkeypatch):
    events, paths = _fixture(tmp_path)
    app = create_app()
    app.config.update({name: paths[kind] for kind, name in BENCHMARK_CONFIG.items()})
    app.config["EVENTS"] = events
    monkeypatch.setattr("src.ui.dashboard_workflows.time.time", lambda: NOW.timestamp())
    client = app.test_client()
    preview = client.get("/api/research-report?days=7").json
    schema = json.loads((ROOT / "schemas/ResearchReport-v1.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(preview)
    assert preview["incidents"]["start_date"] == "2026-12-23"
    assert preview["incidents"]["total"] == 1
    assert preview["incidents"]["daily"] == [{"date": "2026-12-29", "alerts": 1, "high_critical": 1}]
    assert len(preview["benchmarks"]) == 6
    detector = preview["benchmarks"][0]
    assert detector["evidence_source"] == "Offline replay" and detector["run_count"] == 2
    assert detector["metrics"][0]["latest"] == {"value": 100, "samples": 20}
    assert detector["metrics"][0]["previous"] == {"value": 90, "samples": 20}
    assert preview["benchmarks"][1]["status"] == "unavailable"
    assert "do-not-export" not in json.dumps(preview)

    pdf = client.get("/api/research-report?days=7&format=pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF-") and pdf.data.rstrip().endswith(b"%%EOF")
    assert "attachment" in pdf.headers["Content-Disposition"]
    download = client.get("/api/research-report?days=7&format=json")
    assert download.json == preview and "attachment" in download.headers["Content-Disposition"]
    assert client.get("/api/research-report?days=1").status_code == 400
    assert client.get("/api/research-report?format=csv").status_code == 400


def test_streamlit_shows_research_preview_and_download(tmp_path, monkeypatch):
    events, paths = _fixture(tmp_path)
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(events))
    monkeypatch.setenv("AEGIS_BENCHMARK_FILE", str(paths["detectors"]))
    monkeypatch.setattr("src.ui.research_report_view.time.time", lambda: NOW.timestamp())
    dashboard = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    next(radio for radio in dashboard.radio if radio.label == "Analytics source").set_value("Research report").run()
    assert not dashboard.exception
    assert any("unique sensor alerts" in caption.value and "1 unique" in caption.value for caption in dashboard.caption)
    table = next(table.value for table in dashboard.table if "Saved runs" in table.value.columns)
    assert table.iloc[0]["Saved runs"] == 2
    assert any(button.proto.label == "Download research report" for button in dashboard.get("download_button"))
    next(widget for widget in dashboard.selectbox if widget.label == "Research report format").set_value("json").run()
    assert not dashboard.exception
    assert any(button.proto.label == "Download research report" for button in dashboard.get("download_button"))


def test_unavailable_incident_data_is_not_reported_as_zero(tmp_path):
    app = create_app()
    app.config.update({name: tmp_path / name for name in BENCHMARK_CONFIG.values()})
    app.config["EVENTS"] = tmp_path / "missing.jsonl"
    report = app.test_client().get("/api/research-report").json
    assert report["incidents"]["status"] == "missing"
    assert report["incidents"]["total"] is None
    assert all(section["status"] == "unavailable" for section in report["benchmarks"])

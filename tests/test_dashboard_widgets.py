import json
import random
import subprocess
from pathlib import Path

from streamlit.testing.v1 import AppTest

from src.sensor.observation_replay import SCENARIOS, replay

ROOT = Path(__file__).resolve().parents[1]


def test_metric_panel_selection(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=15)
    labels = ["ARP poisoning", "TCP session hijack", "ICMP redirect", "DNS spoofing",
              "Rogue DHCP", "MAC flooding", "UDP flooding"]
    for count, ((attack, (engine, _)), label) in enumerate(zip(SCENARIOS.items(), labels), 1):
        raw = next(a for a in replay(engine, True, random.Random(42)) if a["detection_engine"] == engine)
        with path.open("a") as stream:
            stream.write(json.dumps({"event_type": "alert", "data": raw}) + "\n")
        app.run()
        assert not app.exception
        assert app.selectbox(key="metric_class").options == ["Follow latest", *labels]
        assert app.dataframe[0].value.iloc[0]["Class"] == attack
        assert any(attack in c.value for c in app.caption)
        assert any(f"**{label}**" == m.value for m in app.markdown)
        fig = json.loads(app.get("plotly_chart")[0].proto.spec)
        nodes = next(trace for trace in fig["data"] if trace.get("mode") == "markers+text")
        assert any(f"<b>{label}</b>" in text for text in nodes["text"])
        if attack == "MAC_FLOOD_CAM_OVERFLOW":
            assert any("blue-ai-defender" in text and f"<b>{label}</b>" in text for text in nodes["text"])
        table = app.dataframe[1].value.set_index("Class")
        assert list(table.index) == list(SCENARIOS)
        assert table.loc[attack, "Alerts"] == 1
        assert table["Alerts"].sum() == count
        assert table["Live MTTR (ms)"].isna().all()
    app.selectbox(key="metric_class").select("ARP_POISON_MITM").run()
    assert any("ARP binding mismatch" in c.value for c in app.caption)
    assert app.dataframe[1].value["Alerts"].sum() == 7
    app.selectbox[2].select("UDP_FLOOD").run()
    assert app.dataframe[0].value["Class"].tolist() == ["UDP_FLOOD"]
    assert app.dataframe[1].value["Alerts"].sum() == 7


def test_scorecard_per_class(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"classes": {
        attack: {"trials": 20, "recall_pct": 95.0, "replay_mttd_ms": 1.5} for attack in SCENARIOS
    }}))
    monkeypatch.setenv("AEGIS_BENCHMARK_FILE", str(report))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "empty.jsonl"))

    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    assert not app.exception
    table = app.dataframe[0].value.set_index("Class")
    assert table.index.tolist() == list(SCENARIOS)
    assert table["Replay recall (%)"].tolist() == [95.0] * 7
    assert table["Replay MTTD (ms)"].tolist() == [1.5] * 7
    assert table["Live MTTR (ms)"].isna().all()
    assert table["Replay token cost / incident"].tolist() == [0.0] * 7


def test_mttr_matches_policy_and_alert(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    records = [
        {"event_type": "alert", "data": {"detection_engine": "ARP_INVARIANT", "alert_id": "a",
                                        "timestamp_utc": "2026-01-01T00:00:00Z"}},
        {"event_type": "alert", "data": {"detection_engine": "UDP_FLOOD_INVARIANT", "alert_id": "b",
                                        "timestamp_utc": "2026-01-01T00:00:01Z"}},
        {"event_type": "policy", "data": {"policy_id": "p", "alert_ref": "a"}},
        {"event_type": "enforcement", "data": {"policy_id": "p"}, "ts": "2026-01-01T00:00:02Z"},
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    assert not app.exception
    table = app.dataframe[1].value.set_index("Class")
    assert table["Live MTTR (ms)"].dropna().to_dict() == {"ARP_POISON_MITM": 2000.0}
    alerts = app.dataframe[0].value.set_index("Class")
    assert alerts["Response"].to_dict() == {
        "ARP_POISON_MITM": "Enforcement recorded",
        "UDP_FLOOD": "Monitor only",
    }
    assert app.button[0].label == "Simulate attack"
    app.toggle(key="soc_replay_enabled").set_value(True).run()
    assert not app.exception
    assert app.dataframe[0].value["Alerts"].sum() == 0
    app.toggle(key="soc_replay_enabled").set_value(False).run()
    assert not app.exception
    assert len(app.dataframe[0].value) == 2


def test_replay_shows_defender_decision_without_live_enforcement(tmp_path, monkeypatch):
    from src.agents.orchestrator import preview_defense

    path = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    engine, _ = SCENARIOS["ARP_POISON_MITM"]
    alert, = replay(engine, True, random.Random(42))
    preview = preview_defense(alert)
    assert preview["status"] == "Would isolate source MAC"

    def run_replay(args, **kwargs):
        assert args[-2:] == ["ARP_POISON_MITM", "--preview-response"]
        output = json.dumps({"alert": alert, "defense_preview": preview})
        return subprocess.CompletedProcess(args, 0, output, "")

    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    assert app.button[0].label == "Simulate attack"
    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", run_replay)
        app.button[0].click().run()
    assert not app.exception
    assert app.toggle(key="soc_replay_enabled").value
    assert "Would isolate red-attacker" in app.info[0].value
    assert any("Would apply IPsec ESP" in item.value for item in app.markdown)
    assert app.dataframe[0].value.iloc[0]["Response"] == "Would isolate source MAC"
    assert app.dataframe[2].value["Stage"].tolist() == ["Defender preview", "Sensor"]
    assert not path.exists()

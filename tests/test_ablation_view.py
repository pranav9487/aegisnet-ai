import json
from pathlib import Path
from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from src.memory.diverse_ranker import DiverseRanker
from tests.sera_ablation import MONITOR, RATE_LIMIT, Case, run_ablation

ROOT = Path(__file__).resolve().parents[1]
METHODS = ["Rule-only", "Vector top-k", "SERA-IDS (diverse + symbolic)"]


def make_report():
    cases = [
        Case("udp-burst", "UDP_FLOOD", RATE_LIMIT, "Elevated heartbeat packet rate",
             {"protocol": "UDP", "dst_port": 9000, "udp_pps": 60, "source_ip": "172.28.0.66"}),
        Case("benign", "BENIGN_SPIKE", MONITOR, "Normal heartbeat packet rate",
             {"protocol": "UDP", "dst_port": 9000, "udp_pps": 30, "source_ip": "172.28.0.66"}),
    ]
    rules = [
        {"rule_id": "UDP-001", "attack_class": "UDP_FLOOD", "behavior_summary": "High datagram rate.",
         "symbolic_conditions": [{"field": "udp_pps", "op": ">", "value": 50}],
         "mandated_remediation": RATE_LIMIT, "confidence_rating": 0.9},
        {"rule_id": "BEN-001", "attack_class": "BENIGN_SPIKE", "behavior_summary": "Steady datagrams.",
         "symbolic_conditions": [{"field": "udp_pps", "op": "<=", "value": 50}],
         "mandated_remediation": MONITOR, "confidence_rating": 0.7},
    ]
    store = Mock()
    store.query_candidates.side_effect = lambda query_text, n_results: rules[:n_results]
    return run_ablation(cases, rules, DiverseRanker(store), seed=42)


def test_ablation_comparison_and_case_evidence(tmp_path, monkeypatch):
    report_path = tmp_path / "ablation.json"
    report = make_report()
    report_path.write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(report_path))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))

    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    assert not app.exception
    assert any(item.value == "SERA-IDS ablation benchmark" for item in app.subheader)
    comparison = app.dataframe[1].value
    assert comparison["Method"].tolist() == METHODS
    assert comparison["Correct top-1 classification"].tolist() == ["2/2", "1/2", "2/2"]
    assert comparison["Correct response after safety checks"].tolist() == ["2/2"] * 3
    assert comparison["Benign false positives"].tolist() == [0, 1, 0]

    app.selectbox(key="ablation_metric").select("p95 decision latency (ms)").run()
    chart = json.loads(app.get("plotly_chart")[-1].proto.spec)
    assert chart["data"][0]["x"] == METHODS
    assert chart["data"][0]["y"] == [method["summary"]["decision_latency_ms"]["p95"]
                                    for method in report["methods"].values()]

    app.selectbox(key="ablation_class").select("UDP_FLOOD").run()
    assert not app.exception
    assert app.selectbox(key="ablation_case").value == "udp-burst"
    assert app.dataframe[2].value["Recall (%)"].tolist() == [100.0] * 3
    assert app.dataframe[3].value["Retained rules"].tolist() == ["UDP-001", "UDP-001, BEN-001", "UDP-001"]


def test_ablation_report_can_be_reloaded_after_missing_or_invalid_data(tmp_path, monkeypatch):
    report_path = tmp_path / "ablation.json"
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(report_path))
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    assert any("No saved ablation report" in item.value for item in app.info)
    assert any("-m tests.sera_ablation" in item.value for item in app.code)

    report_path.write_text('{"schema_version": 2}', encoding="utf-8")
    app.button[1].click().run()
    assert any("Invalid ablation report" in item.value for item in app.error)
    assert not app.exception

    report = make_report()
    report["methods"]["vector_top_k"]["cases"][0]["case_id"] = "different-case"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    app.button[1].click().run()
    assert any("same uniquely labeled cases" in item.value for item in app.error)

    report_path.write_text(json.dumps(make_report()), encoding="utf-8")
    app.button[1].click().run()
    assert not app.error
    assert not app.exception
    assert app.dataframe[1].value["Method"].tolist() == METHODS

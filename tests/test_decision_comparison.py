"""Check incident-scoped comparisons through Flask and Streamlit."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from src.agents import orchestrator
from src.memory.diverse_ranker import DiverseRanker
from src.ui import decision_comparison as comparison
from src.ui.dashboard_api import create_app
from src.ui.incident_evidence import incident_event, load_rule_catalog
from src.ui.replay import replay_alert

ROOT = Path(__file__).resolve().parents[1]
DNS = "DNS_SPOOF_MITM"


def _local_rules(monkeypatch):
    catalog = {rule["rule_id"]: rule for rule in load_rule_catalog(ROOT / "data/raw_rules")}
    store = Mock()
    store.query_candidates.return_value = [catalog["EXP-075"], catalog["EXP-064"]]
    monkeypatch.setattr(comparison, "_local_ranker", lambda _: DiverseRanker(store))
    return store


def _triage(ref, **overrides):
    return {"event_type": "triage", "source": "orchestrator", "data": {
        "alert_ref": ref, "provider": "groq", "attack_class": "ICMP_REDIRECT_POISON", "confidence": 0.8,
        "experience_rule_ids": ["EXP-064"], "triage_notes": "test-model-text", **overrides,
    }}


def test_api_compares_same_incident_and_ignores_unrelated_llm_events(tmp_path, monkeypatch):
    store = _local_rules(monkeypatch)
    fixture = replay_alert(DNS)["raw_payload"]
    raw = {key: value for key, value in fixture.items() if key not in ("replay", "source", "incident_id")}
    path = tmp_path / "events.jsonl"
    events = [{"event_type": "alert", "source": "sensor", "data": raw}, _triage(raw["alert_id"]),
              _triage("another-incident", attack_class=DNS)]
    path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    app = create_app()
    app.config["EVENTS"] = path
    client = app.test_client()

    response = client.get("/api/decision-comparison/live/" + raw["alert_id"])
    assert response.status_code == 200
    data = response.json
    assert data["incident_id"] == raw["alert_id"]
    llm, deterministic, sera = data["methods"]
    assert llm["source"] == "Recorded triage · Groq" and llm["confidence"] == 0.8
    assert llm["classification"] == "ICMP_REDIRECT_POISON" and llm["response"] is None
    assert deterministic["classification"] == sera["classification"] == DNS
    assert deterministic["response"] == "Filter UDP replies on port 53"
    assert sera["response"] == "Monitor only"
    assert [row["result"] for row in data["class_comparisons"]] == ["Differ", "Differ", "Agree"]
    assert [rule["retained"] for rule in data["sera_shortlist"]] == [False, True]
    assert "duplicate_response_ids >= 2 (observed 2)" in data["sera_shortlist"][1]["conditions"]
    assert "test-model-text" not in response.get_data(as_text=True)
    query = store.query_candidates.call_args.kwargs["query_text"]
    assert raw["layer4_state"]["src_ip"] not in query and DNS not in query
    assert client.get("/api/decision-comparison/live/not-found").status_code == 404

    replay = client.get(f"/api/decision-comparison/fixture/{DNS}").json
    assert replay["methods"][0]["source"] == "Unavailable"
    assert replay["class_comparisons"] == [{"left": "Deterministic rules", "right": "SERA-IDS", "result": "Agree"}]


def test_streamlit_compares_replay_and_explains_predicate_results(tmp_path, monkeypatch):
    _local_rules(monkeypatch)
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py")).run()
    app.selectbox[0].select(DNS)
    app.button[0].click().run()
    app.button(key="compare_incident_decisions").click().run()
    assert not app.exception
    rows = next(table.value for table in app.table if "Model confidence" in table.value.columns)
    assert rows["Method"].tolist() == list(comparison.METHODS)
    assert rows["Classification"].tolist() == ["—", "DNS spoofing", "DNS spoofing"]
    shortlist = next(table.value for table in app.table if "Conditions and observations" in table.value.columns)
    assert shortlist["Predicates"].tolist() == ["Failed", "Passed"]
    assert any("Deterministic rules and SERA-IDS · Agree" in item.value for item in app.text)
    monkeypatch.setenv("GROQ_API_KEY", "unused-test-placeholder")
    monkeypatch.setattr(orchestrator, "_llm_call_with_fallback", lambda *_, **__: (
        '{"attack_class":"DNS_SPOOF_MITM","confidence":0.92,"signals":["dns_answer_mismatch"]}', "groq",
    ))
    app.button(key="run_incident_llm").click().run()
    assert not app.exception
    rows = next(table.value for table in app.table if "Model confidence" in table.value.columns)
    assert rows["Source"].iat[0] == "On-demand triage · Groq"
    assert rows["Model confidence"].iat[0] == "92%"


def test_missing_index_preserves_other_results(tmp_path, monkeypatch):
    directory = tmp_path / "missing-index"
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(directory))
    alert = replay_alert(DNS)
    ref = alert["raw_payload"]["alert_id"]
    events = [incident_event(_triage(ref)), incident_event(_triage(ref, classification_source="deterministic"))]
    result = comparison.compare_decisions(alert, "live", events)
    assert result["methods"][0]["classification"] is None
    assert result["methods"][1]["classification"] == DNS
    assert result["methods"][2]["source"] == "Unavailable"
    assert not result["class_comparisons"] and not directory.exists()


def test_on_demand_model_is_explicit_and_sends_only_observed_features(monkeypatch):
    _local_rules(monkeypatch)
    monkeypatch.setenv("GROQ_API_KEY", "unused-test-placeholder")
    provider = Mock(return_value=(
        '{"attack_class":"DNS_SPOOF_MITM","confidence":0.91,"signals":["dns_answer_mismatch","duplicate_response_ids"]}',
        "groq",
    ))
    monkeypatch.setattr(orchestrator, "_llm_call_with_fallback", provider)
    client = create_app().test_client()
    path = f"/api/decision-comparison/fixture/{DNS}"
    assert client.get(path).json["methods"][0]["source"] == "Unavailable"
    assert client.post(path, json={}).status_code == 400
    assert client.post(path, json={"run_llm": True}, headers={"Origin": "https://example.invalid"}).status_code == 403
    provider.assert_not_called()

    data = client.post(path, json={"run_llm": True}).json
    assert data["incident_id"] == "REPLAY-DNS-01"
    assert [pair["result"] for pair in data["class_comparisons"]] == ["Agree", "Agree", "Agree"]
    assert data["methods"][0]["source"] == "On-demand triage · Groq"
    assert "duplicate_response_ids = 2" in data["methods"][0]["explanation"]
    observations = json.loads(provider.call_args.args[0])
    assert observations["dns_answer_mismatch"] is True
    assert observations["duplicate_response_ids"] == 2
    assert all(key in (*comparison.FIELD_PATHS, "protocol") for key in observations)
    assert data["methods"][0]["response"] is None

    provider.return_value = ('{"attack_class":"DNS_SPOOF_MITM","confidence":0.91,"signals":["untrusted text"]}', "groq")
    response = client.post(path, json={"run_llm": True})
    assert response.json["methods"][0]["source"] == "Unavailable"
    assert "untrusted text" not in response.get_data(as_text=True)


def test_invalid_model_class_is_recorded_as_deterministic(monkeypatch):
    publish = Mock()
    monkeypatch.setattr("src.events.emit_event", publish)
    monkeypatch.setattr(orchestrator, "_llm_call_with_fallback", lambda *_, **__: ('{"attack_class":"unknown"}', "groq"))
    raw = deepcopy(replay_alert(DNS)["raw_payload"])
    state = orchestrator.node_threat_triage({"telemetry": raw})
    assert state["triage_diagnostic"]["attack_class"] == DNS
    assert publish.call_args.args[2]["classification_source"] == "deterministic"

import json
from pathlib import Path
from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from src.enforcer.verifier import ActiveHealthVerifier
from src.ui.incident_evidence import incident_event, load_rule_catalog, matching_rules, related_events
from src.ui.replay import replay_alert

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "src/ui/dashboard.py"


def test_rule_matches_report_exact_predicates():
    alert = replay_alert("UDP_FLOOD")
    matches = matching_rules(alert, load_rule_catalog(ROOT / "data/raw_rules"))
    assert matches
    assert all("observed 51" in rule["Conditions met"] for rule in matches)
    assert all(row["Rule"].startswith("EXP-") for row in matches)


def test_unlinked_or_ambiguous_outcomes_are_not_attributed():
    records = [
        {"event_type": "health_check", "data": {"passed": True}},
        {"event_type": "health_check", "data": {"policy_id": "conflict", "passed": True}},
        {"event_type": "policy", "data": {"policy_id": "conflict", "alert_ref": "one"}},
        {"event_type": "policy", "data": {"policy_id": "conflict", "alert_ref": "two"}},
        {"event_type": "health_check", "data": {"policy_id": "consistent", "passed": False}},
        {"event_type": "policy", "data": {"policy_id": "consistent", "alert_ref": "one"}},
    ]
    events = [summary for entry in records if (summary := incident_event(entry))]
    outcomes = [event for event in related_events("one", events) if event["kind"] == "health_check"]
    assert [event["policy_id"] for event in outcomes] == ["consistent"]
    assert "Probe failed" in outcomes[0]["details"]


def test_dashboard_shows_replay_evidence_without_recovery_claim(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    app = AppTest.from_file(str(DASHBOARD)).run()
    app.selectbox[0].select("UDP_FLOOD")
    app.button[0].click().run()

    assert not app.exception
    assert app.selectbox(key="incident_selection_replay").value == "Follow latest"
    assert any("Saved fixture replay" in item.value for item in app.markdown)
    assert any("exceeded the rate limit" in item.value for item in app.caption)
    assert any("Dry run only" in item.value for item in app.caption)
    assert any("Conditions met" in table.value.columns for table in app.table)


def test_dashboard_shows_only_selected_incident_outcomes(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(path))
    records = [
        {"event_type": "alert", "data": {
            "alert_id": alert_id, "detection_engine": "ARP_INVARIANT",
            "timestamp_utc": "2026-01-02T00:00:00Z",
        }} for alert_id in ("first", "second")
    ]
    records += [
        {"event_type": "triage", "data": {
            "alert_ref": "first", "experience_rule_ids": ["EXP-001"], "provider": "groq",
        }},
        {"event_type": "policy", "data": {
            "policy_id": "policy-first", "alert_ref": "first",
            "ipsec_configuration": {"apply_ipsec": True, "key_material_hex": "sensitive-test-value"},
        }},
        {"event_type": "policy_validated", "data": {"policy_id": "policy-first", "alert_ref": "first"}},
        {"event_type": "enforcement", "data": {"policy_id": "policy-first", "ipsec_applied": True}},
        {"event_type": "health_check", "data": {
            "policy_id": "policy-first", "passed": False, "latency_ms": 2100,
            "probe_mode": "simulated", "rollback_triggered": True,
        }},
        {"event_type": "health_check", "data": {"passed": True, "latency_ms": 999}},
    ]
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    app = AppTest.from_file(str(DASHBOARD)).run()
    assert any("No linked enforcement" in item.value for item in app.caption)

    app.selectbox(key="incident_selection_live").select("first").run()
    assert not app.exception
    assert any("Rules supplied to triage · EXP-001" in item.value for item in app.text)
    timeline = next(table.value for table in app.table if "Stage" in table.value.columns)
    assert timeline["Stage"].tolist() == [
        "Triage", "Policy proposed", "Policy validated", "Enforcement recorded", "Health check",
    ]
    assert "Simulated probe · Rollback triggered" in timeline.iloc[-1]["Evidence"]
    assert "999" not in timeline.to_string()
    assert "sensitive-test-value" not in timeline.to_string()


def test_verifier_emits_correlatable_simulated_health_result(monkeypatch):
    publish = Mock()
    monkeypatch.setattr("src.events.emit_event", publish)
    verifier = ActiveHealthVerifier(enforcement_engine=Mock())
    assert verifier.verify_and_remediate(
        policy={"policy_id": "policy-first", "alert_ref": "first"}, simulated_latency_ms=50,
    )
    kind, source, data = publish.call_args.args
    assert (kind, source) == ("health_check", "verifier")
    assert (data["alert_ref"], data["policy_id"], data["probe_mode"]) == ("first", "policy-first", "simulated")

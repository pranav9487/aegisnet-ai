import json
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.memory.decision_reviews import export_evidence, load_reviews, save_review
from src.ui.decision_review_view import decisions_for
from src.ui.incident_evidence import incident_event
from src.ui.replay import REPLAY_CLASSES, preview_replay, replay_alert

ROOT = Path(__file__).resolve().parents[1]


def fixture_decision(attack="UDP_FLOOD"):
    alert = replay_alert(attack)
    preview = preview_replay(alert)
    preview["dry_run"] = "command-must-not-appear"
    return decisions_for(alert, True, preview, [], [{"Rule": "EXP-001"}])[0]


@pytest.mark.parametrize("attack", sorted(REPLAY_CLASSES))
def test_replay_review_is_local_and_sanitized(tmp_path, monkeypatch, attack):
    run = Mock(side_effect=AssertionError("Reviews cannot execute commands"))
    monkeypatch.setattr(subprocess, "run", run)
    path = tmp_path / "reviews.db"
    decision = fixture_decision(attack)
    assert decision.triage_confidence is None and decision.kind == "Deterministic preview"
    assert decision.catalog_rules == ("EXP-001",) and not decision.triage_rules
    assert load_reviews(path, replay=True) == [] and not path.exists()
    saved = save_review(path, decision, "Needs review", "local-only")
    assert load_reviews(path, replay=False) == []
    assert load_reviews(path, replay=True) == [saved]
    data = export_evidence(decision, saved)
    assert json.loads(data)["verdict"] == "Needs review"
    assert "local-only" not in data and "command-must-not-appear" not in data
    assert "key_material_hex" not in data and "dry_run" not in data
    run.assert_not_called()


def test_corrections_replace_only_the_same_decision(tmp_path):
    path = tmp_path / "reviews.db"
    first = fixture_decision()
    other = replace(first, recommendation="Monitor only")
    live = replace(first, origin="Live")
    save_review(path, first, "Needs review")
    save_review(path, other, "Incorrect response")
    save_review(path, live, "False positive")
    updated = save_review(path, first, "Correct decision", "checked")
    assert len(load_reviews(path, replay=True)) == 2
    assert load_reviews(path, replay=True, decision_id=first.decision_id) == [updated]
    assert load_reviews(path, replay=False)[0].verdict == "False positive"
    with pytest.raises(ValueError):
        export_evidence(other, updated)
    with pytest.raises(ValueError):
        save_review(path, first, "Enforce")
    with pytest.raises(ValueError):
        save_review(path, first, "Needs review", "x" * 401)


def test_legacy_preview_requires_valid_reference_and_distinguishes_simulation():
    alert = replay_alert("DNS_SPOOF_MITM")
    preview = {"status": "Would isolate source MAC", "ipsec_proposed": True}
    assert decisions_for(alert, False, preview, [], []) == []
    alert = {**alert, "attack_class": "ARP_POISON_MITM", "raw_payload": {"alert_id": "arp-one"},
             "replay": False, "incident_id": None}
    decision, = decisions_for(alert, True, preview, [], [])
    assert decision.origin == "Docker simulation" and "IPsec" in decision.recommendation
    assert not decisions_for(alert, False, None, [], [])
    alert["raw_payload"].pop("alert_id")
    assert not decisions_for(alert, True, preview, [], [])


def live_events():
    return [
        {"event_type": "alert", "data": {"alert_id": "case-one", "detection_engine": "ARP_INVARIANT",
                                         "layer2_state": {"delta_arp": 1}, "timestamp_utc": "2026-01-01T00:00:00Z"}},
        {"event_type": "triage", "data": {
            "alert_ref": "case-one", "provider": "groq", "attack_class": "ARP_POISON_MITM",
            "confidence": 0.84, "experience_rule_ids": ["EXP-001"], "reasoning": "private-model-text",
        }},
        {"event_type": "policy", "data": {
            "alert_ref": "case-one", "policy_id": "policy-one",
            "mac_isolation": {"drop_attacker_mac": True},
            "ipsec_configuration": {"apply_ipsec": True, "key_material_hex": "private-key"},
        }},
    ]


def test_evidence_separates_policy_and_triage_and_rejects_missing_links():
    from src.ui.event_normalizer import read_alert
    raw, triage, policy = live_events()
    alert = read_alert(raw)
    events = [incident_event(triage), incident_event(policy)]
    proposal, classification = decisions_for(alert, False, None, events, [])
    assert proposal.recommendation == "MAC isolation + IPsec ESP"
    assert proposal.policy_id == "policy-one" and proposal.triage_confidence is None
    assert classification.triage_provider == "groq" and classification.triage_confidence == 0.84
    assert classification.triage_rules == ("EXP-001",)
    assert "private-" not in export_evidence(proposal) + export_evidence(classification)
    triage["data"].update(confidence=2, provider="unknown")
    item, = decisions_for(alert, False, None, [incident_event(triage)], [])
    assert item.triage_confidence is None and item.triage_provider is None
    alert["raw_payload"]["alert_id"] = "case-two"
    assert not decisions_for(alert, False, None, events, [])


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    for name, filename in (("REVIEWS", "reviews.db"), ("EVENTS", "events.jsonl"),
                           ("FAILURE_HISTORY", "failures.db"), ("SERA_ABLATION", "ablation.json")):
        monkeypatch.setenv(f"AEGIS_{name}_FILE", str(tmp_path / filename))
    return lambda: AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=12).run()


def widget(items, label):
    return next(item for item in items if item.label == label)


def simulate(app, scenario):
    app.selectbox[0].select(scenario)
    app.button[0].click().run()
    assert not app.exception


def test_save_edit_reload_and_feed_switch(dashboard, tmp_path):
    path = tmp_path / "reviews.db"
    app = dashboard()
    simulate(app, "UDP_FLOOD")
    widget(app.button, "Save feedback").click().run()
    assert not path.exists()
    widget(app.radio, "Your assessment").set_value("Needs review")
    widget(app.text_input, "Private note (optional)").set_value("Check baseline")
    widget(app.button, "Save feedback").click().run()
    assert not app.exception and load_reviews(path, replay=True)[0].note == "Check baseline"
    simulate(app, "DNS_SPOOF_MITM")
    assert widget(app.radio, "Your assessment").value is None
    assert not widget(app.text_input, "Private note (optional)").value
    assert len(load_reviews(path, replay=True)) == 1

    app = dashboard()
    app.toggle(key="soc_replay_enabled").set_value(True).run()
    widget(app.radio, "Review source").set_value("Saved reviews").run()
    assert widget(app.radio, "Your assessment").value == "Needs review"
    widget(app.radio, "Your assessment").set_value("Correct decision")
    widget(app.button, "Save feedback").click().run()
    saved, = load_reviews(path, replay=True)
    assert not app.exception and saved.verdict == "Correct decision"
    assert not (tmp_path / "events.jsonl").exists()
    app.toggle(key="soc_replay_enabled").set_value(False).run()
    assert not any("REPLAY-UDP" in item.value for item in app.markdown)


def test_live_feedback_and_similar_decisions(dashboard, tmp_path):
    events = live_events()
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(event) + "\n" for event in events))
    app = dashboard()
    options = widget(app.selectbox, "Decision to review")
    assert len(options.options) == 2
    options.select_index(1).run()
    assert any("groq" in c.value and "84.0%" in c.value for c in app.caption)
    widget(app.radio, "Your assessment").set_value("False positive")
    widget(app.button, "Save feedback").click().run()
    row, = load_reviews(tmp_path / "reviews.db", replay=False)
    assert row.decision.kind == "Triage"
    assert "private-" not in export_evidence(row.decision, row)
    with path.open("a") as stream:
        for event in events[:2]:
            stream.write(json.dumps(event).replace("case-one", "case-two") + "\n")
    app.run()
    assert not app.exception
    assert any("Similar past decisions" in c.value and "False positive (1)" in c.value for c in app.caption)
    assert widget(app.radio, "Your assessment").value is None


def test_invalid_database_reports_an_error_without_breaking_other_views(dashboard, tmp_path):
    (tmp_path / "reviews.db").write_text("invalid database")
    app = dashboard()
    assert not app.exception
    assert any("Decision review unavailable" in e.value for e in app.error)
    assert any(h.value == "Defense Impact Simulator" for h in app.subheader)

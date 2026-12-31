"""Cover the reviewed SERA-IDS update from proposal through rollback."""
import pytest
from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from src.memory.decision_reviews import Decision, save_review
from src.memory.diverse_ranker import DiverseRanker, evaluate_symbolic_predicate
from src.memory.sera_knowledge import KnowledgeStore, apply_revisions
from src.ui import decision_comparison, knowledge_workflow
from src.ui.dashboard_api import create_app
from src.ui.replay import replay_alert

DNS = "DNS_SPOOF_MITM"


def setup_catalog(tmp_path, monkeypatch, *, reviewed_matches_labeled_case=False):
    rule = {
        "rule_id": "EXP-TEST", "attack_class": DNS, "behavior_summary": "DNS duplicate answers",
        "symbolic_conditions": [{"field": "duplicate_response_ids", "op": ">=", "value": 2}],
        "mandated_remediation": "MONITOR_ONLY", "forbidden_actions": ["drop_victim_ip"],
        "confidence_rating": 0.9,
    }
    case = {"case_id": "labeled-dns", "expected_class": DNS,
            "telemetry": {"duplicate_response_ids": 2 if reviewed_matches_labeled_case else 3}}
    experience = Mock()
    experience.get_rule.return_value = rule
    experience.query_candidates.return_value = [rule]
    ranker = DiverseRanker(experience)
    monkeypatch.setattr(knowledge_workflow, "_local_ranker", lambda _: ranker)
    monkeypatch.setattr(decision_comparison, "_local_ranker", lambda _: ranker)
    monkeypatch.setattr(knowledge_workflow, "_load_cases", lambda: [case])
    monkeypatch.setenv("AEGIS_SERA_KNOWLEDGE_FILE", str(tmp_path / "knowledge.db"))
    monkeypatch.setenv("AEGIS_REVIEWS_FILE", str(tmp_path / "reviews.db"))
    review = save_review(tmp_path / "reviews.db", Decision(
        "Fixture", "REPLAY-DNS-01", "REPLAY-DNS-01", DNS, "Deterministic preview", "Monitor only",
        None, None, None, "DNS answer mismatch", 1, (rule["rule_id"],), (),
    ), "False positive", "private note")
    case["telemetry"]["dns_answer_mismatch"] = int(reviewed_matches_labeled_case)
    raw = replay_alert(DNS)["raw_payload"]
    return rule, review, raw


def test_approval_and_rollback_change_the_actual_dashboard_shortlist(tmp_path, monkeypatch):
    rule, review, raw = setup_catalog(tmp_path, monkeypatch)
    client = create_app().test_client()
    route = "/api/sera-knowledge"
    proposal = {"action": "propose", "review_id": review.decision.decision_id, "rule_id": rule["rule_id"]}
    assert client.post(route, json=proposal, headers={"Origin": "https://outside.invalid"}).status_code == 403
    assert client.post(route, json={**proposal, "rule_id": "unknown"}).status_code == 400
    revision = client.post(route, json=proposal).json["revision"]
    assert client.post(route, json=proposal).json["revision"] == revision

    def act(action, **values):
        return client.post(route, json={"action": action, "revision": revision, **values})

    def compare():
        return client.get(f"/api/decision-comparison/fixture/{DNS}").json["sera_shortlist"]

    assert compare()[0]["retained"]
    assert act("approve", confirm=True).status_code == 400
    assert act("evaluate").status_code == 200
    data = client.get(route)
    assert "private note" not in data.get_data(as_text=True)
    assert data.json["revisions"][0]["report"]["passed"]
    assert act("approve").status_code == 400
    assert act("approve", confirm=True).status_code == 200
    assert not compare()[0]["retained"]
    _, active, _ = KnowledgeStore(tmp_path / "knowledge.db").snapshot()
    assert not evaluate_symbolic_predicate(raw, apply_revisions([rule], active)[0])
    assert evaluate_symbolic_predicate(raw, rule)
    assert act("rollback", confirm=True).status_code == 200
    assert compare()[0]["retained"]
    assert client.get(route).json["revisions"][0]["state"] == "Rolled back"
    assert act("rollback", confirm=True).status_code == 400


def test_streamlit_evaluation_blocks_a_regressing_candidate(tmp_path, monkeypatch):
    setup_catalog(tmp_path, monkeypatch, reviewed_matches_labeled_case=True)
    app = AppTest.from_string(f"""
from pathlib import Path
from src.ui.knowledge_view import render_knowledge_base
render_knowledge_base(Path({str(tmp_path / "reviews.db")!r}))
""").run()
    app.button[0].click().run()
    app.button[1].click().run()
    assert not app.exception
    assert any("Evaluation blocked" in item.value for item in app.warning)
    assert app.button[2].disabled
    row = KnowledgeStore(tmp_path / "knowledge.db").snapshot()[2][0]
    assert row["report"]["regressions"] == ["labeled-dns"]
    response = create_app().test_client().post("/api/sera-knowledge", json={
        "action": "approve", "revision": row["revision"], "confirm": True,
    })
    assert response.status_code == 400


def test_stale_evaluation_and_multiple_revision_rollback(tmp_path, monkeypatch):
    rule, _, _ = setup_catalog(tmp_path, monkeypatch)
    store = KnowledgeStore(tmp_path / "knowledge.db")
    report = {"passed": True}
    first = store.propose(rule, [{"field": "duplicate_response_ids", "op": "!=", "value": 5}],
                          {"id": "first"}, 0, None)
    stale = store.propose(rule, [{"field": "duplicate_response_ids", "op": "!=", "value": 6}],
                          {"id": "other"}, 0, None)
    store.save_report(first, 0, report)
    store.save_report(stale, 0, report)
    store.approve(first, 0, report)
    with pytest.raises(ValueError, match="active catalog changed"):
        store.approve(stale, 0, report)

    prior = store.snapshot()[1][rule["rule_id"]]["conditions"]
    second = store.propose(rule, [*prior, {"field": "duplicate_response_ids", "op": "!=", "value": 7}],
                           {"id": "second"}, 1, first)
    store.save_report(second, 1, report)
    store.approve(second, 1, report)
    store.rollback(second)
    assert store.snapshot()[1][rule["rule_id"]]["revision"] == first

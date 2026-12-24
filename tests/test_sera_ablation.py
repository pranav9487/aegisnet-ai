from unittest.mock import Mock

import pytest

from src.memory.diverse_ranker import DiverseRanker
from tests.sera_ablation import (
    ABSTAIN, ISOLATE, METHODS, MONITOR, POOL_SIZE, RATE_LIMIT, TOP_K, Case, guard_recommendation,
    load_cases, load_rules, run_ablation,
)


def test_benchmark_covers_all_classes_and_keeps_observations_out_of_rule_corpus():
    cases = load_cases()
    rules = load_rules()
    assert len(cases) == len({case.case_id for case in cases})
    assert len({case.expected_class for case in cases}) == 8
    assert not {case.observation for case in cases} & {rule["behavior_summary"] for rule in rules}


def test_same_cases_use_different_retrieval_stages():
    udp = Case("udp-1", "UDP_FLOOD", RATE_LIMIT, "Elevated heartbeat packet rate", {
        "protocol": "UDP", "dst_port": 9000, "udp_pps": 60, "source_ip": "172.28.0.66",
    })
    benign = Case("benign-1", "BENIGN_SPIKE", MONITOR, "Steady heartbeat packet rate", {
        "protocol": "UDP", "dst_port": 9000, "udp_pps": 30, "source_ip": "172.28.0.66",
    })
    wrong_rule = {
        "rule_id": "UDP-001", "attack_class": "UDP_FLOOD", "behavior_summary": "High packet arrival volume.",
        "symbolic_conditions": [{"field": "udp_pps", "op": ">", "value": 50}],
        "mandated_remediation": RATE_LIMIT, "confidence_rating": 0.5,
    }
    safe_rule = {
        "rule_id": "BEN-001", "attack_class": "BENIGN_SPIKE", "behavior_summary": "Steady datagram volume.",
        "symbolic_conditions": [{"field": "udp_pps", "op": "<=", "value": 50}],
        "mandated_remediation": MONITOR, "confidence_rating": 0.5,
    }
    store = Mock()
    store.query_candidates.side_effect = lambda *args, **kwargs: [wrong_rule, safe_rule]
    report = run_ablation([udp, benign], [wrong_rule, safe_rule], DiverseRanker(store), seed=42)

    assert set(report["methods"]) == set(METHODS)
    for result in report["methods"].values():
        assert {row["case_id"] for row in result["cases"]} == {"udp-1", "benign-1"}
    assert {call.kwargs["n_results"] for call in store.query_candidates.call_args_list} == {TOP_K, POOL_SIZE}
    assert {call.kwargs["query_text"] for call in store.query_candidates.call_args_list} == {
        benign.observation, udp.observation,
    }

    vector = report["methods"]["vector_top_k"]["summary"]
    combined = report["methods"]["diverse_symbolic"]["summary"]
    assert vector["classification_correct"] == 1
    assert vector["benign_class_false_positives"] == 1
    assert vector["blocked_recommendations"] == {"insufficient_rate_limit_evidence": 1}
    assert combined["classification_correct"] == 2
    assert combined["compatible_rule_hits"] == 2


def test_no_candidate_is_counted_as_abstention():
    case = Case("x", "BENIGN_SPIKE", MONITOR, "No relevant evidence", {})
    store = Mock()
    store.query_candidates.return_value = []
    report = run_ablation([case], [], DiverseRanker(store), seed=42)
    for result in report["methods"].values():
        assert result["cases"][0]["response"] == ABSTAIN
        assert result["summary"]["abstentions"] == 1
        assert result["summary"]["guarded_response_correct"] == 0


def test_indexed_observation_cannot_also_be_an_evaluation_case():
    case = Case("duplicate", "BENIGN_SPIKE", MONITOR, "Same  text", {})
    store = Mock()
    with pytest.raises(ValueError, match="duplicate indexed rule text"):
        run_ablation([case], [{"behavior_summary": "same text"}], DiverseRanker(store), seed=42)
    store.query_candidates.assert_not_called()


@pytest.mark.parametrize(("recommendation", "telemetry"), [
    (ISOLATE, {"protocol": "ARP", "delta_arp": 1, "source_mac": "02:42:ac:1c:00:01"}),
    (RATE_LIMIT, {"protocol": "UDP", "dst_port": 9000, "udp_pps": 500, "source_ip": "172.28.0.20"}),
])
def test_active_recommendations_for_protected_endpoints_are_rejected(recommendation, telemetry):
    result = guard_recommendation(recommendation, telemetry)
    assert result == {"proposed": recommendation, "response": MONITOR, "blocked_by": "protected_target"}

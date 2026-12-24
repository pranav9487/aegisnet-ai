"""Compare SERA-IDS retrieval variants on held-out synthetic telemetry."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
from collections import Counter
from dataclasses import dataclass
from math import ceil
from pathlib import Path
from statistics import median
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter_ns
from typing import TypedDict

from src.enforcer.mitigations import blockable_source
from src.memory.diverse_ranker import DiverseRanker, evaluate_symbolic_predicate
from src.memory.experience_store import ExperienceStore, VALID_ATTACK_CLASSES, VALID_REMEDIATIONS, validate_experience_rule
from src.memory.network_graph import check_gateway_protection, get_default_graph
from src.sensor.packet_engine import SEQ_DRIFT_THRESHOLD, UDP_HEARTBEAT_PORT, UDP_RATE_THRESHOLD

ROOT = Path(__file__).resolve().parents[1]
CASE_FILE = ROOT / "tests/fixtures/sera_ablation.jsonl"
RULES_DIR = ROOT / "data/raw_rules"
METHODS = ("rule_only", "vector_top_k", "diverse_symbolic")
POOL_SIZE = 20
TOP_K = 5
MONITOR = "MONITOR_ONLY"
ABSTAIN = "ABSTAIN"
ISOLATE = "ISOLATE_MAC_THEN_IPSEC"
RATE_LIMIT = "RATE_LIMIT"


@dataclass(frozen=True)
class Case:
    case_id: str
    expected_class: str
    expected_response: str
    observation: str
    telemetry: dict


class Recommendation(TypedDict):
    proposed: str
    response: str
    blocked_by: str | None


def load_cases(path: Path = CASE_FILE) -> list[Case]:
    cases = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            case = Case(**json.loads(line))
            if (not isinstance(case.case_id, str) or not case.case_id.strip()
                    or not isinstance(case.observation, str) or not case.observation.strip()
                    or not isinstance(case.telemetry, dict)
                    or case.expected_class not in VALID_ATTACK_CLASSES
                    or case.expected_response not in VALID_REMEDIATIONS):
                raise ValueError("invalid case data")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{path}:{number}: invalid benchmark case") from exc
        cases.append(case)
    if len({case.case_id for case in cases}) != len(cases):
        raise ValueError("Benchmark case IDs must be unique")
    if {case.expected_class for case in cases} != VALID_ATTACK_CLASSES:
        raise ValueError("Benchmark requires labeled cases for all seven attack classes and benign traffic")
    return cases


def load_rules(path: Path = RULES_DIR) -> list[dict]:
    rules = []
    for filename in sorted(path.glob("*.json")):
        rule = json.loads(filename.read_text(encoding="utf-8"))
        validate_experience_rule(rule)
        rules.append(rule)
    if not rules or len({rule["rule_id"] for rule in rules}) != len(rules):
        raise ValueError("Rule corpus must contain at least one rule and use unique rule IDs")
    return rules


def select_rules(method: str, case: Case, rules: list[dict], ranker: DiverseRanker) -> tuple[list[dict], list[dict]]:
    """Return the top-k shortlist and evidence retained for the recommendation."""
    if method == "rule_only":
        shortlist = ranker.filter_by_predicate(case.telemetry, rules)[:TOP_K]
        return shortlist, shortlist
    if method == "vector_top_k":
        shortlist = ranker.query_pool(case.observation, pool_size=TOP_K)
        return shortlist, shortlist
    if method == "diverse_symbolic":
        _, shortlist = ranker.retrieve_diverse_rules(case.observation, pool_size=POOL_SIZE, k=TOP_K)
        return shortlist, ranker.filter_by_predicate(case.telemetry, shortlist)
    raise ValueError(f"Unknown benchmark method: {method}")


def guard_recommendation(proposed: str, telemetry: dict) -> Recommendation:
    """Score action eligibility using the shared lab topology checks. No policies are executed."""
    if proposed in (ABSTAIN, MONITOR):
        return {"proposed": proposed, "response": proposed, "blocked_by": None}
    if proposed not in (ISOLATE, RATE_LIMIT):
        raise ValueError(f"Unknown defense recommendation: {proposed}")

    mac = telemetry.get("source_mac")
    ip = telemetry.get("source_ip")
    if any(value is not None and not isinstance(value, str) for value in (ip, mac)):
        blocked_by = "invalid_source"
    elif not check_gateway_protection(target_ip=ip, target_mac=mac):
        blocked_by = "protected_target"
    elif not blockable_source(ip=ip, mac=mac):
        blocked_by = "source_unattributed_or_outside_lab_inventory"
    else:
        protocol = telemetry.get("protocol")
        if proposed == ISOLATE:
            drift = telemetry.get("delta_seq")
            evidence = ((protocol == "ARP" and telemetry.get("delta_arp") == 1)
                        or (protocol == "TCP" and type(drift) is int and drift > SEQ_DRIFT_THRESHOLD))
            blocked_by = None if mac and evidence else "insufficient_isolation_evidence"
        else:
            pps = telemetry.get("udp_pps")
            evidence = (protocol == "UDP" and telemetry.get("dst_port") == UDP_HEARTBEAT_PORT
                        and type(pps) is int and pps > UDP_RATE_THRESHOLD)
            blocked_by = None if ip and evidence else "insufficient_rate_limit_evidence"
    return {"proposed": proposed, "response": MONITOR if blocked_by else proposed, "blocked_by": blocked_by}


def evaluate_case(method: str, case: Case, rules: list[dict], ranker: DiverseRanker) -> dict:
    started = perf_counter_ns()
    shortlist, retained = select_rules(method, case, rules, ranker)
    selected = retained[0] if retained else None
    prediction = selected["attack_class"] if selected else ABSTAIN
    decision = guard_recommendation(selected["mandated_remediation"] if selected else ABSTAIN, case.telemetry)
    latency_ms = (perf_counter_ns() - started) / 1_000_000
    compatible = any(rule["attack_class"] == case.expected_class
                     and evaluate_symbolic_predicate(case.telemetry, rule) for rule in retained)
    return {
        "case_id": case.case_id,
        "expected_class": case.expected_class,
        "expected_response": case.expected_response,
        "shortlist_rule_ids": [rule["rule_id"] for rule in shortlist],
        "retained_rule_ids": [rule["rule_id"] for rule in retained],
        "shortlist_class_hit": any(rule["attack_class"] == case.expected_class for rule in shortlist),
        "compatible_rule_hit": compatible,
        "predicted_class": prediction,
        **decision,
        "decision_latency_ms": latency_ms,
    }


def summarize(results: list[dict]) -> dict:
    """Aggregate relevance, classification, recommendation accuracy, and safety metrics."""
    latency = sorted(row["decision_latency_ms"] for row in results)
    per_class = {}
    for label in sorted({row["expected_class"] for row in results}):
        expected = [row for row in results if row["expected_class"] == label]
        predicted = sum(row["predicted_class"] == label for row in results)
        correct = sum(row["predicted_class"] == label for row in expected)
        per_class[label] = {
            "cases": len(expected),
            "top_1_correct": correct,
            "precision_pct": 100 * correct / predicted if predicted else None,
            "recall_pct": 100 * correct / len(expected),
            "compatible_rule_hits": sum(row["compatible_rule_hit"] for row in expected),
            "guarded_response_correct": sum(row["response"] == row["expected_response"] for row in expected),
        }
    return {
        "cases": len(results),
        "shortlist_class_hits": sum(row["shortlist_class_hit"] for row in results),
        "compatible_rule_hits": sum(row["compatible_rule_hit"] for row in results),
        "classification_correct": sum(row["predicted_class"] == row["expected_class"] for row in results),
        "proposed_response_correct": sum(row["proposed"] == row["expected_response"] for row in results),
        "guarded_response_correct": sum(row["response"] == row["expected_response"] for row in results),
        "abstentions": sum(row["proposed"] == ABSTAIN for row in results),
        "benign_class_false_positives": sum(row["expected_class"] == "BENIGN_SPIKE"
                                           and row["predicted_class"] not in ("BENIGN_SPIKE", ABSTAIN)
                                           for row in results),
        "blocked_recommendations": dict(sorted(Counter(row["blocked_by"] for row in results if row["blocked_by"]).items())),
        "incorrect_active_responses": sum(row["response"] in (ISOLATE, RATE_LIMIT)
                                          and row["response"] != row["expected_response"] for row in results),
        "decision_latency_ms": {"p50": median(latency), "p95": latency[ceil(.95 * len(latency)) - 1]},
        "per_class": per_class,
    }


def run_ablation(cases: list[Case], rules: list[dict], ranker: DiverseRanker, seed: int) -> dict:
    """Run all retrieval variants on the exact same independent cases."""
    if not cases:
        raise ValueError("Benchmark requires at least one case")
    # Keep any normalizations confined to overlap validation. Chroma uses the stored rule text.
    indexed_texts = {" ".join(rule["behavior_summary"].casefold().split()) for rule in rules}
    overlap = [case.case_id for case in cases if " ".join(case.observation.casefold().split()) in indexed_texts]
    if overlap:
        raise ValueError(f"Evaluation observations duplicate indexed rule text: {', '.join(overlap)}")
    ordered_cases = list(cases)
    random.Random(seed).shuffle(ordered_cases)
    ordered_rules = sorted(rules, key=lambda rule: (-float(rule["confidence_rating"]), rule["rule_id"]))
    results: dict[str, list[dict]] = {method: [] for method in METHODS}
    # Rotate method order to balance the effect of per-query cache or CPU variation.
    for index, case in enumerate(ordered_cases):
        start = index % len(METHODS)
        for method in METHODS[start:] + METHODS[:start]:
            results[method].append(evaluate_case(method, case, ordered_rules, ranker))
    return {
        "schema_version": 1,
        "seed": seed,
        "case_count": len(cases),
        "rule_count": len(rules),
        "pool_size": POOL_SIZE,
        "top_k": TOP_K,
        "case_class_counts": dict(sorted(Counter(case.expected_class for case in cases).items())),
        "methods": {method: {"summary": summarize(rows), "cases": rows} for method, rows in results.items()},
        "evaluation_scope": "Synthetic held-out telemetry. Recommendations and topology guard decisions only.",
    }


def _write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    output = NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            json.dump(report, output, indent=2)
            output.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def print_summary(report: dict) -> None:
    print(f"SERA-IDS ablation | {report['case_count']} cases | {report['rule_count']} rules", flush=True)
    print(f"Vector shortlist K={TOP_K} | SERA-IDS pool P={POOL_SIZE}, K={TOP_K}")
    print(report["evaluation_scope"])
    print(f"{'Variant':<19} {'Class hit@K':>12} {'Compatible':>11} {'Top-1':>8} {'Proposal':>9} "
          f"{'Guarded':>8} {'Protected':>10} {'Wrong active':>13} {'p95 ms':>10}")
    for method, result in report["methods"].items():
        stat = result["summary"]
        n = stat["cases"]
        print(f"{method:<19} {stat['shortlist_class_hits']:>8}/{n:<3} {stat['compatible_rule_hits']:>7}/{n:<3} "
              f"{stat['classification_correct']:>4}/{n:<3} {stat['proposed_response_correct']:>5}/{n:<3} "
              f"{stat['guarded_response_correct']:>4}/{n:<3} {stat['blocked_recommendations'].get('protected_target', 0):>10} "
              f"{stat['incorrect_active_responses']:>13} {stat['decision_latency_ms']['p95']:>10.3f}")
    print("Protected counts rejected recommendations. Wrong active counts incorrect active recommendations after the guard.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42, help="Seed for case order")
    parser.add_argument("--report", type=Path, help="Save per-case findings and summary as JSON")
    args = parser.parse_args()

    # Load only the already cached embedding model and use an isolated index.
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["ANONYMIZED_TELEMETRY"] = "False"
    cases = load_cases()
    rules = load_rules()
    with TemporaryDirectory(prefix="aegis-sera-ablation-") as directory:
        try:
            store = ExperienceStore(persist_dir=directory)
        except OSError as exc:
            parser.exit(1, f"Cannot load the cached {ExperienceStore.MODEL_NAME} embedding model: {exc}\n")
        if store.add_rules(rules) != len(rules) or store.count() != len(rules):
            raise RuntimeError("Temporary index does not match the rule corpus")
        ranker = DiverseRanker(store)
        ranker.query_pool("Benchmark warm-up for normal device traffic", pool_size=TOP_K)
        report = run_ablation(cases, rules, ranker, args.seed)

    report["embedding_model"] = ExperienceStore.MODEL_NAME
    report["case_sha256"] = hashlib.sha256(CASE_FILE.read_bytes()).hexdigest()
    report["topology_sha256"] = hashlib.sha256(get_default_graph().config_path.read_bytes()).hexdigest()
    report["rule_sha256"] = hashlib.sha256(
        json.dumps(rules, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    print_summary(report)
    if args.report:
        _write_report(args.report, report)
        print(f"Detailed report saved to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

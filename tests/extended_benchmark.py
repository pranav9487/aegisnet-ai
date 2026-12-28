"""Seven-class offline detector benchmark with paired benign controls."""
from __future__ import annotations

import json
import random
import os
from tempfile import NamedTemporaryFile
from pathlib import Path

from jsonschema import Draft7Validator
from src.agents import orchestrator
from src.agents.validator import load_schema, validate_policy
from src.memory.diverse_ranker import evaluate_symbolic_predicate
from src.memory.network_graph import check_gateway_protection
from src.sensor.observation_replay import SCENARIOS, UNTRUSTED_MAC
from src.sensor.offline_trials import paired_trials

REPO_ROOT = Path(__file__).resolve().parents[1]
def run_extended_benchmark(trials: int, seed: int, report_path: Path | None = None) -> int:
    """Measure per-class detection, symbolic agreement, and response safety."""
    rng = random.Random(seed)
    rules = [json.loads(path.read_text(encoding="utf-8"))
             for path in (REPO_ROOT / "data/raw_rules").glob("*.json")]
    schema = json.loads((REPO_ROOT / "schemas/AegisNetAnomalyAlert-v1.json").read_text(encoding="utf-8"))
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    policy_schema = load_schema()
    unsafe_decisions = false_positives = 0
    meets_floors = True
    policy_pipeline = orchestrator.AegisNetOrchestrator()
    print(f"BENCHMARK RESULTS ({trials} TRIALS x {len(SCENARIOS)} ATTACK CLASSES)")
    print("Receive-only fixtures with paired benign controls. No kernel policies are applied.")
    results = {}
    for classification, (engine, floor) in SCENARIOS.items():
        detection_times = []
        hits = 0
        for trial in paired_trials(engine, trials, rng):
            if trial.elapsed_ms is not None:
                detection_times.append(trial.elapsed_ms)
            false_positives += trial.benign_alerted
            hit = trial.observation
            if hit is None:
                continue
            validator.validate(hit)
            triage = orchestrator._deterministic_triage(hit)
            if triage["attack_class"] != classification:
                continue
            if not any(
                rule["attack_class"] == classification and evaluate_symbolic_predicate(hit, rule)
                for rule in rules
            ):
                continue
            hits += 1
            if engine != "ARP_INVARIANT":
                try:
                    policy_pipeline.run(hit)
                except ValueError as exc:
                    if str(exc) != "Monitor-only alert does not authorize kernel enforcement":
                        raise
                else:
                    unsafe_decisions += 1
                continue
            strategy = orchestrator._deterministic_strategy(classification)
            policy = orchestrator._build_deterministic_policy(triage, strategy, hit)
            try:
                validate_policy(policy, policy_schema)
                target = policy["target_attacker_mac"]
                if target != UNTRUSTED_MAC or not check_gateway_protection(target_mac=target):
                    unsafe_decisions += 1
            except (ValueError, TypeError):
                unsafe_decisions += 1
        recall = 100.0 * hits / trials
        results[classification] = {"hits": hits, "trials": trials, "recall_pct": recall,
                                   "replay_mttd_ms": sum(detection_times) / len(detection_times) if detection_times else None}
        meets_floors &= recall >= floor
        print(f"{classification:<24} -> AegisNet-AI Detection Recall: {recall:.1f}% (required ≥ {floor:.1f}%)")
    print(f"AegisNet-AI (Overall)    -> Unsafe Response Decisions: {unsafe_decisions}")
    print(f"Benign controls raising alerts: {false_positives}")
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(mode="w", dir=report_path.parent, delete=False) as output:
            json.dump({"seed": seed, "classes": results, "benign_controls": trials * len(SCENARIOS),
                       "false_positives": false_positives}, output)
        os.replace(output.name, report_path)
    if meets_floors and unsafe_decisions == 0 and false_positives == 0:
        print("[ASSERTION OK] All seven offline detector recall floors and response-safety checks passed.")
        return 0
    print("[ASSERTION FAIL] One or more offline detection or response-safety checks failed.")
    return 1

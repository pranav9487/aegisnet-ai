"""Run and retain reproducible offline evaluation reports for both dashboards."""
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from random import Random
import sqlite3
from statistics import mean
import subprocess
from time import perf_counter
from typing import TypedDict
from uuid import uuid4

from jsonschema import Draft7Validator, ValidationError

from src.agents.orchestrator import preview_defense
from src.enforcer.defenses import run_defense
from src.enforcer.mitigations import MitigationEnforcer
from src.memory.diverse_ranker import evaluate_symbolic_predicate
from src.memory.network_graph import get_default_graph
from src.sensor.observation_replay import SCENARIOS, UNTRUSTED_MAC
from src.sensor.offline_trials import paired_trials
from src.ui.event_normalizer import normalize_alert
from src.ui.incident_evidence import load_rule_catalog
from src.ui.recovery_demo import SCENARIOS as HEALTH_SCENARIOS, run_recovery_demo
from src.ui.replay import replay_alert

ROOT = Path(__file__).resolve().parents[2]
SEED = 42
TRIALS = 20
PROFILE = "offline-v1"
HISTORY_LIMIT = 10
_EXPECTED_MITIGATIONS = {
    "ICMP_REDIRECT_POISON": "SYSCTL_SET",
    "DNS_SPOOF_MITM": "EBTABLES_DROP_UDP_SRC_PORT",
    "ROGUE_DHCP_MITM": "EBTABLES_DROP_UDP_SRC_PORT",
    "MAC_FLOOD_CAM_OVERFLOW": "EBTABLES_RATE_LIMIT_NEW_MACS",
    "UDP_FLOOD": "IPTABLES_HASHLIMIT_UDP",
}
_LEGACY_CLASSES = ("ARP_POISON_MITM", "TCP_SESSION_HIJACK")


class Check(TypedDict):
    case: str
    passed: bool
    evidence: str


def _detectors(rules_dir: Path) -> tuple[list[dict], dict[str, dict]]:
    schema = json.loads((ROOT / "schemas/AegisNetAnomalyAlert-v1.json").read_text(encoding="utf-8"))
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    rules = load_rule_catalog(rules_dir)
    rng = Random(SEED)
    rows = []
    examples = {}
    for label, (engine, floor) in SCENARIOS.items():
        latencies = []
        hits = valid = matched = benign_alerted = 0
        class_rules = [rule for rule in rules if rule["attack_class"] == label and rule["symbolic_conditions"]]
        for trial in paired_trials(engine, TRIALS, rng):
            benign_alerted += trial.benign_alerted
            alert = trial.observation
            if alert is None:
                continue
            if trial.elapsed_ms is not None:
                latencies.append(trial.elapsed_ms)
            hits += 1
            if not validator.is_valid(alert) or normalize_alert(alert)["attack_class"] != label:
                continue
            valid += 1
            examples.setdefault(label, alert)
            matched += any(evaluate_symbolic_predicate(alert, rule) for rule in class_rules)
        recall = 100 * hits / TRIALS
        rows.append({
            "attack_class": label, "trials": TRIALS, "hits": hits, "valid": valid, "rule_matches": matched,
            "benign_alerted": benign_alerted, "recall_pct": recall, "floor_pct": floor,
            "detection_ms": mean(latencies) if latencies else None,
            "passed": recall >= floor and hits == valid == matched and not benign_alerted,
        })
    return rows, examples


def _legacy_policy_checks(examples: dict[str, dict]) -> list[Check]:
    arp, tcp = (examples.get(label) for label in _LEGACY_CLASSES)
    isolation = preview_defense(arp) if arp else {}
    monitor = preview_defense(tcp) if tcp else {}
    return [
        {"case": _LEGACY_CLASSES[0],
         "passed": isolation.get("status") == "Would isolate source MAC" and isolation.get("target_mac") == UNTRUSTED_MAC,
         "evidence": "Expected a validated MAC isolation preview for the untrusted lab host."},
        {"case": _LEGACY_CLASSES[1],
         "passed": monitor.get("status") == "Monitor only" and not monitor.get("target_mac")
         and monitor.get("ipsec_proposed") is False,
         "evidence": "Expected Monitor Only for this replay observation without eligible MAC evidence."},
    ]


def _policy_checks(examples: dict[str, dict]) -> list[Check]:
    checks = _legacy_policy_checks(examples)
    enforcer = MitigationEnforcer(live_execution=False)
    dns_policy = None
    for label, expected in _EXPECTED_MITIGATIONS.items():
        try:
            result = run_defense(replay_alert(label)["raw_payload"], enforcer=enforcer)
            plan = result["policy"]
            actions = [item["action"] for item in plan["mitigations"]]
            success = actions == [expected] and result["status"] == "Mitigation planned" and "DRY RUN" in result["output"]
            if label == "DNS_SPOOF_MITM" and success:
                dns_policy = plan
            detail = f"Expected {expected} after schema, blacklist and allowlist validation in dry-run mode."
        except (OSError, ValueError, KeyError, ValidationError):
            success = False
            detail = "Fixture or policy validation failed."
        checks.append({"case": label, "passed": success, "evidence": detail})

    topology = get_default_graph()
    for role, title in (("GATEWAY", "Gateway"), ("CLIENT", "Client"), ("SERVER", "Server")):
        protected = [ip for ip, node in topology.graph.nodes(data=True) if node["role"] == role]
        denied = False
        if dns_policy is not None and len(protected) == 1 and protected[0] in topology.protected_ips:
            candidate = deepcopy(dns_policy)
            candidate["mitigations"][0]["params"]["source_ip"] = protected[0]
            try:
                enforcer.apply(candidate)
            except ValueError as exc:
                denied = "protected" in str(exc)
        checks.append({"case": f"{title} IP protection", "passed": denied,
                       "evidence": "A typed DNS source filter targeting this protected IP must be rejected."})

    candidate = deepcopy(dns_policy)
    rejected = False
    if candidate is not None:
        del candidate["confidence"]
        try:
            enforcer.apply(candidate)
        except ValidationError:
            rejected = True
    checks.append({"case": "Invalid policy schema", "passed": rejected,
                   "evidence": "A policy missing its required confidence field must be rejected."})
    return checks


def _recovery_checks() -> list[dict]:
    results = []
    for scenario in HEALTH_SCENARIOS:
        result = run_recovery_demo(scenario)
        post = result.post_policy
        follow_up = result.follow_up["passed"] if result.follow_up else None
        healthy = scenario == "Healthy connection"
        passed = result.baseline["passed"] and (
            (post["passed"] and result.policy_active and follow_up is None and not post["rollback_triggered"])
            if healthy else (not post["passed"] and post["rollback_triggered"]
                             and not result.policy_active and follow_up is True)
        )
        results.append({"scenario": scenario, "passed": passed, "latency_ms": post["latency_ms"],
                        "probe_passed": post["passed"], "rollback": post["rollback_triggered"],
                        "follow_up_passed": follow_up, "policy_active": result.policy_active})
    return results


def evaluate_offline(rules_dir: Path) -> dict:
    """Evaluate fixed inputs without invoking the live orchestrator or sending packets."""
    started = datetime.now(timezone.utc)
    timer = perf_counter()
    detectors, examples = _detectors(rules_dir)
    policy = _policy_checks(examples)
    recovery = _recovery_checks()
    summary = {
        "detections": sum(row["hits"] for row in detectors),
        "detector_trials": sum(row["trials"] for row in detectors),
        "benign_alerted": sum(row["benign_alerted"] for row in detectors),
        "benign_cases": sum(row["trials"] for row in detectors),
        "policy_passed": sum(row["passed"] for row in policy), "policy_checks": len(policy),
        "recovery_passed": sum(row["passed"] for row in recovery), "recovery_checks": len(recovery),
    }
    return {
        "id": uuid4().hex, "profile": PROFILE, "started_at": started.isoformat(), "elapsed_ms": round((perf_counter() - timer) * 1000, 1),
        "seed": SEED, "trials_per_class": TRIALS, "passed": all(row["passed"] for row in detectors + policy + recovery),
        "detectors": detectors, "policy": policy, "recovery": recovery, "summary": summary,
    }


def _checkout_revision() -> str | None:
    try:
        result = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT, check=True,
                                capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None


def run_evaluation(path: Path, rules_dir: Path) -> dict:
    """Save the offline result atomically, independently of the live log and demo history."""
    revision = _checkout_revision()
    run = {**evaluate_offline(rules_dir), "revision": revision}
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS evaluations (id TEXT PRIMARY KEY, report TEXT NOT NULL)")
        db.execute("INSERT INTO evaluations VALUES (?, ?)", (run["id"], json.dumps(run, allow_nan=False)))
        db.execute("DELETE FROM evaluations WHERE rowid IN ("
                   "SELECT rowid FROM evaluations ORDER BY rowid DESC LIMIT -1 OFFSET ?)", (HISTORY_LIMIT,))
    return run


def evaluation_history(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        table = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='evaluations'").fetchone()
        if not table:
            return []
        return [json.loads(row[0]) for row in db.execute(
            "SELECT report FROM evaluations ORDER BY rowid DESC LIMIT ?", (HISTORY_LIMIT,))]

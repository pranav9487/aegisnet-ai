"""Coordinate dashboard defense decisions and synthetic recovery without kernel access."""
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import random
from pathlib import Path
import sqlite3
from typing import NotRequired, TypedDict
from uuid import uuid4

from src.agents.orchestrator import preview_defense
from src.memory.defense_impact import simulate_impact
from src.memory.network_graph import NetworkGraph
from src.ui.defense_confidence import APPROVAL, AUTOMATIC, Confidence, assess_confidence
from src.ui.event_normalizer import NormalizedAlert, normalize_alert
from src.ui.incident_evidence import identifier, load_rule_catalog, matching_rules
from src.ui.recovery_demo import run_recovery_demo

from src.ui.replay import preview_replay, replay_alert

MODES = ("monitor", "assisted", "autonomous")
ACTIONABLE = {"Mitigation planned", "Would isolate source MAC"}
SIMULATIONS = frozenset({"ARP_POISON_MITM", "TCP_SESSION_HIJACK"})


class Stage(TypedDict):
    name: str
    outcome: str
    detail: str


class WorkflowRun(TypedDict):
    id: str
    started_at: str
    scope: str
    ref: str
    mode: str
    scenario: str | None
    attack_class: str
    alert_id: str
    technique: str | None
    status: str
    rules: list[dict]
    impact: dict | None
    actions: list[str]
    stages: list[Stage]
    plan_signature: str | None
    confidence: NotRequired[Confidence]


class WorkflowConflict(ValueError):
    """The requested approval cannot advance this run."""


def simulation(attack_class: str) -> tuple[NormalizedAlert, dict]:
    """Evaluate the existing decoded observation without sending traffic."""
    from src.sensor.observation_replay import SCENARIOS, replay

    engine = SCENARIOS[attack_class][0]
    raw = next(row for row in replay(engine, True, random.Random(42)) if row["detection_engine"] == engine)
    raw["alert_id"] = f"DEMO-{attack_class}"
    return normalize_alert(raw), preview_defense(raw)


def saved_observation(scope: str, ref: str) -> tuple[NormalizedAlert, dict]:
    if scope == "fixture":
        alert = replay_alert(ref)
        return alert, preview_replay(alert)
    if scope == "simulation" and ref in SIMULATIONS:
        return simulation(ref)
    raise ValueError("Unknown saved observation.")


def start_saved_run(ref: str, mode: str, scenario: str | None, *,
                    rules: Path, topology: Path) -> WorkflowRun:
    """Prepare a saved workflow through the shared decision pipeline."""
    scope = "simulation" if ref in SIMULATIONS else "fixture"
    alert, preview = saved_observation(scope, ref)
    return start_run(
        scope=scope, ref=ref, mode=mode, scenario=scenario, alert=alert,
        alert_id=alert.get("incident_id") or identifier(alert["raw_payload"].get("alert_id")) or ref,
        preview=preview, rules=matching_rules(alert, load_rule_catalog(rules)),
        topology=NetworkGraph(topology), events=[],
    )


def add_stage(run: WorkflowRun, name: str, outcome: str, detail: str) -> None:
    run["stages"].append({"name": name, "outcome": outcome, "detail": detail})


def start_run(*, scope: str, ref: str, mode: str, scenario: str | None, alert: NormalizedAlert,
              alert_id: str, rules: list[dict], preview: dict | None,
              topology: NetworkGraph, events: list[dict]) -> WorkflowRun:
    run: WorkflowRun = {
        "id": uuid4().hex, "started_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope, "ref": ref, "mode": mode, "scenario": scenario,
        "attack_class": alert["attack_class"], "alert_id": alert_id,
        "technique": alert["mitre_technique"], "status": "Observed", "rules": rules,
        "impact": None, "actions": [], "stages": [], "plan_signature": None,
    }
    add_stage(run, "Alert", "Recorded lab feed" if scope == "live" else "Saved example",
              f"{alert['severity']} severity · {alert_id}")
    triage = next((event for event in reversed(events) if event["kind"] == "triage"), None)
    add_stage(run, "Triage", "Recorded decision" if triage else "Detector classification",
              triage["details"] if triage else alert["attack_class"])
    add_stage(run, "Rule matching", "Symbolic predicates",
              f"{len(rules)} matching catalog rules")
    if scope == "live":
        for event in events:
            if event["kind"] != "triage":
                add_stage(run, f"Recorded · {event['stage']}", "Evidence", event["details"])
    if preview:
        status = preview["status"]
        add_stage(run, "Policy checks", "Passed" if status in ACTIONABLE else status,
                  preview["reason"])
        if status in ACTIONABLE:
            # The existing preview has passed the schema, blacklist and topology checks.
            run["actions"] = [item["action"] for item in preview.get("mitigations", [])]
            if status == "Would isolate source MAC":
                run["actions"].append("Source MAC isolation")
                if preview.get("ipsec_proposed"):
                    run["actions"].append("IPsec ESP")
            impact = simulate_impact(topology, preview)
            run["impact"] = asdict(impact)
            add_stage(run, "Digital twin", impact.verdict, impact.reason)
        elif status == "Isolation denied":
            run["status"] = "Blocked"

    impact = run["impact"]
    confidence = assess_confidence(alert, rules, validated=impact is not None, impact=impact)
    run["confidence"] = confidence
    score = confidence["score"]
    add_stage(run, "Confidence scoring", confidence["band"], f"{score}/100 · Evidence score")
    if impact and preview:
        # Bind approval to both the exact checked proposal and the reviewed evidence.
        plan = {key: value for key, value in preview.items() if key != "dry_run"}
        reviewed = [plan, impact, confidence, rules]
        run["plan_signature"] = sha256(json.dumps(reviewed, sort_keys=True).encode()).hexdigest()

    if run["status"] == "Blocked" or impact and impact["verdict"] == "Blocked":
        run["status"] = "Blocked"
        add_stage(run, "Authorization", "Blocked", "The policy or modeled impact prohibits this response.")
    elif mode == "monitor" or scope == "live":
        add_stage(run, "Authorization", "Monitor Only", "Recorded for investigation.")
    elif not impact:
        run["status"] = "No eligible response"
        add_stage(run, "Authorization", "Stopped", "No validated response is eligible.")
    elif score < APPROVAL:
        run["status"] = confidence["band"]
        add_stage(run, "Authorization", "Simulation withheld", f"The evidence score is below {APPROVAL}.")
    elif mode == "assisted" or score < AUTOMATIC or impact["verdict"] != "Low impact":
        run["status"] = "Awaiting approval"
        add_stage(run, "Authorization", "Awaiting approval", "Approve this specific simulated response to continue.")
    else:
        add_stage(run, "Authorization", "Automatic", f"The score meets {AUTOMATIC} and modeled impact is low.")
        finish_simulation(run)
    return run


def finish_simulation(run: WorkflowRun) -> None:
    """Record the consequences of an approved or automatically authorized demo plan."""
    scenario = run["scenario"]
    if scenario is None:
        raise WorkflowConflict("Choose a synthetic probe scenario.")
    demo = run_recovery_demo(scenario)
    add_stage(run, "Baseline health", "Passed" if demo.baseline["passed"] else "Failed",
              f"{demo.baseline['latency_ms']:g} ms · synthetic probe")
    add_stage(run, "Defense", "Simulated in memory", "The demo policy was marked active in memory.")
    post = demo.post_policy
    add_stage(run, "Post-policy health", "Passed" if post["passed"] else "Failed",
              f"{post['latency_ms']:g} ms · HTTP {'passed' if post['http_ok'] else 'failed'} · "
              f"ICMP {'passed' if post['icmp_ok'] else 'failed'} · limit {demo.threshold_ms:g} ms")
    if demo.policy_active:
        run["status"] = "Simulated response kept"
    else:
        add_stage(run, "Rollback", "Completed in memory", "The demo policy was cleared.")
        recovered = bool(demo.follow_up and demo.follow_up["passed"])
        add_stage(run, "Recovery verification", "Passed" if recovered else "Failed",
                  "Synthetic follow-up probe")
        run["status"] = "Simulated recovery verified" if recovered else "Simulated recovery unconfirmed"


def public_run(run: WorkflowRun) -> dict:
    return {key: value for key, value in run.items() if key != "plan_signature"}


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS workflow_runs (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    return conn


def save_run(path: Path, run: WorkflowRun) -> None:
    with closing(_connect(path)) as conn, conn:
        conn.execute("INSERT INTO workflow_runs VALUES (?, ?)", (run["id"], json.dumps(run)))


def recent_runs(path: Path, *, limit: int = 20) -> list[dict]:
    if not path.is_file():
        return []
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as conn:
        return [public_run(json.loads(payload))
                for payload, in conn.execute("SELECT payload FROM workflow_runs ORDER BY rowid DESC LIMIT ?", (limit,))]


def decide_run(path: Path, run_id: str, decision: str,
               recheck: Callable[[WorkflowRun], WorkflowRun]) -> WorkflowRun:
    """Serialize decisions so each pending run advances at most once."""
    with closing(_connect(path)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT payload FROM workflow_runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise WorkflowConflict("Workflow run was not found.")
        run: WorkflowRun = json.loads(row[0])
        if run["status"] != "Awaiting approval":
            raise WorkflowConflict("This run is no longer awaiting approval.")
        if decision == "reject":
            run["status"] = "Declined"
            add_stage(run, "Operator decision", "Declined", "The simulation stopped before applying a policy.")
        else:
            current = recheck(run)
            if current["status"] != "Awaiting approval" or current["plan_signature"] != run["plan_signature"]:
                run["status"] = "Plan changed"
                add_stage(run, "Operator decision", "Stopped", "The plan changed. Start a new run to review it.")
            else:
                add_stage(run, "Operator decision", "Approved", "The validated simulation can continue.")
                finish_simulation(run)
        conn.execute("UPDATE workflow_runs SET payload = ? WHERE id = ?", (json.dumps(run), run_id))
        return run

"""Read-only evidence for one dashboard incident."""
import json
import logging
import math
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from src.memory.diverse_ranker import evaluate_symbolic_predicate, extract_metric_value
from src.memory.experience_store import validate_experience_rule

logger = logging.getLogger(__name__)
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_STAGES = {
    "triage": "Triage",
    "policy": "Policy proposed",
    "policy_validated": "Policy validated",
    "enforcement": "Enforcement recorded",
    "health_check": "Health check",
    "rollback": "Rollback recorded",
}
_EVENT_SOURCES = {
    "triage": {"orchestrator"}, "policy": {"orchestrator"}, "policy_validated": {"orchestrator"},
    "enforcement": {"enforcer"}, "health_check": {"verifier"}, "rollback": {"enforcer", "verifier"},
}


def identifier(value: object) -> str | None:
    return value if isinstance(value, str) and _ID.fullmatch(value) else None


def load_rule_catalog(directory: Path) -> list[dict]:
    rules = []
    for path in sorted(directory.glob("*.json")):
        try:
            rule = json.loads(path.read_text(encoding="utf-8"))
            validate_experience_rule(rule)
        except (ValueError, OSError) as exc:
            logger.warning("Skipping unreadable experience rule %s: %s", path.name, type(exc).__name__)
            continue
        rules.append(rule)
    return rules


def matching_rules(alert: dict, rules: Iterable[dict]) -> list[dict]:
    """Apply the same symbolic verifier used by SERA-IDS to the current catalog."""
    raw = alert["raw_payload"]
    matched = []
    for rule in rules:
        if rule["attack_class"] != alert["attack_class"] or not rule["symbolic_conditions"]:
            continue
        if evaluate_symbolic_predicate(raw, rule):
            conditions = [
                f"{cond['field']} {cond['op']} {cond['value']} (observed {extract_metric_value(raw, cond['field'])})"
                for cond in rule["symbolic_conditions"]
            ]
            matched.append({
                "Rule": rule["rule_id"],
                "Conditions met": " · ".join(conditions),
                "Rule guidance": rule["mandated_remediation"],
            })
    return matched


def incident_event(record: dict) -> dict | None:
    """Keep an allowlisted event summary so policy keys and raw model text stay out of this view."""
    kind = record.get("event_type")
    data = record.get("data")
    if kind not in _STAGES or not isinstance(data, dict):
        return None
    alert_ref = identifier(data.get("alert_ref"))
    policy_id = identifier(data.get("policy_id"))
    if not (alert_ref or policy_id):
        return None

    producer = record.get("source")
    provenance = "live" if isinstance(producer, str) and producer in _EVENT_SOURCES[kind] else "unverified"
    for entry in (record, data):
        origin = entry.get("source")
        if entry.get("replay") or origin in ("fixture", "replay"):
            provenance = "replay"
            break
        if entry.get("simulated") or entry.get("dry_run") or origin in ("simulation", "benchmark"):
            provenance = "simulated"
    if provenance != "replay" and any((ref or "").upper().startswith(("DEMO-", "SIM-", "TEST-"))
                                      for ref in (alert_ref, policy_id)):
        provenance = "simulated"

    probe = None
    ipsec_applied = None
    details = []
    rule_ids = ()
    impact = None
    review = None
    if kind == "triage":
        provider = identifier(data.get("provider"))
        if provider:
            details.append(f"Provider: {provider}")
        classification = identifier(data.get("attack_class"))
        if classification:
            details.append(f"Class: {classification}")
        confidence = data.get("confidence")
        review = {
            "provider": provider if provider in {"groq", "gemini", "deterministic_fallback"} else None,
            "classification": classification,
            "classification_source": "deterministic" if data.get("classification_source") == "deterministic" else None,
            "confidence": float(confidence) if type(confidence) in (float, int) and 0 <= confidence <= 1 else None,
        }
        if isinstance(data.get("experience_rule_ids"), list):
            rule_ids = tuple(ref for value in data["experience_rule_ids"] if (ref := identifier(value)))
    elif kind == "policy":
        mac_isolation = data.get("mac_isolation")
        ipsec = data.get("ipsec_configuration")
        actions = []
        if isinstance(mac_isolation, dict) and mac_isolation.get("drop_attacker_mac") is True:
            actions.append("MAC isolation")
            details.append("Source MAC isolation proposed")
            mac = data.get("target_attacker_mac")
            if isinstance(mac, str) and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac.lower()):
                impact = {"status": "Would isolate source MAC", "target_mac": mac.lower(),
                          "ipsec_proposed": isinstance(ipsec, dict) and ipsec.get("apply_ipsec") is True}
        if isinstance(ipsec, dict) and ipsec.get("apply_ipsec") is True:
            details.append("IPsec proposed")
            actions.append("IPsec ESP")
        if isinstance(data.get("static_arp_fixes"), list) and data["static_arp_fixes"]:
            actions.append("Static ARP binding")
        if actions and policy_id:
            review = {"actions": tuple(actions)}
    elif kind == "policy_validated":
        details.append("Defense policy schema and command blacklist checks passed")
    elif kind == "enforcement":
        if data.get("mac_isolation") is True:
            details.append("MAC isolation reported")
        ipsec_applied = data.get("ipsec_applied") is True
        if ipsec_applied:
            details.append("IPsec applied")
    elif kind == "health_check":
        if data.get("passed") is True:
            details.append("Probe passed")
        elif data.get("passed") is False:
            details.append("Probe failed")
        latency = data.get("latency_ms")
        if type(latency) in (int, float) and math.isfinite(latency) and latency >= 0:
            details.append(f"{latency:g} ms")
        mode = data.get("probe_mode")
        details.append({"active": "Active probe", "simulated": "Simulated probe"}.get(mode, "Probe mode unrecorded")
                       if isinstance(mode, str) else "Probe mode unrecorded")
        if data.get("rollback_triggered") is True:
            details.append("Rollback triggered")
        passed = data.get("passed")
        probe = {
            "passed": passed if type(passed) is bool else None,
            "latency_ms": latency if type(latency) in (int, float) and math.isfinite(latency) and latency >= 0 else None,
            "rollback": data.get("rollback_triggered") is True,
        }
        if mode == "simulated" and provenance != "replay":
            provenance = "simulated"
        elif mode != "active" and provenance == "live":
            provenance = "unverified"

    return {
        "alert_ref": alert_ref,
        "policy_id": policy_id,
        "kind": kind,
        "stage": _STAGES[kind],
        "timestamp": record.get("ts") if isinstance(record.get("ts"), str) else "",
        "details": " · ".join(details),
        "rule_ids": rule_ids,
        "impact": impact,
        "review": review,
        "provenance": provenance,
        "probe": probe,
        "ipsec_applied": ipsec_applied,
        "mac_isolation": data.get("mac_isolation") is True if kind == "enforcement" else None,
    }


def related_events(alert_id: str | None, events: Iterable[dict]) -> list[dict]:
    """Link by recorded IDs, even when a policy record arrives after an outcome."""
    if not alert_id:
        return []
    entries = list(events)
    policy_owners = defaultdict(set)
    for event in entries:
        if event["alert_ref"] and event["policy_id"]:
            policy_owners[event["policy_id"]].add(event["alert_ref"])
    return [
        event for event in entries
        if event["alert_ref"] == alert_id
        or (event["alert_ref"] is None and policy_owners.get(event["policy_id"]) == {alert_id})
    ]

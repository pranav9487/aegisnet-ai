"""Build sanitized, provenance-aware incident reports from dashboard evidence."""
from collections.abc import Iterable, Iterator
import csv
from datetime import datetime, timezone
from io import StringIO
from ipaddress import ip_address
import json
import math
import re
from typing import Literal, TypedDict

from src.enforcer.mitigations import MITIGATION_TEMPLATES
from src.memory.experience_store import VALID_CONDITION_FIELDS, VALID_REMEDIATIONS
from src.ui.event_normalizer import NormalizedAlert
from src.ui.incident_evidence import identifier

Origin = Literal["live", "replay", "simulated", "unverified"]
FORMATS = {"pdf": "application/pdf", "json": "application/json", "csv": "text/csv"}
ORIGINS = {"live": "Live lab", "replay": "Saved replay", "simulated": "Simulated", "unverified": "Unverified"}
_CLASS_LABELS = {
    "ARP_POISON_MITM": "ARP poisoning", "TCP_SESSION_HIJACK": "TCP session hijack",
    "ICMP_REDIRECT_POISON": "ICMP redirect", "DNS_SPOOF_MITM": "DNS spoofing",
    "ROGUE_DHCP_MITM": "Rogue DHCP", "MAC_FLOOD_CAM_OVERFLOW": "MAC flooding", "UDP_FLOOD": "UDP flooding",
}
_STAGES = {"triage": "Threat triage", "policy": "Policy proposed", "policy_validated": "Policy validated",
           "enforcement": "Enforcement recorded", "health_check": "Health check", "rollback": "Rollback recorded"}
_PREVIEW_NOTES = {
    "Mitigation planned": "Deterministic rules selected an allowlisted mitigation after validating the observed conditions.",
    "No mitigation proposed": "The observation did not meet the conditions for an allowlisted mitigation.",
    "Would isolate source MAC": "The source hardware address passed topology protection and policy validation.",
    "Isolation denied": "A protection or validation check rejected isolation.",
    "Monitor only": "The selected observation does not authorize isolation.",
}
_RECORDED_ACTIONS = ("MAC isolation", "Static ARP binding", "IPsec ESP")
_NUMBER = r"(?:True|False|None|[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)"
_CONDITION = re.compile(rf"([a-z_0-9]+) (?:==|!=|>=|<=|>|<) {_NUMBER} \(observed {_NUMBER}\)")
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


class IncidentReport(TypedDict):
    schema_version: int
    generated_at: str
    incident: dict
    catalog_rules: list[dict]
    response: dict
    timeline: list[dict]


def _utc(value: object) -> str | None:
    try:
        if type(value) in (int, float) and 0 <= value < 253402300800:
            dt = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str) and len(value) <= 40:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        else:
            return None
        return dt.astimezone(timezone.utc).isoformat() if dt.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def _ip(value: object) -> str | None:
    try:
        return str(ip_address(value)) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None


def _mac(value: object) -> str | None:
    return value.lower() if isinstance(value, str) and _MAC.fullmatch(value) else None


def _value(value: object) -> float | int | bool | None:
    return value if type(value) in (int, float, bool) and -math.inf < value < math.inf else None


def report_origin(alert: NormalizedAlert, default: Origin) -> Origin:
    raw = alert["raw_payload"]
    if (alert.get("replay") or raw.get("replay") or raw.get("source") in ("fixture", "replay")
            or str(raw.get("incident_id", "")).startswith("REPLAY-")):
        if default != "simulated":
            return "replay"
    if (raw.get("source") in ("simulation", "benchmark")
            or str(raw.get("alert_id", "")).upper().startswith(("DEMO-", "SIM-", "TEST-"))):
        return "simulated"
    return default


def _rules(rows: Iterable[dict]) -> list[dict]:
    safe = []
    for row in rows:
        rule = identifier(row.get("Rule"))
        guidance = row.get("Rule guidance")
        if not rule or not isinstance(guidance, str) or guidance not in VALID_REMEDIATIONS:
            continue
        terms = str(row.get("Conditions met", "")).split(" · ")
        predicates = [term for term in terms if len(term) <= 180
                      and (match := _CONDITION.fullmatch(term)) and match[1] in VALID_CONDITION_FIELDS]
        safe.append({"id": rule, "predicates": predicates[:20], "guidance": guidance})
    return safe[:100]


def _preview(preview: dict | None) -> dict | None:
    if not preview or (status := preview.get("status")) not in _PREVIEW_NOTES:
        return None
    actions = [entry["action"] for entry in preview.get("mitigations", [])
               if isinstance(entry, dict) and isinstance(entry.get("action"), str)
               and entry["action"] in MITIGATION_TEMPLATES]
    if status == "Would isolate source MAC":
        actions.append("MAC isolation")
    ipsec = preview.get("ipsec_proposed") is True
    if ipsec:
        actions.append("IPsec ESP")
    return {"evidence_source": "dry_run", "status": status, "explanation": _PREVIEW_NOTES[status],
            "actions": actions, "ipsec_proposed": ipsec}


def _timeline(events: Iterable[dict]) -> list[dict]:
    timeline = []
    for event in events:
        kind = event.get("kind")
        if kind not in _STAGES:
            continue
        source = event.get("provenance")
        source = source if source in ORIGINS else "unverified"
        review = event.get("review") or {}
        evidence = {}
        if kind == "triage":
            provider = review.get("provider")
            if provider in ("groq", "gemini", "deterministic_fallback"):
                evidence["provider"] = provider
            classification = review.get("classification")
            if classification in _CLASS_LABELS:
                evidence["classification"] = classification
            confidence = _value(review.get("confidence"))
            if confidence is not None and 0 <= confidence <= 1:
                evidence["confidence"] = confidence
            evidence["rule_ids"] = [ref for raw in event.get("rule_ids", ()) if (ref := identifier(raw))][:30]
        elif kind == "policy":
            evidence["actions"] = [action for action in review.get("actions", ()) if action in _RECORDED_ACTIONS]
        elif kind == "policy_validated":
            evidence["checks"] = "Policy schema and command blacklist passed"
        elif kind == "enforcement":
            evidence["ipsec_applied"] = event.get("ipsec_applied") is True
            evidence["mac_isolation"] = event.get("mac_isolation") is True
        elif kind == "health_check" and (probe := event.get("probe")):
            evidence = {"passed": probe["passed"], "latency_ms": _value(probe["latency_ms"]),
                        "rollback": probe["rollback"] is True}
        timeline.append({"kind": kind, "stage": _STAGES[kind], "evidence_source": source, "time": _utc(event.get("timestamp")),
                         "policy_id": identifier(event.get("policy_id")), "evidence": evidence})
    return sorted(timeline, key=lambda item: item["time"] or "")[-100:]


def _outcome(origin: Origin, timeline: list[dict]) -> str:
    if origin in ("replay", "simulated"):
        return "Offline evidence only. No live enforcement or recovery verified."
    live = [row for row in timeline if row["evidence_source"] == "live"]
    applied = {row["policy_id"] for row in live if row["kind"] == "enforcement" and row["policy_id"]}
    if not applied:
        return "No linked live enforcement recorded."
    signals = [row for row in live if row["policy_id"] in applied
               and (row["kind"] == "rollback" or row["evidence"].get("rollback") is True)]
    if signals:
        last = signals[-1]
        recovered = last["time"] and any(
            row["kind"] == "health_check" and row["policy_id"] == last["policy_id"] and row["time"]
            and row["time"] > last["time"] and row["evidence"].get("passed") is True for row in live
        )
        return ("Rollback recorded. A linked active follow-up probe passed." if recovered
                else "Rollback recorded. Live recovery remains unverified.")
    return "Enforcement recorded. See the timeline for linked probe evidence."


def build_report(alert: NormalizedAlert, origin: Origin, *, ref: str | None, rules: list[dict],
                 preview: dict | None, events: Iterable[dict]) -> IncidentReport:
    """Project the selected incident onto a bounded, allowlisted report."""
    origin = report_origin(alert, origin)
    raw = alert["raw_payload"]
    attack_class = alert["attack_class"]
    layer4 = raw.get("layer4_state", {})
    layer2 = raw.get("layer2_state", {})
    timeline = _timeline(events)
    safe_preview = _preview(preview)
    linked = [row for row in timeline if row["evidence_source"] == "live"] if origin == "live" else []
    technique = alert["mitre_technique"]
    return {
        "schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident": {
            "id": identifier(raw.get("incident_id")) or identifier(ref) or identifier(raw.get("alert_id")) or "UNRECORDED",
            "evidence_source": origin, "class": attack_class, "classification": _CLASS_LABELS[attack_class],
            "time": _utc(alert["timestamp"]),
            "severity": alert["severity"] if alert["severity"] in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL") else "UNKNOWN",
            "mitre_technique": technique if isinstance(technique, str) and _TECHNIQUE.fullmatch(technique) else None,
            "measurement": alert["metric_name"], "value": _value(alert["metric_value"]),
            "observed_source_ip": _ip(layer4.get("src_ip")), "observed_source_mac": _mac(alert["src_mac"]),
            "destination_ip": _ip(layer4.get("dst_ip")), "claimed_ip": _ip(layer2.get("claimed_ip")),
        },
        "catalog_rules": _rules(rules),
        "response": {
            "preview": safe_preview,
            "policy_validation": "Recorded policy validation" if any(row["kind"] == "policy_validated" for row in linked)
            else "Dry-run validation only" if safe_preview and safe_preview["status"] in ("Mitigation planned", "Would isolate source MAC")
            else "No linked validation recorded",
            "ipsec": "IPsec application recorded. Incident-linked ESP counter verification is unavailable."
            if any(row["evidence"].get("ipsec_applied") is True for row in linked)
            else "IPsec proposed in dry run." if safe_preview and safe_preview["ipsec_proposed"]
            else "No linked IPsec verification recorded.",
            "outcome": _outcome(origin, timeline),
        },
        "timeline": timeline,
    }


def _display(value: object) -> str:
    if value is None or value == []:
        return "Unavailable"
    if isinstance(value, list):
        return ", ".join(map(str, value))
    if type(value) is bool:
        return "Yes" if value else "No"
    return str(value)


def report_rows(report: IncidentReport) -> Iterator[tuple[str, str, str, str, str]]:
    """Yield human-readable sections shared by PDF and CSV output."""
    incident = report["incident"]
    origin = ORIGINS[incident["evidence_source"]]
    when = incident["time"] or ""
    fields = (
        ("Classification", "classification"), ("Severity", "severity"), ("MITRE ATT&CK", "mitre_technique"),
        ("Source IP", "observed_source_ip"), ("Source MAC", "observed_source_mac"),
        ("Destination IP", "destination_ip"), ("Claimed IP", "claimed_ip"),
    )
    for label, key in fields:
        yield "Incident", origin, when, label, _display(incident[key])
    yield "Incident", origin, when, incident["measurement"], _display(incident["value"])
    for rule in report["catalog_rules"]:
        yield "Matched catalog rules", origin, when, rule["id"], " | ".join([rule["guidance"], *rule["predicates"]])
    if not report["catalog_rules"]:
        yield "Matched catalog rules", origin, when, "Rule match", "No matching supported predicates recorded."
    response = report["response"]
    preview = response["preview"]
    if preview:
        yield "Defender response", "Dry run", "", preview["status"], preview["explanation"]
        if preview["actions"]:
            yield "Defender response", "Dry run", "", "Actions", _display(preview["actions"])
    for label, key in (("Validation", "policy_validation"), ("IPsec", "ipsec"), ("Outcome", "outcome")):
        source = "Dry run" if response[key].startswith(("Dry-run", "IPsec proposed")) else origin
        yield "Defender response", source, "", label, response[key]
    for item in report["timeline"]:
        details = " | ".join(f"{key.replace('_', ' ').capitalize()}: {_display(value)}"
                             for key, value in item["evidence"].items())
        policy = f"{item['policy_id']} | " if item["policy_id"] else ""
        yield "Evidence timeline", ORIGINS[item["evidence_source"]], item["time"] or "", item["stage"], policy + (details or "Recorded")
    if not report["timeline"]:
        yield "Evidence timeline", origin, when, "Linked backend events", "None recorded for this selection."


def _safe_cell(value: str) -> str:
    # Spreadsheet apps may interpret cells as formulas after removing whitespace.
    return "'" + value if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@")) else value


def render_report(report: IncidentReport, file_format: str) -> tuple[bytes, str, str]:
    if file_format not in FORMATS:
        raise ValueError("Choose PDF, JSON, or CSV.")
    incident = report["incident"]
    filename = f"incident-{incident['evidence_source']}-{incident['id']}.{file_format}"
    if file_format == "json":
        data = (json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8")
    elif file_format == "csv":
        buffer = StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(("incident_id", "report_source", "generated_at", "section", "evidence_source", "timestamp_utc", "item", "value"))
        for row in report_rows(report):
            writer.writerow([_safe_cell(value) for value in
                             (incident["id"], ORIGINS[incident["evidence_source"]], report["generated_at"], *row)])
        data = buffer.getvalue().encode("utf-8-sig")
    else:
        from src.ui.incident_report_pdf import render_pdf

        data = render_pdf(report)
    return data, FORMATS[file_format], filename

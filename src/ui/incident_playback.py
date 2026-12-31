"""Build forensic playback frames from the existing redacted incident report."""
from datetime import datetime
from ipaddress import ip_address
import json

from src.ui.incident_evidence import identifier
from src.ui.incident_reports import ORIGINS, IncidentReport

ROLES = {
    "GATEWAY": "Gateway", "UNTRUSTED": "Untrusted node", "DEFENDER": "Defender",
    "CLIENT": "Client", "SERVER": "Server",
}
SOURCES = {**ORIGINS, "catalog": "Current catalog", "dry_run": "Dry run"}


def _topology(nodes: list[dict]) -> list[dict]:
    result = []
    for node in nodes:
        role = ROLES.get(node.get("role"))
        name = identifier(node.get("hostname"))
        try:
            address = str(ip_address(node.get("id")))
        except ValueError:
            continue
        if name and role:
            result.append({"ip": address, "name": name, "role": role, "mac": node.get("mac")})
    return result


def _focus(nodes: list[dict], incident: dict, kind: str) -> dict[str, str]:
    focus = {}
    source_mac = incident["observed_source_mac"]
    source_nodes = [node["ip"] for node in nodes if source_mac and node["mac"] == source_mac]
    for node in nodes:
        address = node["ip"]
        markers = []
        if kind in ("alert", "catalog", "triage"):
            if len(source_nodes) == 1 and address in source_nodes:
                markers.append("Observed source MAC")
            if address == incident["observed_source_ip"]:
                markers.append("Reported source IP")
            if address == incident["destination_ip"]:
                markers.append("Reported destination IP")
        if kind in ("triage", "policy", "policy_validated", "enforcement", "rollback", "dry_run"):
            if node["role"] == "Defender":
                markers.append("Defender context")
        if kind == "health_check" or kind == "enforcement":
            if node["role"] in ("Client", "Server"):
                markers.append("Configured tunnel peer")
        if markers:
            focus[address] = " · ".join(markers)
    return focus


def _text(value: object) -> str:
    if value is None or value == []:
        return "Unavailable"
    if isinstance(value, list):
        return ", ".join(map(str, value))
    if type(value) is bool:
        return "Yes" if value else "No"
    return str(value)


def build_playback(report: IncidentReport, topology_nodes: list[dict]) -> dict:
    """Order recorded frames by UTC, then append distinctly labeled analysis steps."""
    incident = report["incident"]
    nodes = _topology(topology_nodes)
    frames = []

    def add(kind: str, stage: str, source: str, when: str | None, fields: list[tuple[str, object]],
            policy: str | None = None) -> None:
        evidence = [{"label": key, "value": _text(value)} for key, value in fields]
        if policy:
            evidence.insert(0, {"label": "Policy", "value": policy})
        frames.append({"kind": kind, "stage": stage, "provenance": SOURCES[source],
                       "time": when, "elapsed_ms": None, "evidence": evidence,
                       "focus": _focus(nodes, incident, kind)})

    add("alert", "Detector alert", incident["evidence_source"], incident["time"], [
        ("Classification", incident["classification"]), ("Severity", incident["severity"]),
        (incident["measurement"], incident["value"]), ("Reported source IP", incident["observed_source_ip"]),
        ("Observed source MAC", incident["observed_source_mac"]), ("Destination IP", incident["destination_ip"]),
    ])
    for event in report["timeline"]:
        add(event["kind"], event["stage"], event["evidence_source"], event["time"],
            [(key.replace("_", " ").capitalize(), value) for key, value in event["evidence"].items()],
            policy=event["policy_id"])

    frames.sort(key=lambda frame: (frame["time"] is None, frame["time"] or ""))
    first = next((datetime.fromisoformat(frame["time"]) for frame in frames if frame["time"]), None)
    for frame in frames:
        if frame["time"] and first is not None:
            frame["elapsed_ms"] = round((datetime.fromisoformat(frame["time"]) - first).total_seconds() * 1000, 3)

    if rules := report["catalog_rules"]:
        add("catalog", "Matched catalog rules", "catalog", None, [
            (rule["id"], " · ".join([rule["guidance"], *rule["predicates"]])) for rule in rules
        ])
    if preview := report["response"]["preview"]:
        add("dry_run", "Dry-run response", "dry_run", None, [
            ("Decision", preview["status"]), ("Explanation", preview["explanation"]), ("Actions", preview["actions"]),
        ])
    return {
        "version": 1, "incident": incident["id"], "source": SOURCES[incident["evidence_source"]],
        "outcome": report["response"]["outcome"],
        "nodes": [{key: node[key] for key in ("ip", "name", "role")} for node in nodes],
        "frames": frames,
    }


def playback_json(playback: dict) -> str:
    return json.dumps(playback, indent=2, ensure_ascii=False, allow_nan=False)

"""Build read-only risk views from recent sensor records or saved fixtures."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict

from src.memory.network_graph import NetworkGraph
from src.ui.event_normalizer import feed_records, read_alert
from src.ui.incident_correlation import observed_source
from src.ui.incident_evidence import identifier
from src.ui.replay import REPLAY_CLASSES, replay_alert
from src.ui.security_analytics import _is_demo, _stamp

WINDOW_HOURS = (24, 168)
UNATTRIBUTED = "unattributed"
WEIGHTS = {"UNKNOWN": 10, "LOW": 10, "MEDIUM": 25, "HIGH": 40, "CRITICAL": 65}
SAVED_RESPONSE = "DNS_SPOOF_MITM"


@dataclass(frozen=True)
class Observation:
    ref: str
    attack_class: str
    severity: str
    at: float
    node: str
    attribution: str
    fixture: str | None = None


@dataclass(frozen=True)
class ResponseEvent:
    at: float
    kind: str
    ref: str | None
    mac: str = ""


class IncidentRisk(TypedDict):
    ref: str
    fixture: str | None
    attack_class: str
    severity: str
    at: str
    attribution: str
    response: str
    points: float
    counted: bool


class RiskRow(TypedDict):
    id: str
    hostname: str
    role: str
    score: int
    level: str
    count: int
    incidents: list[IncidentRisk]


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def _observation(ref: str, alert: dict, topology: NetworkGraph, fixture: str | None = None) -> Observation:
    source = observed_source(alert, topology)
    node, evidence = source or (UNATTRIBUTED, "No eligible source match")
    severity = alert.get("severity")
    return Observation(ref, alert["attack_class"], severity if isinstance(severity, str) and severity in WEIGHTS
                       else "UNKNOWN", alert["timestamp"], node, evidence, fixture)


def _recorded(path: Path, topology: NetworkGraph, start: float, end: float
              ) -> tuple[list[Observation], dict[str, list[ResponseEvent]], list[float], str]:
    observations: dict[str, Observation] = {}
    conflicts = set()
    responses = defaultdict(list)
    rollbacks = []
    try:
        for _, row in feed_records(path):
            data = row.get("data")
            if not isinstance(data, dict) or _is_demo(row) or _is_demo(data):
                continue
            kind, origin = row.get("event_type"), row.get("source")
            if kind == "alert" and origin == "sensor":
                alert = read_alert(row)
                ref = identifier(data.get("alert_id"))
                if alert and ref and (at := _stamp(alert["timestamp"])) is not None and start <= at <= end:
                    item = _observation(ref, alert, topology)
                    if observations.setdefault(ref, item) != item:
                        conflicts.add(ref)
                continue
            at = _stamp(row.get("ts"))
            if at is None or not start <= at <= end:
                continue
            ref, policy = identifier(data.get("alert_ref")), identifier(data.get("policy_id"))
            if kind == "rollback" and origin == "enforcer" and not policy and not ref:
                if data.get("reason") == "atomic_rollback_triggered":
                    rollbacks.append(at)
            elif not policy:
                continue
            elif kind == "enforcement" and origin == "enforcer":
                mac = data.get("target_attacker_mac")
                responses[policy].append(ResponseEvent(
                    at, "applied", ref, mac.lower() if data.get("mac_isolation") is True and isinstance(mac, str) else "",
                ))
            elif kind == "health_check" and origin == "verifier" and data.get("probe_mode") == "active":
                if data.get("passed") is True and data.get("http_ok") is True and not data.get("rollback_triggered"):
                    responses[policy].append(ResponseEvent(at, "passed", ref))
                elif data.get("passed") is False or data.get("rollback_triggered") is True:
                    responses[policy].append(ResponseEvent(at, "revoked", ref))
            elif kind == "rollback" and origin in ("enforcer", "verifier"):
                responses[policy].append(ResponseEvent(at, "revoked", ref))
    except FileNotFoundError:
        return [], {}, [], "Waiting for event log"
    return [item for ref, item in observations.items() if ref not in conflicts], responses, rollbacks, "Recent event log"


def _confirmed(at: float, responses: dict[str, list[ResponseEvent]], rollbacks: list[float],
               observations: dict[str, Observation], topology: NetworkGraph) -> set[str]:
    confirmed = set()
    last_rollback = max((stamp for stamp in rollbacks if stamp <= at), default=-1)
    for events in responses.values():
        visible = [item for item in events if item.at <= at]
        owners = {item.ref for item in visible if item.ref}
        deployments = [item for item in visible if item.kind == "applied"]
        if len(owners) != 1 or not deployments:
            continue
        ref = next(iter(owners))
        deployment = max(deployments, key=lambda item: item.at)
        item = observations.get(ref)
        if (item is None or item.node == UNATTRIBUTED or deployment.ref != ref
                or not deployment.mac or deployment.mac != topology.graph.nodes[item.node].get("mac")
                or deployment.at < item.at or last_rollback >= deployment.at):
            continue
        after = [event for event in visible if event.at >= deployment.at]
        if any(event.kind == "passed" for event in after) and not any(event.kind == "revoked" for event in after):
            confirmed.add(ref)
    return confirmed


def _scored(items: list[Observation], at: float, seconds: int, contained: set[str],
            *, modeled: bool) -> dict[str, tuple[int, list[IncidentRisk]]]:
    grouped = defaultdict(list)
    for item in items:
        age = at - item.at
        if not 0 <= age < seconds:
            continue
        points = WEIGHTS[item.severity] * (1 - age / seconds)
        if item.ref in contained:
            points *= .5
            response = "Simulated containment" if modeled else "Recorded isolation and passing probe"
        else:
            response = "No confirmed containment"
        incident = IncidentRisk(ref=item.ref, fixture=item.fixture, attack_class=item.attack_class,
                                severity=item.severity, at=_iso(item.at), attribution=item.attribution,
                                response=response, points=round(points, 1), counted=False)
        grouped[item.node].append((points, incident))
    result = {}
    for node, incidents in grouped.items():
        used = set()
        score = 0.0
        for points, incident in sorted(incidents, key=lambda pair: (-pair[0], pair[1]["ref"])):
            key = incident["attack_class"]
            if key not in used:
                score += points
                incident["counted"] = True
                used.add(key)
        result[node] = (min(100, round(score)), [item for _, item in sorted(
            incidents, key=lambda pair: (pair[1]["at"], pair[1]["ref"]), reverse=True,
        )])
    return result


def _level(score: int, count: int) -> str:
    if not count:
        return "No recent evidence"
    if score >= 70:
        return "High"
    if score >= 35:
        return "Elevated"
    return "Low"


def network_risk(path: Path, topology: NetworkGraph, *, source: str, hours: int,
                 phase: str = "observed", now: float) -> dict:
    """Compute per-node and unattributed risk, plus seven causal trend snapshots."""
    if hours not in WINDOW_HOURS or source not in ("saved", "recorded") or phase not in ("observed", "modeled"):
        raise ValueError("Choose a supported risk source, window and view.")
    modeled = phase == "modeled"
    if modeled and source != "saved":
        raise ValueError("Simulated containment is available for saved fixtures only.")
    seconds = hours * 3600
    responses = {}
    rollbacks = []
    if source == "saved":
        items = []
        for kind in sorted(REPLAY_CLASSES):
            alert = replay_alert(kind)
            items.append(_observation(alert["incident_id"], alert, topology, kind))
        last = max(item.at for item in items)
        now = last + seconds / 3
        illustrated_at = last + seconds / 6
        feed = "Saved fixtures"
    else:
        items, responses, rollbacks, feed = _recorded(path, topology, now - 2 * seconds, now)
        illustrated_at = None

    references = {item.ref: item for item in items}
    nodes = [(node, attrs["hostname"], attrs["role"]) for node, attrs in topology.graph.nodes(data=True)]
    rows = [*nodes, (UNATTRIBUTED, "Unattributed activity", "AGGREGATE")]
    trend = []
    for index in range(7):
        at = now - seconds + seconds * index / 6
        if modeled and illustrated_at is not None and at >= illustrated_at:
            contained = {item.ref for item in items if item.fixture == SAVED_RESPONSE and item.node != UNATTRIBUTED}
        else:
            contained = _confirmed(at, responses, rollbacks, references, topology)
        current = _scored(items, at, seconds, contained, modeled=modeled)
        scores = {key: current.get(key, (0, []))[0] for key, _, _ in rows}
        trend.append({"at": _iso(at), "overall": max(scores.values()), "scores": scores})

    def risk_row(key: str, name: str, role: str) -> RiskRow:
        score, incidents = current.get(key, (0, []))
        return RiskRow(id=key, hostname=name, role=role, score=score, level=_level(score, len(incidents)),
                       count=len(incidents), incidents=incidents[:20])

    return {"version": 1, "source": source, "phase": phase, "hours": hours, "as_of": _iso(now), "feed": feed,
            "overall": trend[-1]["overall"], "nodes": [risk_row(*row) for row in nodes],
            "edges": [{"src": src, "dst": dst, "label": data["label"]}
                      for src, dst, data in topology.graph.edges(data=True)],
            "unattributed": risk_row(*rows[-1]), "trend": trend}

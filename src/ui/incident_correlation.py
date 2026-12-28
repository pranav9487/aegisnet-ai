"""Correlate recent normalized alerts for investigation, without changing policy decisions."""
import hashlib
import math
from collections import Counter, defaultdict
from dataclasses import dataclass

from src.memory.network_graph import NetworkGraph
from src.ui.incident_evidence import identifier

_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_AGGREGATES = {"MAC_FLOOD_CAM_OVERFLOW", "UDP_FLOOD"}


@dataclass(frozen=True)
class Stage:
    ref: str
    timestamp: float
    attack: str
    severity: str
    evidence: str
    destination: str
    measurement: str
    technique: str


@dataclass(frozen=True)
class Incident:
    case_id: str
    origin: str
    hostname: str
    ip: str
    stages: tuple[Stage, ...]

    @property
    def severity(self) -> str:
        return max((stage.severity for stage in self.stages), key=_SEVERITIES.index)

    @property
    def classes(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(stage.attack for stage in self.stages))

    @property
    def duration(self) -> float:
        return self.stages[-1].timestamp - self.stages[0].timestamp


def observed_source(alert: dict, topology: NetworkGraph) -> tuple[str, str] | None:
    """Match hardware first. A claimed IP, lease, DNS answer or flood count is not a source."""
    if alert["attack_class"] in _AGGREGATES:
        return None
    raw = alert["raw_payload"]
    mac = alert.get("src_mac")
    ip = raw.get("layer4_state", {}).get("src_ip")
    graph = topology.graph
    if mac:
        matches = [addr for addr, node in graph.nodes(data=True) if node.get("mac") == mac.lower()]
        if len(matches) != 1:
            return None
        source = matches[0]
        evidence = f"MAC {mac.lower()}"
        # A conflicting header is not an independent link to another device.
        if ip and ip != source:
            evidence += " (IP differs)"
    elif isinstance(ip, str) and ip in graph:
        source = ip
        evidence = f"IP {ip}"
    else:
        return None
    node = graph.nodes[source]
    if node.get("role") != "UNTRUSTED" or not topology.check_gateway_protection(source, node.get("mac")):
        return None
    return source, evidence


def correlate(alerts: list[dict], topology: NetworkGraph, *, replay_enabled: bool,
              window_seconds: int = 60) -> list[Incident]:
    """Group events by feed and inventory identity. Never chain past the first timestamp."""
    if type(window_seconds) is not int or not 1 <= window_seconds <= 300:
        raise ValueError("The correlation window must be between 1 and 300 seconds.")
    unique = {}
    conflicts = set()
    for alert in alerts:
        raw = alert["raw_payload"]
        ref = identifier(raw.get("alert_id"))
        stamp = alert.get("timestamp")
        if not ref or type(stamp) not in (int, float) or not math.isfinite(stamp) or not 0 <= stamp < 253402300800:
            continue
        fixture = (alert.get("replay") or raw.get("replay") or raw.get("source") == "fixture"
                   or str(raw.get("incident_id", "")).startswith("REPLAY-"))
        if fixture and not replay_enabled:
            continue
        origin = "Fixture" if fixture else "Docker simulation" if replay_enabled else "Live"
        match = observed_source(alert, topology)
        if not match:
            continue
        ip, evidence = match
        dst = raw.get("layer4_state", {}).get("dst_ip")
        host = topology.get_node(dst) if isinstance(dst, str) else None
        severity = alert.get("severity")
        metric = alert.get("metric_value")
        stage = Stage(ref, stamp, alert["attack_class"], severity if severity in _SEVERITIES else "UNKNOWN",
                      evidence, host["hostname"] if host else "—",
                      f"{alert['metric_name']} · {metric}" if type(metric) in (int, float) else "—",
                      alert["mitre_technique"])
        key = (origin, ref)
        if unique.setdefault(key, (ip, stage)) != (ip, stage):
            conflicts.add(key)

    groups = defaultdict(list)
    for key, (ip, stage) in unique.items():
        if key not in conflicts:
            groups[key[0], ip].append(stage)

    incidents = []
    for (origin, ip), stages in groups.items():
        stages.sort(key=lambda event: (event.timestamp, event.ref))
        start = 0
        end = 0
        counts = Counter()
        while start < len(stages):
            first = stages[start]
            while end < len(stages) and stages[end].timestamp - first.timestamp <= window_seconds:
                counts[stages[end].attack] += 1
                end += 1
            # If the oldest alert is alone in its class, keep newer repeats eligible.
            if counts[first.attack] == end - start:
                counts[first.attack] -= 1
                start += 1
                continue
            identity = f"{origin}|{ip}|{first.ref}|{first.timestamp}"
            case_id = "CORR-" + hashlib.sha256(identity.encode()).hexdigest()[:10].upper()
            incidents.append(Incident(case_id, origin, topology.graph.nodes[ip]["hostname"], ip,
                                      tuple(stages[start:end])))
            counts.clear()
            start = end
    return sorted(incidents, key=lambda case: (case.stages[-1].timestamp, case.case_id), reverse=True)

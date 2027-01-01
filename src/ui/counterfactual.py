"""Compare fixed defensive alternatives against one saved observation."""
from dataclasses import asdict
from typing import TypedDict

from jsonschema import ValidationError

from src.enforcer.defenses.common import make_policy
from src.enforcer.mitigations import Mitigation, MitigationEnforcer
from src.memory.defense_impact import Impact, simulate_impact
from src.memory.network_graph import NetworkGraph
from src.ui.defense_workflow import SIMULATIONS, saved_observation
from src.ui.incident_correlation import observed_source
from src.ui.incident_evidence import identifier
from src.ui.replay import REPLAY_CLASSES

BASELINE = {"status": "No change"}
ACTION_LABELS = {
    "SYSCTL_SET": "Disable IPv4 redirect acceptance on the client",
    "EBTABLES_DROP_SRC_MAC": "Filter source MAC at server input",
    "EBTABLES_DROP_UDP_SRC_PORT": "Filter UDP replies at client input",
    "EBTABLES_RATE_LIMIT_NEW_MACS": "Cap unlisted source frames",
    "IPTABLES_HASHLIMIT_UDP": "Cap per-source UDP traffic",
}
_RATE_ACTIONS = {"IPTABLES_HASHLIMIT_UDP", "EBTABLES_RATE_LIMIT_NEW_MACS"}


class Alternative(TypedDict):
    id: str
    name: str
    safety: str
    effect: str
    reason: str
    actions: list[str]
    paths: list[dict[str, str]]


def _empty(key: str, name: str, safety: str, reason: str) -> Alternative:
    return Alternative(id=key, name=name, safety=safety, effect="No projection",
                       reason=reason, actions=[], paths=[])


def _actions(proposal: dict) -> list[str]:
    actions = []
    if proposal["status"] == "Would isolate source MAC":
        actions.append("Filter source MAC at server input")
        if proposal["ipsec_proposed"]:
            actions.append("Propose client–server IPsec ESP")
    for item in proposal.get("mitigations", []):
        action = item["action"]
        params = item["params"]
        label = ACTION_LABELS.get(action, action)
        if action in _RATE_ACTIONS:
            units = "packets/s per configured source" if action == "IPTABLES_HASHLIMIT_UDP" else "frames/s"
            label += f" · {params['rate']} {units}"
        elif action == "EBTABLES_DROP_UDP_SRC_PORT":
            label += f" · UDP source port {params['port']}"
        if label not in actions:
            actions.append(label)
    return actions


def _effect(attack: str, key: str, impact: Impact, proposal: dict) -> str:
    action_types = {item["action"] for item in proposal.get("mitigations", [])}
    if proposal["status"] in ("No change", "Monitor only", "No mitigation proposed"):
        return "No defensive change"
    if key == "source_mac" and attack in ("DNS_SPOOF_MITM", "ROGUE_DHCP_MITM", "ICMP_REDIRECT_POISON"):
        return "Server filter does not cover the client-side observation"
    if "IPTABLES_HASHLIMIT_UDP" in action_types:
        return ("Configured UDP/9000 source path rate-limited"
                if any(path.after == "UDP/9000 limited" for path in impact.paths) else "UDP/9000 path not modeled")
    if "EBTABLES_RATE_LIMIT_NEW_MACS" in action_types:
        return "Frame cap proposed; unknown-source delivery is not modeled"
    if "SYSCTL_SET" in action_types:
        return "Redirect acceptance changes; route outcome is not modeled"
    if "EBTABLES_DROP_UDP_SRC_PORT" in action_types:
        return ("Client reply link filtered in the model" if impact.removed_edges
                else "Client reply path is absent from the model")
    if proposal["status"] == "Would isolate source MAC" or "EBTABLES_DROP_SRC_MAC" in action_types:
        return ("Server input filtered; end-to-end containment unverified" if impact.removed_edges
                else "No modeled server path was removed")
    return "Outcome unverified"


def _project(key: str, name: str, topology: NetworkGraph, attack: str, proposal: dict) -> Alternative:
    try:
        impact = simulate_impact(topology, proposal)
    except (ValueError, KeyError):
        return _empty(key, name, "Unavailable", "The configured topology cannot model this response.")
    if impact.verdict == "Blocked":
        return _empty(key, name, "Rejected", impact.reason)
    return Alternative(id=key, name=name, safety=impact.verdict,
                       effect=_effect(attack, key, impact, proposal),
                       reason=impact.reason, actions=_actions(proposal), paths=[asdict(path) for path in impact.paths])


def _validated_alternative(key: str, name: str, topology: NetworkGraph, alert: dict,
                           mitigations: list[Mitigation]) -> Alternative:
    try:
        policy = make_policy(alert["raw_payload"], mitigations)
        # This uses normal schema, blacklist and lab-scope checks. The resulting
        # commands are never exposed or applied to a live interface.
        MitigationEnforcer(live_execution=False).apply(policy)
    except (ValidationError, ValueError):
        return _empty(key, name, "Rejected", "The typed mitigation failed the policy or lab safety checks.")
    return _project(key, name, topology, alert["attack_class"],
                    {"status": "Mitigation planned", "mitigations": mitigations})


def _source_filter(alert: dict, topology: NetworkGraph) -> Alternative:
    name = "Source MAC filter at server"
    source = observed_source(alert, topology)
    observed_mac = alert.get("src_mac")
    if not source or not observed_mac or topology.graph.nodes[source[0]].get("mac") != observed_mac.lower():
        return _empty("source_mac", name, "Unavailable", "The saved observation has no eligible, uniquely matched source MAC.")
    return _validated_alternative("source_mac", name, topology, alert,
                                  [{"action": "EBTABLES_DROP_SRC_MAC", "params": {"mac": observed_mac.lower()}}])


def _lower_rate(alert: dict, topology: NetworkGraph, preview: dict) -> Alternative | None:
    caps = [item for item in preview.get("mitigations", []) if item["action"] in _RATE_ACTIONS]
    if not caps or len(caps) != len(preview["mitigations"]):
        return None
    lower = [Mitigation(action=item["action"], params={**item["params"], "rate": max(1, item["params"]["rate"] // 2)})
             for item in caps]
    if lower == caps:
        return None
    return _validated_alternative("tighter_rate", "Tighter rate cap", topology, alert, lower)


def compare_responses(scope: str, ref: str, topology: NetworkGraph) -> dict:
    """Compare saved incident responses with the same inventory and baseline."""
    if not ((scope == "fixture" and ref in REPLAY_CLASSES) or (scope == "simulation" and ref in SIMULATIONS)):
        raise ValueError("Choose a saved detector observation.")
    alert, preview = saved_observation(scope, ref)
    attack = alert["attack_class"]
    baseline = _project("baseline", "Monitor only (baseline)", topology, attack, BASELINE)
    defender = (_empty("defender", "Defender dry-run proposal", "Rejected", preview["reason"])
                if preview["status"] == "Isolation denied"
                else _project("defender", "Defender dry-run proposal", topology, attack, preview))
    if defender["paths"] and preview.get("reason"):
        defender["reason"] = f"{preview['reason']} {defender['reason']}"
    responses = [baseline, defender, _source_filter(alert, topology)]
    if tighter := _lower_rate(alert, topology, preview):
        responses.append(tighter)
    clients = [(ip, node["mac"]) for ip, node in topology.graph.nodes(data=True) if node["role"] == "CLIENT"]
    if len(clients) == 1 and not topology.check_gateway_protection(*clients[0]):
        protected = _empty("protected_client", "Isolate protected client", "Rejected",
                           "Gateway and protected-host checks reject client isolation before projection.")
    else:
        protected = _empty("protected_client", "Isolate protected client", "Unavailable",
                           "The protected client could not be resolved in this topology.")
    responses.append(protected)

    preferred = None
    recommendation = "Use the baseline for comparison. The available projections do not establish a preferred response."
    if (baseline["safety"] == defender["safety"] == "Low impact"
            and defender["effect"] == "Configured UDP/9000 source path rate-limited"):
        preferred = "defender"
        recommendation = ("The defender’s existing cap limits the modeled UDP/9000 source path and preserves the "
                          "modeled client services. The model cannot establish an added benefit from a tighter cap.")

    return {
        "version": 1, "incident_id": alert.get("incident_id") or identifier(alert["raw_payload"].get("alert_id")) or ref,
        "attack_class": attack, "source": "Saved fixture" if scope == "fixture" else "In-memory detector observation",
        "outcome_basis": "Topology projection", "preferred": preferred, "recommendation": recommendation,
        "responses": responses,
    }

"""Route extended detector alerts to deterministic, validated mitigations."""
from src.agents.orchestrator import ATTACK_CLASS_BY_ENGINE
from src.enforcer.defenses import dhcp_defense, dns_defense, icmp_defense, mac_flood_defense, udp_flood_defense
from src.enforcer.mitigations import MitigationEnforcer

_EVALUATORS = {
    "ICMP_REDIRECT_POISON": icmp_defense.evaluate,
    "DNS_SPOOF_MITM": dns_defense.evaluate,
    "ROGUE_DHCP_MITM": dhcp_defense.evaluate,
    "MAC_FLOOD_CAM_OVERFLOW": mac_flood_defense.evaluate,
    "UDP_FLOOD": udp_flood_defense.evaluate,
}
DEFENSE_CLASSES = frozenset(_EVALUATORS)


def run_defense(alert: dict, *, enforcer: MitigationEnforcer | None = None) -> dict:
    """Evaluate a sensor alert and run the policy through the typed enforcer."""
    attack_class = ATTACK_CLASS_BY_ENGINE.get(alert.get("detection_engine"))
    evaluator = _EVALUATORS.get(attack_class)
    if evaluator is None:
        return {"status": "NO_DEFENSE_DEFINED", "policy": None, "output": ""}
    policy = evaluator(alert)
    output = (enforcer if enforcer is not None else MitigationEnforcer()).apply(policy)
    status = "Mitigation planned" if policy["mitigations"] else "No mitigation proposed"
    return {"status": status, "policy": policy, "output": output}

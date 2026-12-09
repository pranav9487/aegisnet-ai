"""Build schema-compatible policies with all legacy enforcement fields inactive."""
from src.agents.orchestrator import _build_deterministic_policy
from src.enforcer.mitigations import NO_MAC_TARGET, Mitigation


def make_policy(alert: dict, mitigations: list[Mitigation]) -> dict:
    reference = alert.get("incident_id") if alert.get("replay") is True else alert.get("alert_id")
    if alert.get("replay") is True and (not isinstance(reference, str) or not reference.startswith("REPLAY-")):
        raise ValueError("Replay policy requires a REPLAY- incident ID")
    policy = _build_deterministic_policy(
        {"attacker_mac": NO_MAC_TARGET},
        {"apply_mac_isolation": False, "apply_ipsec": False},
        {"alert_id": reference or "ALERT-UNKNOWN-00000000"},
    )
    policy["mitigations"] = mitigations
    return policy

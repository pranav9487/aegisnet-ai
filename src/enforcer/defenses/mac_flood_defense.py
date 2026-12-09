"""Preview a receive-side cap on frames from unlisted MAC addresses."""
from src.enforcer.defenses.common import make_policy
from src.sensor.packet_engine import MAC_FLOOD_THRESHOLD


def evaluate(alert: dict) -> dict:
    state = alert.get("layer2_state", {})
    count = state.get("unique_macs_per_second")
    mitigations = []
    if (state.get("flood_detected") is True and state.get("threshold") == MAC_FLOOD_THRESHOLD
            and type(count) is int and count > MAC_FLOOD_THRESHOLD):
        mitigations.append({
            "action": "EBTABLES_RATE_LIMIT_NEW_MACS",
            "params": {"rate": MAC_FLOOD_THRESHOLD},
        })
    return make_policy(alert, mitigations)

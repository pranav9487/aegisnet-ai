"""Disable incoming IPv4 redirects in the lab client namespace."""
from src.enforcer.defenses.common import make_policy
from src.enforcer.mitigations import INTERFACE, blockable_source, lab_addresses


def evaluate(alert: dict) -> dict:
    state = alert.get("layer3_state", {})
    claimed = state.get("claimed_gateway")
    trusted = state.get("trusted_gateway")
    mitigations = []
    if (state.get("delta_icmp") == 1 and trusted in lab_addresses()
            and claimed != trusted and blockable_source(ip=claimed)):
        mitigations.append({
            "action": "SYSCTL_SET",
            "params": {"key": f"net.ipv4.conf.{INTERFACE}.accept_redirects", "value": 0},
        })
    return make_policy(alert, mitigations)

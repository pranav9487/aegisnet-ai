"""Filter reply traffic from an attributed, unprotected lab DNS source."""
from src.enforcer.defenses.common import make_policy
from src.enforcer.mitigations import blockable_source, lab_addresses


def evaluate(alert: dict) -> dict:
    state = alert.get("dns_state", {})
    trusted = state.get("trusted_ip")
    observed = state.get("observed_ip")
    transport = alert.get("layer4_state", {})
    source = transport.get("src_ip")
    mac = alert.get("layer2_state", {}).get("observed_mac")
    mitigations = []
    if (state.get("dns_answer_mismatch") is True and trusted in lab_addresses()
            and observed in lab_addresses() and observed != trusted and transport.get("src_port") == 53
            and source != trusted and blockable_source(ip=source)
            and (not mac or blockable_source(ip=source, mac=mac))):
        mitigations.append({
            "action": "EBTABLES_DROP_UDP_SRC_PORT",
            "params": {"port": 53, "source_ip": source},
        })
    return make_policy(alert, mitigations)

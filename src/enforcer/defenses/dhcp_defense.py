"""Filter UDP offers only from an attributed, unprotected lab DHCP source."""
from src.enforcer.defenses.common import make_policy
from src.enforcer.mitigations import blockable_source
from src.memory.network_graph import get_default_graph


def evaluate(alert: dict) -> dict:
    state = alert.get("dhcp_state", {})
    mac = state.get("offer_server_mac")
    trusted = state.get("trusted_dhcp_server_mac")
    transport = alert.get("layer4_state", {})
    mitigations = []
    if (state.get("rogue_offer_detected") is True and trusted in get_default_graph().protected_macs
            and mac != trusted and transport.get("src_port") == 67
            and blockable_source(mac=mac)
            and blockable_source(ip=transport.get("src_ip"), mac=mac)):
        mitigations.append({
            "action": "EBTABLES_DROP_UDP_SRC_PORT",
            "params": {"port": 67, "source_mac": mac},
        })
    return make_policy(alert, mitigations)

"""Rate-limit UDP/9000 only for configured, unprotected source IPs."""
from src.enforcer.defenses.common import make_policy
from src.enforcer.mitigations import blockable_source, lab_addresses
from src.sensor.packet_engine import UDP_HEARTBEAT_PORT, UDP_RATE_THRESHOLD


def evaluate(alert: dict) -> dict:
    state = alert.get("layer4_state", {})
    count = state.get("packets_per_second")
    mitigations = []
    if (state.get("flood_detected") is True and state.get("protocol") == "UDP"
            and state.get("dst_port") == UDP_HEARTBEAT_PORT
            and type(count) is int and count > UDP_RATE_THRESHOLD):
        observed_source = state.get("src_ip")
        candidates = [observed_source] if observed_source is not None else sorted(lab_addresses())
        for ip in candidates:
            if blockable_source(ip=ip):
                mitigations.append({
                    "action": "IPTABLES_HASHLIMIT_UDP",
                    "params": {"port": UDP_HEARTBEAT_PORT, "rate": UDP_RATE_THRESHOLD, "source_ip": ip},
                })
    return make_policy(alert, mitigations)

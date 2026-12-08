"""Translate sensor observations and tail complete records from the shared event bus."""
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from src.agents.orchestrator import ATTACK_CLASS_BY_ENGINE

METRICS = {
    "ARP_POISON_MITM": ("layer2_state", "delta_arp", "ARP binding mismatch"),
    "TCP_SESSION_HIJACK": ("layer4_state", "delta_seq", "Sequence drift (bytes)"),
    "ICMP_REDIRECT_POISON": ("layer3_state", "delta_icmp", "Gateway mismatch"),
    "DNS_SPOOF_MITM": ("dns_state", "dns_answer_mismatch", "DNS answer mismatch"),
    "ROGUE_DHCP_MITM": ("dhcp_state", "rogue_offer_detected", "Untrusted DHCP offer"),
    "MAC_FLOOD_CAM_OVERFLOW": ("layer2_state", "unique_macs_per_second", "Distinct source MACs/s"),
    "UDP_FLOOD": ("layer4_state", "packets_per_second", "UDP packets/s"),
}
MITRE_LOOKUP = {
    "ARP_POISON_MITM": "T1557.002", "TCP_SESSION_HIJACK": "T1563",
    "ICMP_REDIRECT_POISON": "T1557", "DNS_SPOOF_MITM": "T1557.001",
    "ROGUE_DHCP_MITM": "T1557.003", "MAC_FLOOD_CAM_OVERFLOW": "T1498",
    "UDP_FLOOD": "T1498.001",
}


class UnknownDetectionEngineError(ValueError):
    """A sensor engine has no corresponding dashboard class."""


def normalize_alert(raw_json: dict) -> dict:
    engine = raw_json.get("detection_engine")
    attack = ATTACK_CLASS_BY_ENGINE.get(engine)
    if engine == "TCP_SESSION_DESYNC_AND_ARP_MISMATCH":
        attack = "TCP_SESSION_HIJACK"
    if not attack:
        raise UnknownDetectionEngineError(f"Unknown detection engine {engine!r}")
    l2 = raw_json.get("layer2_state", {})
    l4 = raw_json.get("layer4_state", {})
    mac = raw_json.get("dhcp_state", {}).get("offer_server_mac") or l2.get("observed_mac")
    ip = l4.get("src_ip")
    if not ip and attack == "TCP_SESSION_HIJACK":
        ip = l2.get("claimed_ip")
    stamp = raw_json.get("timestamp_utc") or raw_json.get("timestamp")
    if isinstance(stamp, str):
        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        stamp = (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
    group, key, label = METRICS[attack]
    if engine == "ENTROPY_SPIKE":
        group, key, label = "entropy_metrics", "entropy_delta_pct", "Entropy change (%)"
    elif engine == "DUPLICATE_ACK":
        group, key, label = "layer4_state", "duplicate_acks", "Duplicate ACKs"
    metric = raw_json.get(group, {}).get(key)
    return {
        "timestamp": float(stamp) if stamp is not None else None,
        "attack_class": attack, "severity": raw_json.get("severity", "UNKNOWN"),
        "mitre_technique": MITRE_LOOKUP.get(attack, "UNMAPPED"),
        "src_ip": ip, "src_mac": mac if mac != "00:00:00:00:00:00" else None,
        "confidence": raw_json.get("confidence", 1.0), "metric_name": label,
        "metric_value": int(metric) if isinstance(metric, bool) else metric, "raw_payload": raw_json,
    }


def tail_records(log_path: str | Path, last_offset: int) -> tuple[list[dict], int]:
    records = []
    try:
        with open(log_path, "rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            offset = last_offset if 0 <= last_offset <= size else 0
            stream.seek(offset)
            while line := stream.readline():
                if not line.endswith(b"\n"):
                    break
                offset = stream.tell()
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        records.append(record)
                except (UnicodeError, ValueError):
                    logging.getLogger(__name__).warning("Invalid event JSON at offset %s", offset)
    except FileNotFoundError:
        return [], 0
    return records, offset


def read_alert(record: dict) -> dict | None:
    if record.get("event_type") not in (None, "alert"):
        return None
    try:
        return normalize_alert(record.get("data", record))
    except (ValueError, TypeError, AttributeError) as exc:
        logging.getLogger(__name__).warning("Skipping invalid sensor alert: %s", exc)
        return None


def tail_and_normalize(log_path: str | Path, last_offset: int) -> tuple[list[dict], int]:
    records, offset = tail_records(log_path, last_offset)
    return [alert for record in records if (alert := read_alert(record))], offset


def observation_node(nodes: list[dict], alert: dict) -> str | None:
    """Prefer observed hardware evidence. Aggregate alerts belong to the sensor."""
    if alert.get("src_mac"):
        for node in nodes:
            if node.get("mac", "").lower() == alert["src_mac"].lower():
                return node["id"]
    elif alert.get("src_ip"):
        for node in nodes:
            if node["id"] == alert["src_ip"]:
                return node["id"]
    return next((n["id"] for n in nodes if n.get("role") == "DEFENDER"), None)

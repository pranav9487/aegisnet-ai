"""Receive-only observations used by the Docker dashboard and offline benchmark."""
import argparse
import json
import random
from collections.abc import Callable
from types import SimpleNamespace
from unittest.mock import MagicMock

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from src.sensor import packet_engine

CLIENT = "172.28.0.10"
SERVER = "172.28.0.20"
TRUSTED_SERVER_MAC = "02:42:ac:1c:00:14"
UNTRUSTED_MAC = "02:42:ac:1c:00:42"
TEST_ADDRESS = "192.0.2.10"

SCENARIOS = {
    "ARP_POISON_MITM": ("ARP_INVARIANT", 95.0),
    "TCP_SESSION_HIJACK": ("TCP_SEQUENCE_DRIFT", 95.0),
    "ICMP_REDIRECT_POISON": ("ICMP_REDIRECT_INVARIANT", 90.0),
    "DNS_SPOOF_MITM": ("DNS_INVARIANT", 90.0),
    "ROGUE_DHCP_MITM": ("DHCP_INVARIANT", 90.0),
    "MAC_FLOOD_CAM_OVERFLOW": ("MAC_FLOOD_INVARIANT", 85.0),
    "UDP_FLOOD": ("UDP_FLOOD_INVARIANT", 95.0),
}


class DecodedObservation:
    """Present decoded fields to PacketEngine without constructing a wire frame."""

    def __init__(self, layers: dict) -> None:
        self.layers = layers

    def haslayer(self, layer: type) -> bool:
        return layer in self.layers

    def __getitem__(self, layer: type):
        return self.layers[layer]


def replay(engine_name: str, anomalous: bool, rng: random.Random,
           on_alert: Callable[[dict], None] | None = None, *,
           monotonic: Callable[[], float] | None = None) -> list[dict]:
    """Run one randomized, in-memory observation scenario through the real sensor."""
    alerts = []
    def record(alert: dict) -> None:
        alerts.append(alert)
        if on_alert is not None:
            on_alert(alert)

    sensor = packet_engine.PacketEngine(alert_callback=record, monotonic=monotonic)

    def observe(layers: dict) -> None:
        sensor.process_packet(DecodedObservation(layers))

    if engine_name == "ARP_INVARIANT":
        sensor.arp_table[SERVER] = TRUSTED_SERVER_MAC
        source = UNTRUSTED_MAC if anomalous else TRUSTED_SERVER_MAC
        observe({ARP: SimpleNamespace(op=2, psrc=SERVER, hwsrc=source)})
    elif engine_name == "TCP_SEQUENCE_DRIFT":
        address = SimpleNamespace(src=CLIENT, dst=SERVER, payload=None)
        port = rng.randrange(49152, 60000)
        seq, ack = rng.randrange(100, 1000), rng.randrange(100, 1000)
        for offset in range(4):
            acknowledgment = ack if anomalous else ack + offset
            observe({IP: address, TCP: SimpleNamespace(sport=port, dport=8080, seq=seq,
                                                       ack=acknowledgment, flags=16)})
        if anomalous:
            seq += packet_engine.SEQ_DRIFT_THRESHOLD + rng.randint(1, 65000)
        observe({IP: address, TCP: SimpleNamespace(sport=port, dport=8080, seq=seq, ack=ack, flags=16)})
    elif engine_name == "ICMP_REDIRECT_INVARIANT":
        redirect = MagicMock(spec=ICMP)
        redirect.type = 5
        redirect.gw = TEST_ADDRESS if anomalous else packet_engine.TRUSTED_GATEWAY_IP
        observe({IP: SimpleNamespace(src=SERVER, dst=CLIENT, payload=redirect)})
    elif engine_name == "DNS_INVARIANT":
        dns = MagicMock(spec=DNS)
        hostname = b"internal.aegisnet.local."
        dns.qr, dns.opcode, dns.rcode = 1, 0, 0
        dns.id = rng.randrange(65536)
        dns.qd = [SimpleNamespace(qname=hostname, qtype=1, qclass=1)]
        udp = UDP(sport=53, dport=rng.randrange(49152, 60000))
        object.__setattr__(udp, "payload", dns)
        address = SimpleNamespace(src=SERVER, dst=CLIENT, payload=udp)
        answers = [SERVER, TEST_ADDRESS if anomalous else SERVER]
        for answer in answers:
            dns.an = [SimpleNamespace(rrname=hostname, type=1, rclass=1, rdata=answer)]
            observe({IP: address})
    elif engine_name == "DHCP_INVARIANT":
        source = UNTRUSTED_MAC if anomalous else packet_engine.TRUSTED_DHCP_SERVER_MAC
        observe({
            Ether: SimpleNamespace(src=source),
            IP: SimpleNamespace(src=SERVER, dst="255.255.255.255", payload=UDP(sport=67, dport=68)),
            BOOTP: SimpleNamespace(op=2, htype=1, hlen=6, xid=rng.randrange(2**32),
                                  chaddr=bytes.fromhex("020000000010"), yiaddr=CLIENT),
            DHCP: SimpleNamespace(options=[("message-type", 2)]),
        })
    elif engine_name == "MAC_FLOOD_INVARIANT":
        limit = packet_engine.MAC_FLOOD_THRESHOLD
        count = limit + rng.randint(1, 30) if anomalous else limit - rng.randint(0, 30)
        for index in range(count):
            source = f"02:00:00:00:{index // 256:02x}:{index % 256:02x}"
            observe({Ether: SimpleNamespace(src=source)})
    elif engine_name == "UDP_FLOOD_INVARIANT":
        limit = packet_engine.UDP_RATE_THRESHOLD
        count = limit + rng.randint(1, 30) if anomalous else limit - rng.randint(0, 15)
        address = SimpleNamespace(src=CLIENT, dst=SERVER, payload=UDP(
            sport=rng.randrange(49152, 60000), dport=packet_engine.UDP_HEARTBEAT_PORT))
        for _ in range(count):
            observe({IP: address})
    else:
        raise ValueError(f"Unknown replay scenario {engine_name!r}")
    return alerts



def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attack_class", choices=SCENARIOS)
    parser.add_argument("--preview-response", action="store_true", help="Include the defender's dry-run decision")
    args = parser.parse_args()
    engine, _ = SCENARIOS[args.attack_class]
    alerts = replay(engine, True, random.Random(42))
    match = next(alert for alert in alerts if alert["detection_engine"] == engine)
    if args.preview_response:
        from src.agents.orchestrator import preview_defense

        print(json.dumps({"alert": match, "defense_preview": preview_defense(match)}))
    else:
        print(json.dumps(match))


if __name__ == "__main__":
    main()

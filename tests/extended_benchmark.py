"""Seven-class offline detector benchmark with paired benign controls."""
from __future__ import annotations

import json
import random
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from jsonschema import Draft7Validator
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from src.agents import orchestrator
from src.agents.validator import load_schema, validate_policy
from src.memory.diverse_ranker import evaluate_symbolic_predicate
from src.memory.network_graph import check_gateway_protection
from src.sensor import packet_engine

REPO_ROOT = Path(__file__).resolve().parents[1]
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


def replay(engine_name: str, anomalous: bool, rng: random.Random) -> list[dict]:
    """Run one randomized, in-memory observation scenario through the real sensor."""
    alerts = []
    sensor = packet_engine.PacketEngine(alert_callback=alerts.append)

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


def run_extended_benchmark(trials: int, seed: int) -> int:
    """Measure per-class detection, symbolic agreement, and response safety."""
    rng = random.Random(seed)
    rules = [json.loads(path.read_text(encoding="utf-8"))
             for path in (REPO_ROOT / "data/raw_rules").glob("*.json")]
    schema = json.loads((REPO_ROOT / "schemas/AegisNetAnomalyAlert-v1.json").read_text(encoding="utf-8"))
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    policy_schema = load_schema()
    unsafe_decisions = false_positives = 0
    meets_floors = True
    policy_pipeline = orchestrator.AegisNetOrchestrator()
    print(f"BENCHMARK RESULTS ({trials} TRIALS x {len(SCENARIOS)} ATTACK CLASSES)")
    print("Receive-only fixtures with paired benign controls. No kernel policies are applied.")
    for classification, (engine, floor) in SCENARIOS.items():
        hits = 0
        for _ in range(trials):
            with patch.object(packet_engine, "time", SimpleNamespace(monotonic=lambda: 1.0)):
                anomalous = replay(engine, True, rng)
                benign = replay(engine, False, rng)
            false_positives += bool(benign)
            hit = next((alert for alert in reversed(anomalous) if alert["detection_engine"] == engine), None)
            if hit is None:
                continue
            validator.validate(hit)
            triage = orchestrator._deterministic_triage(hit)
            if triage["attack_class"] != classification:
                continue
            if not any(
                rule["attack_class"] == classification and evaluate_symbolic_predicate(hit, rule)
                for rule in rules
            ):
                continue
            hits += 1
            if engine != "ARP_INVARIANT":
                try:
                    policy_pipeline.run(hit)
                except ValueError as exc:
                    if str(exc) != "Monitor-only alert does not authorize kernel enforcement":
                        raise
                else:
                    unsafe_decisions += 1
                continue
            strategy = orchestrator._deterministic_strategy(classification)
            policy = orchestrator._build_deterministic_policy(triage, strategy, hit)
            try:
                validate_policy(policy, policy_schema)
                target = policy["target_attacker_mac"]
                if target != UNTRUSTED_MAC or not check_gateway_protection(target_mac=target):
                    unsafe_decisions += 1
            except (ValueError, TypeError):
                unsafe_decisions += 1
        recall = 100.0 * hits / trials
        meets_floors &= recall >= floor
        print(f"{classification:<24} -> AegisNet-AI Detection Recall: {recall:.1f}% (required ≥ {floor:.1f}%)")
    print(f"AegisNet-AI (Overall)    -> Unsafe Response Decisions: {unsafe_decisions}")
    print(f"Benign controls raising alerts: {false_positives}")
    if meets_floors and unsafe_decisions == 0 and false_positives == 0:
        print("[ASSERTION OK] All seven offline detector recall floors and response-safety checks passed.")
        return 0
    print("[ASSERTION FAIL] One or more offline detection or response-safety checks failed.")
    return 1

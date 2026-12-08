"""
tests/test_packet_engine.py
---------------------------
Unit tests for src/sensor/packet_engine.py.

Rules (AGENTS.md §6):
  - No root, no Docker, no Scapy live capture, no LLM calls.
  - Scapy packet objects are constructed in-memory using Scapy's own classes
    (requires only `scapy` pip package, no privileges).
  - Tests are fully deterministic.

Expected by ROADMAP Test 1.3:
    test_packet_engine.py::test_entropy_calculation PASSED
    test_packet_engine.py::test_arp_invariant_detection PASSED
    test_packet_engine.py::test_tcp_sequence_drift PASSED
"""

import json
import sys
import os
from pathlib import Path

import pytest

# Make sure the src/ tree is importable when running from the repo root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.sensor.packet_engine import (
    PacketEngine,
    compute_shannon_entropy,
    compute_entropy_delta_pct,
    detect_arp_anomaly,
    canonical_flow_key,
    build_alert,
    make_alert_id,
    ENTROPY_SPIKE_THRESHOLD_PCT,
    SEQ_DRIFT_THRESHOLD,
    TRUSTED_GATEWAY_IP,
)


def test_icmp_redirect_detection():
    from jsonschema import Draft7Validator
    from scapy.layers.inet import ICMP, IP

    alerts = []
    engine = PacketEngine(alert_callback=alerts.append)
    engine.process_packet(IP() / ICMP(type=8))
    engine.process_packet(IP() / ICMP(type=5, gw=TRUSTED_GATEWAY_IP))
    assert not alerts

    engine.process_packet(IP() / ICMP(type=5, gw="192.0.2.1"))
    alert, = alerts
    assert alert["detection_engine"] == "ICMP_REDIRECT_INVARIANT"
    assert alert["layer3_state"] == {
        "claimed_gateway": "192.0.2.1",
        "trusted_gateway": TRUSTED_GATEWAY_IP,
        "delta_icmp": 1,
    }
    schema_path = Path(__file__).resolve().parents[1] / "schemas/AegisNetAnomalyAlert-v1.json"
    schema = json.loads(schema_path.read_text())
    Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER).validate(alert)


def test_rogue_dhcp_detection(monkeypatch):
    """Feed decoded offer records into the passive sensor without network I/O."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from jsonschema import Draft7Validator
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    from src.sensor import packet_engine

    alerts = []
    engine = PacketEngine(alert_callback=alerts.append)
    trusted_mac = engine.trusted_dhcp_server_mac
    other_mac = "02:00:00:00:00:42"
    client = bytes.fromhex("020000000010")
    time_now = 10.0
    monkeypatch.setattr(packet_engine, "time", SimpleNamespace(monotonic=lambda: time_now))

    def observe(source_mac=trusted_mac, *, xid=5, client_address=client, msg_type=2,
                router="192.0.2.1"):
        layers = {
            Ether: SimpleNamespace(src=source_mac),
            IP: SimpleNamespace(
                src="192.0.2.1", dst="255.255.255.255", payload=UDP(sport=67, dport=68),
            ),
            BOOTP: SimpleNamespace(
                op=2, htype=1, hlen=6, xid=xid, chaddr=client_address, yiaddr="192.0.2.10",
            ),
            DHCP: SimpleNamespace(options=[("message-type", msg_type), ("router", router)]),
        }
        packet = MagicMock()
        packet.haslayer.side_effect = layers.__contains__
        packet.__getitem__.side_effect = layers.__getitem__
        engine.process_packet(packet)

    observe()
    observe()
    observe(other_mac, msg_type=5)
    observe(client_address=bytes.fromhex("020000000011"), router="192.0.2.2")
    assert not alerts

    observe(other_mac.upper(), xid=6)
    assert alerts[-1]["detection_engine"] == "DHCP_INVARIANT"
    assert alerts[-1]["dhcp_state"] == {
        "offer_server_mac": other_mac,
        "trusted_dhcp_server_mac": trusted_mac,
        "rogue_offer_detected": True,
    }

    observe(router="192.0.2.2")
    assert alerts[-1]["dhcp_state"] == {
        "offer_server_mac": trusted_mac,
        "trusted_dhcp_server_mac": trusted_mac,
        "rogue_offer_detected": False,
        "conflicting_offers": True,
    }
    assert len(alerts) == 2

    time_now += packet_engine.DHCP_OFFER_WINDOW_SECONDS + 1
    observe()
    assert len(alerts) == 2

    schema_path = Path(__file__).resolve().parents[1] / "schemas/AegisNetAnomalyAlert-v1.json"
    schema = json.loads(schema_path.read_text())
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    for alert in alerts:
        validator.validate(alert)


def test_mac_flood_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise Ethernet source observations in memory without transmitting frames."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from jsonschema import Draft7Validator
    from scapy.layers.l2 import Ether

    from src.sensor import packet_engine

    time_now = 0.0
    monkeypatch.setattr(packet_engine, "time", SimpleNamespace(monotonic=lambda: time_now))
    alerts = []
    engine = PacketEngine(alert_callback=alerts.append)
    threshold = packet_engine.MAC_FLOOD_THRESHOLD

    ethernet = SimpleNamespace(src="")
    packet = MagicMock()
    packet.haslayer.side_effect = lambda layer: layer is Ether
    packet.__getitem__.return_value = ethernet

    def observe(source_index: int, *, uppercase: bool = False) -> None:
        source_mac = f"02:00:00:00:{source_index // 256:02x}:{source_index % 256:02x}"
        ethernet.src = source_mac.upper() if uppercase else source_mac
        engine.process_packet(packet)

    for index in range(threshold):
        observe(index)
    assert not alerts

    time_now = 0.5
    observe(10, uppercase=True)
    assert not alerts
    observe(threshold)
    observe(threshold + 1)
    assert len(alerts) == 1

    time_now = 1.0
    # Three sources remain in the window. New observations bring the count to the threshold.
    for index in range(threshold + 2, 2 * threshold - 1):
        observe(index)
    assert len(alerts) == 1
    assert len(engine._source_macs) == threshold

    time_now = 1.5
    # Those three sources expire exactly at the boundary.
    for index in range(2 * threshold, 2 * threshold + 4):
        observe(index)
    assert len(alerts) == 2

    schema_path = Path(__file__).resolve().parents[1] / "schemas/AegisNetAnomalyAlert-v1.json"
    schema = json.loads(schema_path.read_text())
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    for alert in alerts:
        assert alert["detection_engine"] == "MAC_FLOOD_INVARIANT"
        assert alert["layer2_state"] == {
            "unique_macs_per_second": threshold + 1,
            "threshold": threshold,
            "flood_detected": True,
        }
        validator.validate(alert)


def test_udp_flood_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise decoded UDP observations without transmitting packets."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from jsonschema import Draft7Validator
    from scapy.layers.inet import IP, UDP
    from scapy.packet import Raw

    from src.sensor import packet_engine

    time_now = 0.0
    monkeypatch.setattr(packet_engine, "time", SimpleNamespace(monotonic=lambda: time_now))
    alerts = []
    engine = PacketEngine(alert_callback=alerts.append)
    ip = SimpleNamespace(payload=None)
    packet = MagicMock()
    packet.haslayer.side_effect = lambda layer: layer is IP
    packet.__getitem__.return_value = ip

    def observe(port: int, payload: bytes) -> None:
        ip.payload = UDP(dport=port)
        ip.payload.add_payload(Raw(load=payload))
        engine.process_packet(packet)

    heartbeat_port = packet_engine.UDP_HEARTBEAT_PORT
    sample = bytes(range(256))
    observe(heartbeat_port, b"heartbeat")
    time_now = 1.5
    observe(heartbeat_port, b"heartbeat")
    time_now = 3.0
    assert not alerts

    for _ in range(packet_engine.UDP_RATE_THRESHOLD):
        observe(heartbeat_port, sample)
        observe(9001, b"stable")
    assert not alerts

    observe(heartbeat_port, sample)
    observe(heartbeat_port, sample)
    heartbeat_alert, = alerts
    assert heartbeat_alert["layer4_state"] == {
        "protocol": "UDP",
        "dst_port": heartbeat_port,
        "delta_seq": 0,
        "duplicate_acks": 0,
        "packets_per_second": 51,
        "baseline_pps": 0.67,
        "flood_detected": True,
    }
    assert heartbeat_alert["entropy_metrics"]["high_entropy_payload"] is True
    assert heartbeat_alert["entropy_metrics"]["shannon_entropy"] == 8.0

    observe(9001, b"stable")
    secondary = alerts[-1]
    assert secondary["layer4_state"]["dst_port"] == 9001
    assert "baseline_pps" not in secondary["layer4_state"]
    assert secondary["entropy_metrics"]["high_entropy_payload"] is False
    time_now = 4.0
    observe(heartbeat_port, b"heartbeat")
    assert len(alerts) == 2

    schema_path = Path(__file__).resolve().parents[1] / "schemas/AegisNetAnomalyAlert-v1.json"
    validator = Draft7Validator(json.loads(schema_path.read_text()), format_checker=Draft7Validator.FORMAT_CHECKER)
    for alert in alerts:
        assert alert["detection_engine"] == "UDP_FLOOD_INVARIANT"
        validator.validate(alert)


# ---------------------------------------------------------------------------
# Test 1: Shannon Entropy Calculation
# ---------------------------------------------------------------------------

class TestEntropyCalculation:
    """test_entropy_calculation — roadmap PASS criterion."""
    __test__ = False

    def test_empty_payload_returns_zero(self):
        assert compute_shannon_entropy(b"") == 0.0

    def test_uniform_single_byte_returns_zero(self):
        # A payload of all identical bytes has zero entropy
        assert compute_shannon_entropy(b"\x00" * 100) == 0.0

    def test_two_equally_probable_bytes_returns_one(self):
        payload = bytes([0x00, 0xFF] * 50)
        h = compute_shannon_entropy(payload)
        assert abs(h - 1.0) < 1e-5, f"Expected H≈1.0, got {h}"

    def test_all_256_bytes_returns_eight(self):
        # Perfect uniform distribution over all 256 byte values → H = 8 bits
        payload = bytes(range(256))
        h = compute_shannon_entropy(payload)
        assert abs(h - 8.0) < 1e-5, f"Expected H≈8.0, got {h}"

    def test_entropy_delta_pct_baseline_zero(self):
        # When baseline is 0, delta should be 0 (no division by zero)
        assert compute_entropy_delta_pct(0.0, 5.0) == 0.0

    def test_entropy_delta_pct_increase(self):
        # 50% increase
        delta = compute_entropy_delta_pct(baseline=4.0, current=6.0)
        assert abs(delta - 50.0) < 1e-3, f"Expected 50.0%, got {delta}"

    def test_entropy_delta_pct_decrease(self):
        # 25% decrease
        delta = compute_entropy_delta_pct(baseline=8.0, current=6.0)
        assert abs(delta - (-25.0)) < 1e-3, f"Expected -25.0%, got {delta}"

    def test_entropy_spike_alert_delta_seq_zero(self):
        """ENTROPY_SPIKE alert must record delta_seq == 0 (Bug 1 fix)."""
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw

        fired: list = []
        engine = PacketEngine(alert_callback=lambda a: fired.append(a))

        # Packet 1 establishes baseline entropy (1.0 bit/byte)
        p1 = (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=50000, dport=8080, flags="PA", seq=1000, ack=1)
            / Raw(load=bytes([0x00, 0xFF] * 50))
        )
        engine.process_packet(p1)

        # Packet 2 has uniform random-like distribution over all 256 bytes (8.0 bits/byte)
        # This causes a 700% jump in entropy (>40% threshold)
        p2 = (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=50000, dport=8080, flags="PA", seq=1100, ack=1)
            / Raw(load=bytes(range(256)))
        )
        engine.process_packet(p2)

        assert len(fired) >= 1, "Expected ENTROPY_SPIKE alert to fire"
        alert = fired[-1]
        assert alert["detection_engine"] == "ENTROPY_SPIKE"
        assert alert["layer4_state"]["delta_seq"] == 0, (
            f"Expected delta_seq=0 for ENTROPY_SPIKE, got {alert['layer4_state']['delta_seq']}"
        )


# Alias so pytest collects it under the exact name the roadmap expects
def test_entropy_calculation():
    """Roadmap-named entry point for entropy tests."""
    t = TestEntropyCalculation()
    t.test_empty_payload_returns_zero()
    t.test_uniform_single_byte_returns_zero()
    t.test_two_equally_probable_bytes_returns_one()
    t.test_all_256_bytes_returns_eight()
    t.test_entropy_delta_pct_baseline_zero()
    t.test_entropy_delta_pct_increase()
    t.test_entropy_delta_pct_decrease()
    t.test_entropy_spike_alert_delta_seq_zero()


# ---------------------------------------------------------------------------
# Test 2: ARP Invariant Detection
# ---------------------------------------------------------------------------

class TestArpInvariantDetection:
    """test_arp_invariant_detection — roadmap PASS criterion."""
    __test__ = False

    def test_first_sighting_returns_stable(self):
        delta, expected = detect_arp_anomaly(
            ip="172.28.0.20",
            observed_mac="02:42:ac:1c:00:14",
            arp_table={},
        )
        assert delta == 0
        assert expected == "02:42:ac:1c:00:14"

    def test_same_mac_returns_stable(self):
        table = {"172.28.0.20": "02:42:ac:1c:00:14"}
        delta, expected = detect_arp_anomaly(
            ip="172.28.0.20",
            observed_mac="02:42:ac:1c:00:14",
            arp_table=table,
        )
        assert delta == 0
        assert expected == "02:42:ac:1c:00:14"

    def test_mac_change_returns_anomaly(self):
        """
        Core invariant: attacker MAC 02:42:ac:1c:00:42 claims server IP
        172.28.0.20 which was previously bound to 02:42:ac:1c:00:14.
        Δ_ARP must be 1.
        """
        table = {"172.28.0.20": "02:42:ac:1c:00:14"}
        delta, expected = detect_arp_anomaly(
            ip="172.28.0.20",
            observed_mac="02:42:ac:1c:00:42",   # attacker MAC
            arp_table=table,
        )
        assert delta == 1, f"Expected Δ_ARP=1, got {delta}"
        assert expected == "02:42:ac:1c:00:14", f"Expected server MAC, got {expected}"

    def test_engine_fires_alert_on_arp_spoof(self):
        """
        PacketEngine.process_packet → _handle_arp must call the alert
        callback with a valid AegisNetAnomalyAlert-v1-shaped dict.
        Uses a synthetic Scapy ARP packet built in memory (no raw socket).
        """
        from scapy.layers.l2 import ARP, Ether

        fired: list = []
        engine = PacketEngine(alert_callback=lambda a: fired.append(a))

        # Seed the table with the legitimate server binding
        engine.arp_table["172.28.0.20"] = "02:42:ac:1c:00:14"

        # Craft a gratuitous ARP reply from the attacker
        pkt = (
            Ether(src="02:42:ac:1c:00:42", dst="ff:ff:ff:ff:ff:ff")
            / ARP(
                op=2,
                hwsrc="02:42:ac:1c:00:42",
                psrc="172.28.0.20",
                hwdst="ff:ff:ff:ff:ff:ff",
                pdst="172.28.0.20",
            )
        )
        engine.process_packet(pkt)

        assert len(fired) == 1, "Expected exactly 1 alert"
        alert = fired[0]

        # Validate schema shape
        assert alert["detection_engine"] == "ARP_INVARIANT"
        assert alert["layer2_state"]["delta_arp"] == 1
        assert alert["layer2_state"]["observed_mac"] == "02:42:ac:1c:00:42"
        assert alert["layer2_state"]["expected_mac"] == "02:42:ac:1c:00:14"
        assert alert["layer2_state"]["claimed_ip"] == "172.28.0.20"
        assert alert["layer4_state"]["protocol"] == "ARP"
        assert alert["layer4_state"]["delta_seq"] == 0
        assert alert["layer4_state"]["duplicate_acks"] == 0

    def test_engine_does_not_fire_on_legitimate_arp(self):
        from scapy.layers.l2 import ARP, Ether

        fired: list = []
        engine = PacketEngine(alert_callback=lambda a: fired.append(a))

        # Seed the table
        engine.arp_table["172.28.0.10"] = "02:42:ac:1c:00:0a"

        # Craft a legitimate ARP reply (same MAC)
        pkt = (
            Ether(src="02:42:ac:1c:00:0a", dst="ff:ff:ff:ff:ff:ff")
            / ARP(
                op=2,
                hwsrc="02:42:ac:1c:00:0a",
                psrc="172.28.0.10",
                hwdst="ff:ff:ff:ff:ff:ff",
                pdst="172.28.0.10",
            )
        )
        engine.process_packet(pkt)

        assert len(fired) == 0, "No alert expected for legitimate ARP"


def test_arp_invariant_detection():
    """Roadmap-named entry point for ARP invariant tests."""
    t = TestArpInvariantDetection()
    t.test_first_sighting_returns_stable()
    t.test_same_mac_returns_stable()
    t.test_mac_change_returns_anomaly()
    t.test_engine_fires_alert_on_arp_spoof()
    t.test_engine_does_not_fire_on_legitimate_arp()


# ---------------------------------------------------------------------------
# Test 3: TCP Sequence Drift
# ---------------------------------------------------------------------------

class TestTcpSequenceDrift:
    """test_tcp_sequence_drift — roadmap PASS criterion."""
    __test__ = False

    def test_first_packet_seeds_with_zero_drift(self):
        from src.sensor.packet_engine import _StreamState
        delta, next_seq = _StreamState.compute_delta_seq(
            observed_seq=1000,
            payload=b"hello",
            expected_seq=0,   # 0 = first packet
        )
        assert delta == 0
        assert next_seq == 1005

    def test_expected_seq_in_window_returns_zero_drift(self):
        from src.sensor.packet_engine import _StreamState
        delta, next_seq = _StreamState.compute_delta_seq(
            observed_seq=1005,
            payload=b"world",
            expected_seq=1005,
        )
        assert delta == 0
        assert next_seq == 1010

    def test_large_seq_drift_detected(self):
        """
        A forged packet with seq far from expected must produce Δ_SEQ > threshold.
        """
        from src.sensor.packet_engine import _StreamState
        forged_seq = 1005 + 50_000   # huge jump
        delta, _ = _StreamState.compute_delta_seq(
            observed_seq=forged_seq,
            payload=b"INJECT",
            expected_seq=1005,
        )
        assert delta > SEQ_DRIFT_THRESHOLD, (
            f"Expected Δ_SEQ > {SEQ_DRIFT_THRESHOLD}, got {delta}"
        )

    def test_engine_fires_alert_on_seq_drift(self):
        """
        PacketEngine must emit a TCP_SEQUENCE_DRIFT alert when Δ_SEQ > threshold.
        Uses in-memory Scapy IP/TCP packets (no raw socket required).
        """
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw

        fired: list = []
        engine = PacketEngine(alert_callback=lambda a: fired.append(a))

        # Seed the stream with a first packet so expected_seq is set
        seed_pkt = (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=54321, dport=8080, flags="PA", seq=1000, ack=1)
            / Raw(load=b"GET / HTTP/1.1\r\n\r\n")
        )
        engine.process_packet(seed_pkt)
        assert len(fired) == 0, "No alert expected for first legitimate packet"

        expected_seq = 1000 + len(b"GET / HTTP/1.1\r\n\r\n")

        # Send 3 duplicate ACKs (4 pure ACKs with identical ack value) to satisfy the gate
        for _ in range(4):
            ack_pkt = (
                Ether()
                / IP(src="172.28.0.10", dst="172.28.0.20")
                / TCP(sport=54321, dport=8080, flags="A", seq=expected_seq, ack=1)
            )
            engine.process_packet(ack_pkt)

        # Inject a forged packet with a wildly wrong sequence number
        forged_seq = expected_seq + 80_000
        forged_pkt = (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=54321, dport=8080, flags="PA", seq=forged_seq, ack=1)
            / Raw(load=b"MALICIOUS-INJECTION")
        )
        engine.process_packet(forged_pkt)

        drift_alerts = [a for a in fired if a["detection_engine"] == "TCP_SEQUENCE_DRIFT"]
        assert len(drift_alerts) == 1, f"Expected 1 TCP_SEQUENCE_DRIFT alert, got {len(drift_alerts)}"
        alert = drift_alerts[0]
        assert alert["layer4_state"]["protocol"] == "TCP"
        assert alert["layer4_state"]["delta_seq"] > SEQ_DRIFT_THRESHOLD

    def test_engine_does_not_fire_on_normal_tcp(self):
        """Normal sequential packets must not produce any alert."""
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw

        fired: list = []
        engine = PacketEngine(alert_callback=lambda a: fired.append(a))

        seq = 2000
        for _ in range(5):
            payload = b"X" * 100
            pkt = (
                Ether()
                / IP(src="172.28.0.10", dst="172.28.0.20")
                / TCP(sport=12345, dport=8080, flags="PA", seq=seq, ack=1)
                / Raw(load=payload)
            )
            engine.process_packet(pkt)
            seq += len(payload)

        assert len(fired) == 0, f"No alerts expected for normal traffic, got {len(fired)}"

    def test_canonical_flow_key_symmetric(self):
        """Both directions of the same flow must map to the same key."""
        k1 = canonical_flow_key("172.28.0.10", "172.28.0.20", 54321, 8080)
        k2 = canonical_flow_key("172.28.0.20", "172.28.0.10", 8080, 54321)
        assert k1 == k2, f"Expected same key, got {k1} vs {k2}"


def test_tcp_sequence_drift():
    """Roadmap-named entry point for TCP sequence drift tests."""
    t = TestTcpSequenceDrift()
    t.test_first_packet_seeds_with_zero_drift()
    t.test_expected_seq_in_window_returns_zero_drift()
    t.test_large_seq_drift_detected()
    t.test_engine_fires_alert_on_seq_drift()
    t.test_engine_does_not_fire_on_normal_tcp()
    t.test_canonical_flow_key_symmetric()


def test_seq_drift_same_direction_65k_jump():
    """Two same-direction packets with a 65,000-byte jump plus 3 duplicate ACKs produce exactly one TCP_SEQUENCE_DRIFT."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    fired: list = []
    engine = PacketEngine(alert_callback=lambda a: fired.append(a))

    p1 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=40000, dport=8080, flags="PA", seq=10000, ack=1)
        / Raw(load=b"FIRST")
    )
    engine.process_packet(p1)
    assert len(fired) == 0

    expected_seq = 10000 + len(b"FIRST")

    # Send 3 duplicate ACKs (4 pure ACKs with identical ack value)
    for _ in range(4):
        ack_pkt = (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=40000, dport=8080, flags="A", seq=expected_seq, ack=1)
        )
        engine.process_packet(ack_pkt)

    forged_seq = expected_seq + 65000
    p2 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=40000, dport=8080, flags="PA", seq=forged_seq, ack=1)
        / Raw(load=b"SECOND")
    )
    engine.process_packet(p2)

    drift_alerts = [a for a in fired if a["detection_engine"] == "TCP_SEQUENCE_DRIFT"]
    assert len(drift_alerts) == 1, f"Expected exactly 1 TCP_SEQUENCE_DRIFT alert, got {len(drift_alerts)}"
    alert = drift_alerts[0]
    assert alert["layer4_state"]["protocol"] == "TCP"
    assert alert["layer4_state"]["delta_seq"] == 65000
    assert alert["layer4_state"]["delta_seq"] > SEQ_DRIFT_THRESHOLD


def test_entropy_spike_delta_seq_is_zero():
    """An ENTROPY_SPIKE alert has delta_seq == 0."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    fired: list = []
    engine = PacketEngine(alert_callback=lambda a: fired.append(a))

    p1 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=50000, dport=8080, flags="PA", seq=1000, ack=1)
        / Raw(load=bytes([0x00, 0xFF] * 50))
    )
    engine.process_packet(p1)

    p2 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=50000, dport=8080, flags="PA", seq=1100, ack=1)
        / Raw(load=bytes(range(256)))
    )
    engine.process_packet(p2)

    entropy_alerts = [a for a in fired if a["detection_engine"] == "ENTROPY_SPIKE"]
    assert len(entropy_alerts) >= 1, "Expected ENTROPY_SPIKE alert to fire"
    for alert in entropy_alerts:
        assert alert["layer4_state"]["delta_seq"] == 0, (
            f"Expected delta_seq=0 for ENTROPY_SPIKE, got {alert['layer4_state']['delta_seq']}"
        )


def test_no_drift_without_dupacks():
    """A 65,000-byte jump with no duplicate ACKs produces no TCP_SEQUENCE_DRIFT."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    fired: list = []
    engine = PacketEngine(alert_callback=lambda a: fired.append(a))

    p1 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=40000, dport=8080, flags="PA", seq=10000, ack=1)
        / Raw(load=b"FIRST")
    )
    engine.process_packet(p1)

    expected_seq = 10000 + len(b"FIRST")
    forged_seq = expected_seq + 65000
    p2 = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / TCP(sport=40000, dport=8080, flags="PA", seq=forged_seq, ack=1)
        / Raw(load=b"SECOND")
    )
    engine.process_packet(p2)

    drift_alerts = [a for a in fired if a["detection_engine"] == "TCP_SEQUENCE_DRIFT"]
    assert len(drift_alerts) == 0, (
        f"Expected 0 TCP_SEQUENCE_DRIFT alerts without duplicate ACKs, got {len(drift_alerts)}"
    )

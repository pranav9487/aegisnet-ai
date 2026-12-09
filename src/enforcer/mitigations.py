"""Validate and compile deterministic lab-scoped mitigation policies."""
import ipaddress
import logging
import re
import shlex
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, TypedDict

from src.agents.validator import validate_policy
from src.memory.network_graph import check_gateway_protection, get_default_graph

logger = logging.getLogger(__name__)
LAB = ipaddress.IPv4Network("172.28.0.0/24")
INTERFACE = "eth0"
NO_MAC_TARGET = "00:00:00:00:00:00"
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_REDIRECT_KEY = f"net.ipv4.conf.{INTERFACE}.accept_redirects"


class Mitigation(TypedDict):
    action: str
    params: dict


@dataclass(frozen=True)
class Command:
    role: str
    argv: tuple[str, ...]


def _node(role: str) -> tuple[str, str]:
    candidates = [(ip, data["mac"]) for ip, data in get_default_graph().graph.nodes(data=True)
                  if data.get("role") == role]
    if len(candidates) != 1:
        raise ValueError(f"Expected one lab node with role {role}")
    ip, mac = candidates[0]
    if ipaddress.IPv4Address(ip) not in LAB or not _MAC.fullmatch(mac):
        raise ValueError(f"Invalid lab topology entry for role {role}")
    return ip, mac


def lab_addresses() -> set[str]:
    """Return in-subnet addresses declared by the lab topology."""
    return {ip for ip in get_default_graph().graph if ipaddress.IPv4Address(ip) in LAB}


def blockable_source(*, ip: str | None = None, mac: str | None = None) -> bool:
    """Require a configured, unprotected lab identity before proposing any filter."""
    graph = get_default_graph()
    if ip is not None:
        if not isinstance(ip, str) or ip not in lab_addresses() or not check_gateway_protection(target_ip=ip):
            return False
    if mac is not None:
        if not isinstance(mac, str) or not _MAC.fullmatch(mac) or mac == NO_MAC_TARGET:
            return False
        if not check_gateway_protection(target_mac=mac):
            return False
    if ip is None and mac is None:
        return False
    addresses = lab_addresses()
    return any(
        host in addresses and data["can_block_ip"]
        and (ip is None or host == ip)
        and (mac is None or data["mac"] == mac)
        and check_gateway_protection(target_ip=host, target_mac=data["mac"])
        for host, data in graph.graph.nodes(data=True)
    )


def _parameters(params: dict, *names: str) -> None:
    if not isinstance(params, dict) or set(params) != set(names):
        raise ValueError(f"Expected parameters: {', '.join(names)}")


def _integer(value: object, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in {minimum}–{maximum}")
    return value


def _sysctl(params: dict) -> list[Command]:
    _parameters(params, "key", "value")
    if params["key"] != _REDIRECT_KEY:
        raise ValueError(f"Allowed sysctl key: {_REDIRECT_KEY}")
    value = _integer(params["value"], "value", 0, 1)
    return [Command("CLIENT", ("sysctl", "-w", f"net.ipv4.conf.all.accept_redirects={value}",
                               f"{_REDIRECT_KEY}={value}"))]


def _drop_mac(params: dict) -> list[Command]:
    _parameters(params, "mac")
    mac = params["mac"]
    if not blockable_source(mac=mac):
        raise ValueError("MAC is unknown, invalid, or protected")
    return [Command("SERVER", ("ebtables", "-I", "INPUT", "1", "-i", INTERFACE, "-s", mac, "-j", "DROP"))]


def _limit_unknown_macs(params: dict) -> list[Command]:
    _parameters(params, "rate")
    rate = _integer(params["rate"], "rate", 1, 1000)
    known = sorted({get_default_graph().graph.nodes[ip]["mac"] for ip in lab_addresses()})
    if not known or any(not _MAC.fullmatch(mac) or mac == NO_MAC_TARGET for mac in known):
        raise ValueError("Unknown-source preview requires valid inventory MACs")
    # Only the legacy backend provides both of these matches in the lab image.
    chain = "AEGIS_UNKNOWN_MAC"
    tool = "ebtables-legacy"
    return [
        Command("SERVER", (tool, "-N", chain)),
        Command("SERVER", (tool, "-A", chain, "--limit", f"{rate}/sec", "-j", "RETURN")),
        Command("SERVER", (tool, "-A", chain, "-j", "DROP")),
        Command("SERVER", (tool, "-I", "INPUT", "1", "-i", INTERFACE, "--among-src", "!",
                           ",".join(known), "-j", chain)),
    ]


def _drop_udp_source_port(params: dict) -> list[Command]:
    if set(params) == {"port", "source_mac"}:
        mac = params["source_mac"]
        if not blockable_source(mac=mac):
            raise ValueError("UDP source MAC is unknown, invalid, or protected")
        source = ("-s", mac)
    else:
        _parameters(params, "port", "source_ip")
        ip = params["source_ip"]
        if not blockable_source(ip=ip):
            raise ValueError("UDP source IP is unknown, invalid, or protected")
        source = ("--ip-src", ip)
    port = params["port"]
    if type(port) is not int or port not in (53, 67):
        raise ValueError("UDP source port must be 53 or 67")
    return [Command("CLIENT", ("ebtables", "-I", "INPUT", "1", "-i", INTERFACE, "-p", "IPv4",
                               "--ip-proto", "udp", "--ip-sport", str(port), *source, "-j", "DROP"))]


def _limit_udp(params: dict) -> list[Command]:
    _parameters(params, "port", "rate", "source_ip")
    if type(params["port"]) is not int or params["port"] != 9000:
        raise ValueError("UDP destination port must be 9000")
    rate = _integer(params["rate"], "rate", 1, 1000)
    ip = params["source_ip"]
    if not blockable_source(ip=ip):
        raise ValueError("UDP source IP is unknown, invalid, or protected")
    return [Command("SERVER", ("iptables", "-I", "INPUT", "1", "-i", INTERFACE, "-p", "udp",
                               "-s", ip, "--dport", "9000", "-m", "hashlimit", "--hashlimit-mode", "srcip",
                               "--hashlimit-above", f"{rate}/second", "--hashlimit-burst", str(rate),
                               "--hashlimit-name", "aegis_udp9000", "-j", "DROP"))]


def _static_arp(params: dict) -> list[Command]:
    _parameters(params, "ip_address", "mac_address")
    ip, mac = params["ip_address"], params["mac_address"]
    if not isinstance(ip, str) or ip not in lab_addresses() or get_default_graph().graph.nodes[ip]["mac"] != mac:
        raise ValueError("Static ARP binding must match the lab topology")
    if not isinstance(mac, str) or not _MAC.fullmatch(mac):
        raise ValueError("Invalid ARP binding MAC")
    return [Command("SERVER", ("arp", "-s", ip, mac))]


MITIGATION_TEMPLATES: dict[str, Callable[[dict], list[Command]]] = {
    "SYSCTL_SET": _sysctl,
    "EBTABLES_DROP_SRC_MAC": _drop_mac,
    "EBTABLES_RATE_LIMIT_NEW_MACS": _limit_unknown_macs,
    "EBTABLES_DROP_UDP_SRC_PORT": _drop_udp_source_port,
    "IPTABLES_HASHLIMIT_UDP": _limit_udp,
    "STATIC_ARP_BIND": _static_arp,
}


def _check_local_endpoint(role: str) -> None:
    """Verify the current Linux interface is the intended lab endpoint."""
    import fcntl
    import struct

    expected_ip, expected_mac = _node(role)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        ifreq = struct.pack("256s", INTERFACE.encode())
        actual_ip = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, ifreq)[20:24])  # SIOCGIFADDR
    actual_mac = (Path("/sys/class/net") / INTERFACE / "address").read_text().strip().lower()
    if (actual_ip, actual_mac) != (expected_ip, expected_mac):
        raise ValueError(f"Live mitigation requires the intended {role} lab namespace")


class MitigationEnforcer:
    """Run validated, typed plans. Default to dry run."""

    def __init__(self, *, live_execution: bool = False) -> None:
        if type(live_execution) is not bool:
            raise ValueError("live_execution must be a boolean")
        self.live_execution = live_execution
        self._applied: set[Command] = set()

    def apply(self, policy: dict) -> str:
        validate_policy(policy)
        if "mitigations" not in policy:
            raise ValueError("Expected an extended mitigation policy")
        if (policy["target_attacker_mac"] != NO_MAC_TARGET or policy["static_arp_fixes"]
                or any(policy["mac_isolation"].values()) or policy["ipsec_configuration"]["apply_ipsec"]):
            raise ValueError("Extended policies must keep legacy enforcement fields inactive")

        mitigations = policy["mitigations"]
        commands = [command for item in mitigations
                    for command in MITIGATION_TEMPLATES[item["action"]](item["params"])]
        if not self.live_execution:
            lines = [f"DRY RUN · {command.role} · {shlex.join(command.argv)}" for command in commands]
            if any(item["action"] == "EBTABLES_RATE_LIMIT_NEW_MACS" for item in mitigations):
                lines.append("DRY RUN · This preview caps frames from unlisted MACs. It does not count distinct MACs.")
            output = "\n".join(lines) if lines else "DRY RUN · No mitigations proposed."
            logger.info("%s", output)
            return output

        if policy["alert_ref"].startswith("REPLAY-"):
            raise ValueError("Live execution is disabled for replay incidents")
        if any(item["action"] == "EBTABLES_RATE_LIMIT_NEW_MACS" for item in mitigations):
            raise ValueError("The ebtables unknown-source frame cap is preview only")
        for role in {command.role for command in commands}:
            _check_local_endpoint(role)
        for command in dict.fromkeys(commands):
            if command in self._applied:
                continue
            subprocess.run(list(command.argv), check=True, capture_output=True, text=True, timeout=5)
            self._applied.add(command)
        return "Applied allowlisted lab mitigations" if commands else "No mitigations proposed"

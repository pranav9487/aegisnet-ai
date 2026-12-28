"""Read-only Docker and incident evidence for the React topology."""
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import re
import subprocess
from threading import Lock
import time

from src.memory.network_graph import NetworkGraph
from src.ui.incident_correlation import observed_source
from src.workload import ipsec_evidence, tunnel_health

ALERT_WINDOW_SECONDS = 60
CACHE_SECONDS = 8
BRIDGE = "aegisnet-bridge"
PEERS = ("victim-client", "target-server")
DEFENDER = "blue-ai-defender"
SERVICES = frozenset((*PEERS, DEFENDER, "red-attacker"))
_MAC = r"(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}"
_IPV4_DROP = re.compile(rf"-A INPUT -m mac --mac-source ({_MAC}) -j DROP", re.IGNORECASE)
_FRAME_DROP = re.compile(
    rf"(?:ebtables(?:-nft|-legacy)? -t filter )?(?:-A INPUT )?(?:-i eth0 )?-s ({_MAC}) -j DROP",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DockerTopology:
    checked_at: str
    services: dict[str, tuple[str, str]] | None
    gateway: str
    tunnel: tunnel_health.Sample
    isolation: dict[str, tuple[str, ...]]
    isolation_state: str


def _docker(args: list[str]) -> str:
    try:
        return subprocess.run(["docker", *args], cwd=ipsec_evidence._REPO_ROOT,
                              capture_output=True, text=True, check=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ipsec_evidence.EvidenceError("The Docker check failed. Check that Docker and the lab are available.") from exc


def _service_states(output: str) -> dict[str, tuple[str, str]]:
    rows = {}
    for line in output.splitlines():
        service, state, health = line.split("|")
        if service in SERVICES:
            if service in rows:
                raise ValueError("Expected a single container per lab service")
            rows[service] = (state.lower(), health.lower())
    return rows


def _gateway_status() -> str:
    try:
        output = _docker(["network", "ls", "--filter", f"name={BRIDGE}",
                          "--format", "{{.Name}}|{{.Driver}}"])
    except ipsec_evidence.EvidenceError:
        return "Unknown"
    return "Bridge present" if f"{BRIDGE}|bridge" in output.splitlines() else "Bridge missing"


def _isolation_rules() -> tuple[dict[str, tuple[str, ...]], str]:
    matches: dict[str, list[str]] = {}
    completed = 0
    sources = (
        (["iptables", "-S", "INPUT"], _IPV4_DROP, "IPv4 input"),
        (["ebtables", "-t", "filter", "-L", "INPUT", "--Lx", "--Lmac2"], _FRAME_DROP, "Ethernet input"),
    )
    for args, pattern, scope in sources:
        try:
            output = _docker(["compose", "exec", "-T", DEFENDER, *args])
        except ipsec_evidence.EvidenceError:
            continue
        completed += 1
        for line in output.splitlines():
            if rule := pattern.fullmatch(line.strip()):
                mac = ":".join(part.zfill(2) for part in rule[1].lower().split(":"))
                if scope not in matches.setdefault(mac, []):
                    matches[mac].append(scope)
    return {mac: tuple(scopes) for mac, scopes in matches.items()}, ("Unavailable", "Partial", "Checked")[completed]


def check_docker() -> DockerTopology:
    """Inspect the existing lab without changing container, firewall, or tunnel state."""
    checked = datetime.now(timezone.utc).isoformat()
    try:
        services = _service_states(_docker(["compose", "ps", "--all", "--format",
                                            "{{.Service}}|{{.State}}|{{.Health}}"]))
    except (ipsec_evidence.EvidenceError, ValueError):
        return DockerTopology(checked, None, "Unknown",
                              tunnel_health.Sample("Unverified", "Docker status is unavailable."),
                              {}, "Unavailable")
    gateway = _gateway_status()
    running = {name for name, (state, _) in services.items() if state == "running"}
    rules, isolation_state = _isolation_rules() if DEFENDER in running else ({}, "Unavailable")
    if all(peer in running for peer in PEERS):
        tunnel = tunnel_health.check()
    else:
        tunnel = tunnel_health.Sample("Unverified", "Both Docker peers must be running.")
    return DockerTopology(checked, services, gateway, tunnel, rules, isolation_state)


class DockerTopologyCache:
    """Share one bounded sample among concurrent requests in this Flask process."""
    def __init__(self) -> None:
        self._lock = Lock()
        self._sample: DockerTopology | None = None
        self._expires = 0.0

    def read(self) -> DockerTopology:
        with self._lock:
            if self._sample is None or time.monotonic() >= self._expires:
                self._sample = check_docker()
                self._expires = time.monotonic() + CACHE_SECONDS
            return self._sample


def _container_health(name: str, snapshot: DockerTopology) -> str:
    if snapshot.services is None or name not in SERVICES:
        return "Unknown"
    state, health = snapshot.services.get(name, ("missing", ""))
    if state == "running":
        return {"healthy": "Healthy", "unhealthy": "Unhealthy", "starting": "Starting"}.get(health, "Running")
    return {"created": "Starting", "paused": "Paused", "restarting": "Restarting", "exited": "Offline",
            "dead": "Offline", "missing": "Offline"}.get(state, "Unknown")


def topology_snapshot(topology: NetworkGraph, alerts: Iterable[tuple[str, dict]],
                      docker: DockerTopology, now: float) -> dict:
    matches = {}
    unattributed = set()
    for ref, alert in alerts:
        raw = alert["raw_payload"]
        time_seen = alert.get("timestamp")
        if (raw.get("source") in ("fixture", "simulation") or raw.get("replay")
                or str(raw.get("incident_id", "")).startswith("REPLAY-") or ref.startswith(("REPLAY-", "DEMO-"))
                or type(time_seen) not in (int, float) or not math.isfinite(time_seen)
                or not -2 <= now - time_seen <= ALERT_WINDOW_SECONDS):
            continue
        source = observed_source(alert, topology)
        if source is None:
            unattributed.add(ref)
            continue
        ip, evidence = source
        if ip not in matches or time_seen > matches[ip]["timestamp"]:
            matches[ip] = {"id": ref, "class": alert["attack_class"], "timestamp": time_seen, "evidence": evidence}

    nodes = []
    for ip, node in topology.graph.nodes(data=True):
        name = node["hostname"]
        isolation = docker.isolation.get(node["mac"], ())
        nodes.append({
            "id": ip, "hostname": name, "role": node["role"], "can_block_ip": node["can_block_ip"],
            "health": docker.gateway if node["role"] == "GATEWAY" else _container_health(name, docker),
            "namespace": "Shares target-server networking" if name == DEFENDER else None,
            "alert": matches.get(ip), "isolation": isolation,
        })

    verification = docker.tunnel.verification
    return {
        "checked_at": docker.checked_at, "docker_available": docker.services is not None,
        "isolation_state": docker.isolation_state, "alert_window_seconds": ALERT_WINDOW_SECONDS,
        "unattributed": len(unattributed), "nodes": nodes,
        "edges": [{"src": src, "dst": dst, "label": edge["label"]}
                  for src, dst, edge in topology.graph.edges(data=True)],
        "tunnel": {"status": docker.tunnel.status, "detail": docker.tunnel.detail,
                   "http_status": verification.observation.http_status if verification else None,
                   "latency_ms": verification.observation.latency_ms if verification else None},
    }

"""Predict connectivity on a disposable copy of the lab's directed service graph."""
from dataclasses import dataclass

import networkx as nx

from src.memory.network_graph import EXCLUDED_BLAST_LABELS, NetworkGraph


@dataclass(frozen=True)
class PathImpact:
    name: str
    before: str
    after: str


@dataclass(frozen=True)
class Impact:
    verdict: str
    reason: str
    effects: tuple[str, ...]
    sources: tuple[str, ...]
    protected: tuple[str, ...]
    paths: tuple[PathImpact, ...]
    removed_edges: int


def _role(graph: nx.MultiDiGraph, role: str) -> str:
    matches = [ip for ip, node in graph.nodes(data=True) if node.get("role") == role]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {role} in the topology.")
    return matches[0]


def _source(graph: nx.MultiDiGraph, *, mac: str | None = None, ip: str | None = None) -> str:
    if not mac and not ip:
        raise ValueError("The proposal has no source identity.")
    matches = [addr for addr, node in graph.nodes(data=True)
               if (ip is None or ip == addr) and (mac is None or node.get("mac") == mac.lower())]
    if len(matches) != 1:
        raise ValueError("The source does not uniquely match a lab host.")
    return matches[0]


def _reachable(graph: nx.MultiDiGraph, src: str, dst: str, label: str) -> bool:
    # Parallel service edges must not serve as substitutes for one another.
    service = nx.subgraph_view(graph, filter_edge=lambda u, v, k: graph[u][v][k]["label"] == label)
    return nx.has_path(service, src, dst)


def simulate_impact(topology: NetworkGraph, preview: dict) -> Impact:
    """Consume only a structured dashboard proposal. Never parse dry-run text or apply a policy."""
    graph = topology.graph
    client, server, gateway = (_role(graph, role) for role in ("CLIENT", "SERVER", "GATEWAY"))
    projected = graph.copy()
    projected.remove_edges_from([(u, v, k) for u, v, k, data in graph.edges(keys=True, data=True)
                                 if data["label"] in EXCLUDED_BLAST_LABELS])
    initial_edges = projected.number_of_edges()
    effects = []
    sources = set()
    protected = set()
    review = []
    udp_limited = set()

    def target(**identity: str | None) -> str:
        ip = _source(graph, **identity)
        node = graph.nodes[ip]
        sources.add(ip)
        if not topology.check_gateway_protection(target_ip=ip, target_mac=node["mac"]):
            protected.add(ip)
        return ip

    def isolate(mac: str) -> None:
        ip = target(mac=mac)
        # The defender runs in the server namespace. Its INPUT filter is not a switch-wide eviction.
        keys = projected.get_edge_data(ip, server, default={})
        projected.remove_edges_from([(ip, server, key) for key in keys])
        effects.append(f"Filter frames from {graph.nodes[ip]['hostname']} at server input only.")

    status = preview.get("status")
    if status == "Would isolate source MAC":
        isolate(preview["target_mac"])
        if preview.get("ipsec_proposed"):
            effects.append("IPsec ESP proposed for the client and server. Verify both peers after deployment.")
            review.append("The topology cannot verify IPsec configuration or packet delivery.")
    elif status == "Mitigation planned" and preview.get("mitigations"):
        for item in preview["mitigations"]:
            action, params = item["action"], item["params"]
            if action == "IPTABLES_HASHLIMIT_UDP":
                if params["port"] != 9000:
                    raise ValueError("Only the lab UDP/9000 cap is modeled.")
                ip = target(ip=params["source_ip"])
                effects.append(f"Limit {graph.nodes[ip]['hostname']} → server UDP/{params['port']} "
                               f"above {params['rate']} packets/s. Other sources keep their own allowance.")
                udp_limited.add(ip)
            elif action == "EBTABLES_DROP_UDP_SRC_PORT":
                ip = target(ip=params.get("source_ip"), mac=params.get("source_mac"))
                port = params["port"]
                label = {53: "dns-reply", 67: "dhcp-offer"}[port]
                effects.append(f"Filter UDP source port {port} from {graph.nodes[ip]['hostname']} at client input.")
                matches = [(u, v, k) for u, v, k, data in projected.edges(keys=True, data=True)
                           if u == ip and v == client and data["label"] == label]
                projected.remove_edges_from(matches)
                if not matches:
                    review.append("The filtered reply path is absent from the topology.")
            elif action == "EBTABLES_RATE_LIMIT_NEW_MACS":
                effects.append(f"Cap unlisted source MACs together at {params['rate']} frames/s at server input.")
                review.append("Unlisted sources are outside the inventory. Their device count is unknown.")
            elif action == "SYSCTL_SET" and params == {"key": "net.ipv4.conf.eth0.accept_redirects", "value": 0}:
                effects.append("Disable IPv4 redirect acceptance on the client. No source is isolated.")
                review.append("Route changes and redirect handling are outside this graph.")
            elif action == "EBTABLES_DROP_SRC_MAC":
                isolate(params["mac"])
            elif action == "STATIC_ARP_BIND":
                ip = _source(graph, ip=params["ip_address"], mac=params["mac_address"])
                effects.append(f"Pin the server ARP entry for {graph.nodes[ip]['hostname']}.")
                review.append("ARP cache state is outside this graph.")
            else:
                raise ValueError("This proposal contains an unsupported action.")
    elif status in ("Monitor only", "No mitigation proposed", "No change"):
        effects.append("Keep the baseline topology. No traffic filter proposed.")
    else:
        raise ValueError("No eligible structured defense proposal for this incident.")

    paths = []
    lost = []
    checks = [
        ("HTTP · client → server", client, server, "http-workload"),
        ("Heartbeat · client → server", client, server, "udp-heartbeat"),
        ("Client → gateway", client, gateway, "gateway"),
    ]
    for ip, node in graph.nodes(data=True):
        if node.get("role") == "UNTRUSTED":
            checks.append((f"{node['hostname']} → server", ip, server, "attack-path"))
    for name, src, dst, label in checks:
        before = _reachable(graph, src, dst, label)
        after = _reachable(projected, src, dst, label)
        result = "Not modeled"
        if before:
            result = "Available" if after else "Filtered"
            if after and label == "udp-heartbeat" and src in udp_limited:
                result = "Rate limited"
            if not after and src == client:
                lost.append(name)
        elif label in {"http-workload", "udp-heartbeat"}:
            review.append(f"{name} has no baseline path.")
        if label == "attack-path" and after and src in udp_limited:
            result = "UDP/9000 limited"
        paths.append(PathImpact(name, "Available" if before else "Not modeled", result))

    if protected or lost:
        verdict = "Blocked"
        reason = "Protected source targeted." if protected else "A client service path would be lost."
        if lost:
            reason += " Lost paths: " + ", ".join(lost) + "."
    elif review:
        verdict, reason = "Review", " ".join(dict.fromkeys(review))
    else:
        verdict, reason = "Low impact", "No modeled client service path is lost."

    def names(ips: set[str]) -> tuple[str, ...]:
        return tuple(sorted(graph.nodes[ip]["hostname"] for ip in ips))

    return Impact(verdict, reason, tuple(effects), names(sources), names(protected), tuple(paths),
                  initial_edges - projected.number_of_edges())

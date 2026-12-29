"""Restore the AegisNet viva ESP transport link and verify an HTTP request."""

import argparse
import fcntl
import re
import secrets
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from ipaddress import ip_address, ip_network

from src.workload import ipsec_evidence as evidence

CLIENT = "victim-client"
SERVER = "target-server"
PEERS = (CLIENT, SERVER)
REQID = 52808
PORT = "8080"
PRIORITY = "25000"
LOCK_PATH = evidence._REPO_ROOT / "logs" / "viva-ipsec.lock"
POLICY_LIST = ["ip", "-4", "xfrm", "policy", "list", "nosock"]


@dataclass(frozen=True)
class Flow:
    source: str
    destination: str
    server_port_field: str
    spi: int
    source_peer: str | None = None

    def direction(self, peer: str) -> str:
        source_peer = self.source_peer or (CLIENT if self.source == evidence.CLIENT_IP else SERVER)
        return "out" if peer == source_peer else "in"

    def endpoints(self, prefix: str = "") -> str:
        return f"src {self.source}{prefix} dst {self.destination}{prefix}"

    def esp(self) -> str:
        return f"proto esp spi {self.spi:#010x}"

    def selector(self, prefix: str = "") -> str:
        return f"{self.endpoints(prefix)} proto tcp {self.server_port_field} {PORT}"

    def policy(self, peer: str) -> str:
        return f"{self.selector()} dir {self.direction(peer)}"

    def matches_state(self, association: evidence.Association) -> bool:
        return (
            association.source == self.source
            and association.destination == self.destination
            and association.spi == self.spi
            and association.reqid == REQID
            and association.mode == "transport"
        )

    def owns_policy(self, peer: str, lines: list[str]) -> bool:
        expected = [
            self.selector("/32"),
            f"dir {self.direction(peer)} priority {PRIORITY} ptype main",
            f"tmpl {self.endpoints()}",
            f"{self.esp()} reqid {REQID} mode transport",
        ]
        return lines == expected or lines == [*expected[:-1], expected[-1] + " level required"]


FLOWS = (
    Flow(evidence.CLIENT_IP, evidence.SERVER_IP, "dport", 0x0AE68081),
    Flow(evidence.SERVER_IP, evidence.CLIENT_IP, "sport", 0x0AE68082),
)
ALL_FLOWS = frozenset(FLOWS)


@dataclass(frozen=True)
class PeerEntries:
    states: frozenset[Flow]
    policies: frozenset[Flow]

    @property
    def complete(self) -> bool:
        return self.states == self.policies == ALL_FLOWS


def _overlaps_http(flow: Flow, peer: str, lines: list[str]) -> bool:
    """Check whether an existing policy can select the demo's HTTP flow."""
    if not any(line.split()[:2] == ["dir", flow.direction(peer)] for line in lines):
        return False
    tokens = lines[0].split()
    fields = dict(zip(tokens[::2], tokens[1::2]))
    if not tokens or tokens[0] != "src" or "dst" not in fields:
        raise evidence.EvidenceError(f"Could not interpret an existing {peer} XFRM policy.")
    return (
        ip_address(flow.source) in ip_network(fields["src"], strict=False)
        and ip_address(flow.destination) in ip_network(fields["dst"], strict=False)
        and fields.get("proto", "tcp") in {"tcp", "6", "all", "0"}
        and fields.get(flow.server_port_field, PORT) == PORT
    )


def _inspect_peer(peer: str, *, flows: tuple[Flow, ...] = FLOWS,
                  execute: Callable[[str, list[str]], str] | None = None) -> PeerEntries:
    execute = execute or evidence._docker_exec
    raw = execute(peer, evidence._STATE_CMD)
    states = set()
    endpoints = flows[0].source, flows[0].destination
    for association in evidence.parse_esp_counters(raw, endpoints=endpoints):
        flow = next((item for item in flows if item.matches_state(association)), None)
        if flow is None or flow in states:
            raise evidence.EvidenceError(f"{peer} has other ESP state for the viva peers. Existing IPsec was preserved.")
        states.add(flow)

    raw = execute(peer, POLICY_LIST)
    policies = set()
    for block in re.split(r"(?=^src )", raw, flags=re.MULTILINE):
        lines = [" ".join(line.split()) for line in block.splitlines() if line.strip()]
        if not lines:
            continue
        if not block.startswith("src "):
            raise evidence.EvidenceError(f"Could not interpret the {peer} XFRM policy list.")
        for flow in flows:
            if flow.owns_policy(peer, lines) and flow not in policies:
                policies.add(flow)
            elif _overlaps_http(flow, peer, lines):
                raise evidence.EvidenceError(f"{peer} has an overlapping XFRM policy. Existing IPsec was preserved.")
    return PeerEntries(frozenset(states), frozenset(policies))


def _batch(peer: str, lines: list[str], *, force: bool) -> None:
    if lines:
        options = ["-force"] if force else []
        evidence._docker_exec(peer, ["ip", *options, "-batch", "-"], stdin="\n".join(lines) + "\n")


def _apply_batches(commands: dict[str, list[str]], *, force: bool = False) -> None:
    with ThreadPoolExecutor(max_workers=len(PEERS)) as workers:
        jobs = [workers.submit(_batch, peer, lines, force=force) for peer, lines in commands.items()]
        for job in jobs:
            job.result()


def _remove_entries(snapshot: dict[str, PeerEntries], *, flows: tuple[Flow, ...] = FLOWS,
                    apply_batches: Callable[[dict[str, list[str]]], None] | None = None) -> None:
    apply = apply_batches or partial(_apply_batches, force=True)
    # Remove selectors before deleting their associations so HTTP can recover promptly.
    apply({
        peer: [f"xfrm policy delete {flow.policy(peer)}" for flow in flows if flow in entries.policies]
        for peer, entries in snapshot.items()
    })
    apply({
        peer: [f"xfrm state delete {flow.endpoints()} {flow.esp()}" for flow in flows if flow in entries.states]
        for peer, entries in snapshot.items()
    })


def _install() -> None:
    install_transport(FLOWS, _apply_batches)


def install_transport(flows: tuple[Flow, ...], apply_batches: Callable[[dict[str, list[str]]], None]) -> None:
    """Install managed ESP transport entries using the caller's lab-scoped executor."""
    # One key and salt per direction. Send them through stdin and keep them out of files and output.
    keys = {flow: secrets.token_hex(36) for flow in flows}
    apply_batches({
        peer: [
            f"xfrm state add {flow.endpoints()} {flow.esp()} mode transport reqid {REQID} "
            f"aead rfc4106(gcm(aes)) 0x{keys[flow]} 128"
            for flow in flows
        ]
        for peer in PEERS
    })
    apply_batches({
        peer: [
            f"xfrm policy add {flow.policy(peer)} priority {PRIORITY} tmpl {flow.endpoints()} "
            f"{flow.esp()} reqid {REQID} mode transport level required"
            for flow in flows
        ]
        for peer in PEERS
    })


@dataclass(frozen=True)
class Verification:
    observation: evidence.Observation
    increments: tuple[evidence.Counters, ...]


def _verify() -> Verification:
    result = evidence.collect_evidence()
    if result.http_status != 200:
        raise evidence.EvidenceError(f"Expected HTTP 200 from the protected workload, got HTTP {result.http_status}.")
    increments = []
    for flow in FLOWS:
        matches = [association for association in result.before if flow.matches_state(association)]
        if len(matches) != 1 or matches[0] not in result.after:
            raise evidence.EvidenceError(f"ESP association {flow.spi:#010x} changed or was missing during the check.")
        association = matches[0]
        delta = result.after[association].increase_from(result.before[association])
        if delta is None or delta.packets <= 0 or delta.bytes <= 0:
            raise evidence.EvidenceError(f"ESP counters did not rise on {flow.source} → {flow.destination}.")
        increments.append(delta)
    return Verification(result, tuple(increments))


def _prepare_and_verify() -> tuple[bool, Verification]:
    snapshots = {peer: _inspect_peer(peer) for peer in PEERS}
    if all(entries.complete for entries in snapshots.values()):
        return False, _verify()

    try:
        _remove_entries(snapshots)
        _install()
        if not all(_inspect_peer(peer).complete for peer in PEERS):
            raise evidence.EvidenceError("Both Docker peers must have the two viva SAs and policies.")
        return True, _verify()
    except (evidence.EvidenceError, OSError, ValueError, KeyboardInterrupt) as exc:
        errors = []
        remaining = {}
        for peer in PEERS:
            try:
                remaining[peer] = _inspect_peer(peer)
            except (evidence.EvidenceError, OSError, ValueError):
                errors.append(peer)
        try:
            _remove_entries(remaining)
        except (evidence.EvidenceError, OSError, ValueError):
            errors.append("managed XFRM entries")
        if errors:
            raise evidence.EvidenceError(f"Setup failed. {exc or type(exc).__name__}. Cleanup incomplete for {', '.join(errors)}.") from None
        raise evidence.EvidenceError(f"Setup failed. {exc or type(exc).__name__}. Removed the managed viva entries.") from None


@contextmanager
def setup_lock() -> Iterator[None]:
    """Serialize CLI setup, dashboard checks and repairs across local sessions."""
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise evidence.EvidenceError("Another viva IPsec check or setup is running.") from None
        yield


def main() -> int:
    """Reapply and verify the viva IPsec setup from the repository root."""
    try:
        with setup_lock():
            applied, result = _prepare_and_verify()
    except (evidence.EvidenceError, OSError, ValueError) as exc:
        print(f"Viva IPsec check failed. {exc}", file=sys.stderr)
        return 1

    print("Applied viva IPsec on both Docker peers." if applied else "Viva IPsec is already configured.")
    print(f"HTTP {result.observation.http_status} · {result.observation.latency_ms:.2f} ms")
    for flow, delta in zip(FLOWS, result.increments, strict=True):
        print(f"{flow.source} → {flow.destination}: +{delta.packets} ESP packets, +{delta.bytes} ESP bytes")
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())

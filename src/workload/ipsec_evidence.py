"""Read-only ESP association counters around one benign Docker lab request."""

import math
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_IP = "172.28.0.10"
SERVER_IP = "172.28.0.20"
REQUEST_URL = f"http://{SERVER_IP}:8080/"
_STATE_CMD = ["ip", "-4", "-s", "xfrm", "state", "list", "proto", "esp", "nokeys"]
_REQUEST_CMD = [
    "curl", "--disable", "--noproxy", "*", "--interface", CLIENT_IP,
    "--silent", "--show-error", "--max-time", "3", "--output", "/dev/null",
    "--write-out", "%{http_code} %{local_ip} %{remote_ip} %{time_total}", REQUEST_URL,
]

_ENDPOINTS = re.compile(r"^src ([\d.]+) dst ([\d.]+)\s*$")
_ESP = re.compile(
    r"^[ \t]+proto esp spi (0x[0-9a-f]+)(?:\(\d+\))? reqid (\d+)(?:\(0x[0-9a-f]+\))? mode (\w+)",
    re.MULTILINE | re.IGNORECASE,
)
_LIFETIME = re.compile(
    r"^[ \t]+lifetime current:[ \t]*\n[ \t]+(\d+)\(bytes\),[ \t]+(\d+)\(packets\)"
    r"[ \t]*\n[ \t]+add (.+?) use ",
    re.MULTILINE,
)


class EvidenceError(RuntimeError):
    """An observation could not be completed or interpreted."""


@dataclass(frozen=True, order=True)
class Association:
    source: str
    destination: str
    spi: int
    reqid: int
    mode: str
    installed_at: str


@dataclass(frozen=True)
class Counters:
    bytes: int
    packets: int

    def increase_from(self, before: "Counters") -> "Counters | None":
        if self.bytes < before.bytes or self.packets < before.packets:
            return None
        return Counters(self.bytes - before.bytes, self.packets - before.packets)


@dataclass(frozen=True)
class Observation:
    http_status: int
    latency_ms: float
    observed_at: datetime
    before: dict[Association, Counters]
    after: dict[Association, Counters]


def parse_esp_counters(output: str, *, endpoints: tuple[str, str] = (CLIENT_IP, SERVER_IP)) -> dict[Association, Counters]:
    """Allowlist lab endpoint identities and numeric counters from Linux XFRM output."""
    counters = {}
    for block in re.split(r"(?=^src )", output, flags=re.MULTILINE):
        header = block.partition("\n")[0]
        addresses = _ENDPOINTS.fullmatch(header)
        if not addresses or set(addresses.groups()) != set(endpoints):
            continue
        proto = _ESP.search(block)
        if not proto:
            if re.search(r"^[ \t]+proto esp\b", block, re.MULTILINE):
                raise EvidenceError("An ESP association was present, but its identity could not be read.")
            continue
        lifetime = _LIFETIME.search(block)
        if not lifetime:
            raise EvidenceError("A lab ESP association was present, but its lifetime counters were unavailable.")
        spi, reqid, mode = proto.groups()
        byte_count, packets, installed_at = lifetime.groups()
        association = Association(*addresses.groups(), int(spi, 16), int(reqid), mode, installed_at)
        if association in counters:
            raise EvidenceError("Multiple ESP associations had the same counter identity.")
        counters[association] = Counters(int(byte_count), int(packets))
    if output.strip() and not re.search(r"^src ", output, re.MULTILINE):
        raise EvidenceError("Unexpected XFRM output; the association counters could not be read.")
    return counters


def _docker_exec(service: str, command: list[str], *, stdin: str | None = None) -> str:
    try:
        return subprocess.run(
            ["docker", "compose", "exec", "-T", "-e", "LC_ALL=C", service, *command],
            cwd=_REPO_ROOT, input=stdin, capture_output=True, text=True, check=True, timeout=8,
        ).stdout
    except FileNotFoundError as exc:
        raise EvidenceError("Docker Compose is unavailable in this environment.") from exc
    except subprocess.TimeoutExpired as exc:
        raise EvidenceError(f"The {service} check timed out.") from exc
    except subprocess.CalledProcessError as exc:
        raise EvidenceError(
            f"The {service} check failed (exit {exc.returncode}). Check that the lab services are running."
        ) from exc


def collect_evidence() -> Observation:
    """Compare target-side ESP counters around a direct HTTP GET from the lab client."""
    before = parse_esp_counters(_docker_exec("target-server", _STATE_CMD))
    response = _docker_exec("victim-client", _REQUEST_CMD)
    observed_at = datetime.now(timezone.utc)
    try:
        status, source, destination, seconds = response.split()
        code = int(status)
        latency_ms = float(seconds) * 1000
        if (source, destination) != (CLIENT_IP, SERVER_IP) or not 100 <= code <= 599:
            raise ValueError("Request endpoints or status did not match")
        if not math.isfinite(latency_ms) or latency_ms < 0:
            raise ValueError("Request time was invalid")
    except ValueError as exc:
        raise EvidenceError("The client did not report a valid HTTP response from the lab server.") from exc
    after = parse_esp_counters(_docker_exec("target-server", _STATE_CMD))
    return Observation(code, latency_ms, observed_at, before, after)


def record_dashboard_observation(path: Path, observation: Observation) -> None:
    """Save a completed dashboard probe without exporting individual associations."""
    from src.events import emit_event

    advancing = set()
    for association, before in observation.before.items():
        after = observation.after.get(association)
        delta = after.increase_from(before) if after else None
        if delta and delta.bytes > 0 and delta.packets > 0:
            advancing.add((association.source, association.destination))
    emit_event("ipsec_evidence", "dashboard", {
        "http_status": observation.http_status, "latency_ms": observation.latency_ms,
        "esp_directions": len(advancing),
    }, target_path=path)

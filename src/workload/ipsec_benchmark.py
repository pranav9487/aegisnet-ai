"""Measure benign HTTP round-trip time with and without IPsec in a disposable Docker lab."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import secrets
from statistics import median
import subprocess
import sys
from tempfile import NamedTemporaryFile
from time import sleep
from typing import Iterator

from jsonschema import Draft202012Validator, ValidationError

from src.workload import ipsec_evidence as evidence, viva_ipsec as viva

ROOT = Path(__file__).resolve().parents[2]
REPORT_PATH = ROOT / "logs/ipsec-benchmark.json"
COMPOSE_FILE = ROOT / "docker/ipsec-benchmark.compose.yml"
CLIENT_IP = "172.29.82.10"
SERVER_IP = "172.29.82.20"
SAMPLE_MIN = 20
SAMPLE_MAX = 200
WARMUP = 3
FLOWS = (
    viva.Flow(CLIENT_IP, SERVER_IP, "dport", viva.FLOWS[0].spi, viva.CLIENT),
    viva.Flow(SERVER_IP, CLIENT_IP, "sport", viva.FLOWS[1].spi, viva.SERVER),
)
DIRECTIONS = ("client_to_server", "server_to_client")
REQUEST = [
    "curl", "--disable", "--noproxy", "*", "--interface", CLIENT_IP,
    "--silent", "--header", "Connection: close", "--output", "/dev/null",
    "--write-out", "%{http_code} %{time_total}", f"http://{SERVER_IP}:{viva.PORT}/",
]


class BenchmarkError(RuntimeError):
    """A comparison could not be measured or verified."""


class BenchmarkLab:
    def __init__(self) -> None:
        self.project = f"aegis-ipsec-bench-{secrets.token_hex(6)}"
        self.command = ["docker", "compose", "--env-file", "/dev/null", "-f", str(COMPOSE_FILE), "-p", self.project]

    def _run(self, args: list[str], *, timeout: int, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run([*self.command, *args], cwd=ROOT, input=stdin, capture_output=True,
                                  text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise BenchmarkError("Docker Compose is unavailable.") from exc
        except subprocess.TimeoutExpired as exc:
            raise BenchmarkError(f"Docker timed out in benchmark project {self.project}.") from exc

    def lifecycle(self, args: list[str], *, timeout: int) -> None:
        result = self._run(args, timeout=timeout)
        if result.returncode:
            # These commands manage containers. XFRM command output may include keys and stays private.
            detail = result.stderr.strip().splitlines()
            raise BenchmarkError(f"Compose {args[0]} failed for {self.project}: "
                                 f"{detail[-1] if detail else f'exit {result.returncode}'}")

    def execute(self, peer: str, args: list[str], *, stdin: str | None = None) -> str:
        result = self._run(["exec", "-T", "-e", "LC_ALL=C", peer, *args], timeout=10, stdin=stdin)
        if result.returncode:
            raise BenchmarkError(f"A benchmark configuration check failed in {peer} (exit {result.returncode}).")
        return result.stdout

    def request(self, *, timeout_seconds: float = 3) -> float | None:
        result = self._run(["exec", "-T", viva.CLIENT, *REQUEST, "--max-time", str(timeout_seconds)], timeout=10)
        # curl writes status 000 for connection failures. Missing output is a runner error, not a sample.
        try:
            status, duration = result.stdout.split()
            elapsed = float(duration) * 1000
            if not math.isfinite(elapsed) or elapsed < 0 or not status.isascii() or len(status) != 3 or not status.isdigit():
                raise ValueError
            if int(status) != 0 and not 100 <= int(status) <= 599:
                raise ValueError
        except ValueError as exc:
            raise BenchmarkError("The benchmark client did not return a valid HTTP timing.") from exc
        return elapsed if status == "200" and result.returncode == 0 else None

    def _apply(self, commands: dict[str, list[str]]) -> None:
        for peer, lines in commands.items():
            if not lines:
                continue
            self.execute(peer, ["ip", "-batch", "-"], stdin="\n".join(lines) + "\n")

    def enable(self) -> None:
        viva.install_transport(FLOWS, self._apply)
        expected = frozenset(FLOWS)
        for peer in viva.PEERS:
            entries = viva._inspect_peer(peer, flows=FLOWS, execute=self.execute)
            if entries.states != expected or entries.policies != expected:
                raise BenchmarkError(f"Managed ESP setup could not be verified in {peer}.")

    def disable(self) -> None:
        self._apply({peer: [f"xfrm policy delete {flow.policy(peer)}" for flow in FLOWS] for peer in viva.PEERS})
        self._apply({
            peer: [f"xfrm state delete {flow.endpoints()} {flow.esp()}" for flow in FLOWS]
            for peer in viva.PEERS
        })
        self.assert_off()

    def assert_off(self) -> None:
        for peer in viva.PEERS:
            if self.execute(peer, evidence._STATE_CMD).strip() or self.execute(peer, viva.POLICY_LIST).strip():
                raise BenchmarkError(f"Expected empty ESP state and policy lists in {peer}.")

    def counters(self) -> dict[evidence.Association, evidence.Counters]:
        return evidence.parse_esp_counters(self.execute(viva.SERVER, evidence._STATE_CMD),
                                           endpoints=(CLIENT_IP, SERVER_IP))


@contextmanager
def disposable_lab() -> Iterator[BenchmarkLab]:
    lab = BenchmarkLab()
    try:
        lab.lifecycle(["up", "-d", "--build"], timeout=600)
        for _ in range(15):
            if lab.request() is not None:
                break
            sleep(1)
        else:
            raise BenchmarkError("The disposable server did not return HTTP 200.")
        yield lab
    finally:
        lab.lifecycle(["down", "--timeout", "3"], timeout=45)


def measure(lab: BenchmarkLab, samples: int) -> dict:
    if samples < SAMPLE_MIN or samples > SAMPLE_MAX or samples % 2:
        raise ValueError(f"Choose an even sample count from {SAMPLE_MIN} to {SAMPLE_MAX} per mode.")
    groups = {"off": [], "on": []}
    totals = {name: {"packets": 0, "bytes": 0} for name in DIRECTIONS}
    lab.assert_off()
    for index, mode in enumerate(("off", "on", "on", "off")):
        if index == 1:
            lab.enable()
        elif index == 3:
            lab.disable()
        for _ in range(WARMUP):
            lab.request()
        before = lab.counters() if mode == "on" else None
        groups[mode].extend(lab.request() for _ in range(samples // 2))
        if before is not None:
            after = lab.counters()
            for direction, flow in zip(DIRECTIONS, FLOWS):
                delta = esp_increase(flow, before, after)
                if delta is None:
                    raise BenchmarkError(f"Measured IPsec-on requests did not verify ESP traffic in {direction}.")
                totals[direction]["packets"] += delta.packets
                totals[direction]["bytes"] += delta.bytes
        else:
            lab.assert_off()

    return {"schema_version": 1, "completed_at": datetime.now(timezone.utc).isoformat(),
            "samples_per_mode": samples, "off_ms": groups["off"], "on_ms": groups["on"], "esp": totals}


def esp_increase(flow: viva.Flow, before: dict[evidence.Association, evidence.Counters],
                 after: dict[evidence.Association, evidence.Counters]) -> evidence.Counters | None:
    """Return positive packet and byte growth for an unchanged managed association."""
    matches = [association for association in before if flow.matches_state(association)]
    if len(matches) != 1 or matches[0] not in after:
        return None
    delta = after[matches[0]].increase_from(before[matches[0]])
    return delta if delta and delta.packets > 0 and delta.bytes > 0 else None


def summarize(samples: list[float | None]) -> tuple[int, int, float, float | None, float | None]:
    successful = sorted(value for value in samples if value is not None)
    count = len(successful)
    return (len(samples), count, 100 * count / len(samples),
            median(successful) if count else None,
            successful[math.ceil(.95 * count) - 1] if count else None)


def validate_report(report: dict) -> None:
    schema = json.loads((ROOT / "schemas/IPsecBenchmark-v1.json").read_text(encoding="utf-8"))
    try:
        Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)
    except ValidationError as exc:
        raise ValueError("Unrecognized IPsec benchmark report.") from exc
    for mode in ("off_ms", "on_ms"):
        if len(report[mode]) != report["samples_per_mode"] or any(
            value is not None and not math.isfinite(value) for value in report[mode]
        ):
            raise ValueError("IPsec benchmark sample data does not match its declared size.")


def write_report(path: Path, report: dict) -> None:
    validate_report(report)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        pending = Path(handle.name)
        try:
            json.dump(report, handle, allow_nan=False)
            handle.write("\n")
            handle.close()
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=40, help="Even number of measured requests per mode (20-200)")
    parser.add_argument("--report", type=Path, default=REPORT_PATH, help="Where to save the verified JSON report")
    args = parser.parse_args()
    if args.samples < SAMPLE_MIN or args.samples > SAMPLE_MAX or args.samples % 2:
        parser.error("Choose an even sample count from 20 to 200 per mode.")
    try:
        with disposable_lab() as lab:
            report = measure(lab, args.samples)
        write_report(args.report, report)
    except (BenchmarkError, evidence.EvidenceError, OSError, ValueError) as exc:
        print(f"IPsec benchmark failed: {exc}", file=sys.stderr)
        return 1
    for label, key in (("IPsec off", "off_ms"), ("IPsec on", "on_ms")):
        attempts, successful, rate, p50, p95 = summarize(report[key])
        latency = f"median {p50:.3f} ms, p95 {p95:.3f} ms" if p50 is not None else "no successful latency samples"
        print(f"{label}: {successful}/{attempts} HTTP 200 ({rate:.1f}%), {latency}")
    for direction, counts in report["esp"].items():
        print(f"Measured ESP {direction}: +{counts['packets']} packets, +{counts['bytes']} bytes")
    print(f"Report saved to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

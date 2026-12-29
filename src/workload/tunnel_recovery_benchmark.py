"""Measure verified IPsec service recovery after restarting a disposable Docker peer."""
import argparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from time import perf_counter, sleep
from typing import TypedDict

from jsonschema import Draft202012Validator, ValidationError

from src.workload import ipsec_evidence as evidence, viva_ipsec as viva
from src.workload.ipsec_benchmark import (
    DIRECTIONS, FLOWS, ROOT, BenchmarkError, BenchmarkLab, disposable_lab, esp_increase,
)

REPORT_PATH = ROOT / "logs/tunnel-recovery-benchmark.json"
MAX_TRIALS = 20
PROBE_TIMEOUT = 0.4
POLL_GAP = 0.1
VERIFY_ATTEMPTS = 5


class CounterIncrease(TypedDict):
    packets: int
    bytes: int


class Trial(TypedDict):
    restart_ms: float
    recovery_ms: float | None
    restart_to_verified_ms: float | None
    downtime_ms: float | None
    failed_probes: int
    reapplied: bool
    esp: dict[str, CounterIncrease] | None


class Report(TypedDict):
    schema_version: int
    completed_at: str
    peer: str
    requested_trials: int
    trials: list[Trial]


def _confirm_protected_http(lab: BenchmarkLab) -> dict[str, CounterIncrease] | None:
    before = lab.counters()
    if lab.request(timeout_seconds=PROBE_TIMEOUT) is None:
        return None
    after = lab.counters()
    increments: dict[str, CounterIncrease] = {}
    for direction, flow in zip(DIRECTIONS, FLOWS, strict=True):
        delta = esp_increase(flow, before, after)
        if delta is None:
            return None
        increments[direction] = {"packets": delta.packets, "bytes": delta.bytes}
    return increments


def _restart_and_sample(lab: BenchmarkLab) -> tuple[float, float, float | None, int]:
    def restart() -> float:
        lab.lifecycle(["restart", "--timeout", "1", viva.SERVER], timeout=45)
        return perf_counter()

    first_failed = None
    failed_probes = 0
    with ThreadPoolExecutor(max_workers=1) as worker:
        started = perf_counter()
        command = worker.submit(restart)
        while True:
            try:
                finished = command.result(timeout=POLL_GAP)
                break
            except FutureTimeout:
                probe_started = perf_counter()
                if lab.request(timeout_seconds=PROBE_TIMEOUT) is None:
                    failed_probes += 1
                    if first_failed is None:
                        first_failed = probe_started
    return started, finished, first_failed, failed_probes


def _restore_managed_ipsec(lab: BenchmarkLab) -> bool:
    snapshot = {peer: viva._inspect_peer(peer, flows=FLOWS, execute=lab.execute) for peer in viva.PEERS}
    expected = frozenset(FLOWS)
    if all(entries.states == entries.policies == expected for entries in snapshot.values()):
        return False
    viva._remove_entries(snapshot, flows=FLOWS, apply_batches=lab._apply)
    lab.enable()
    return True


def measure_trial(lab: BenchmarkLab) -> Trial:
    """Measure recovery of the established lab flow around one target-server restart."""
    if _confirm_protected_http(lab) is None:
        raise BenchmarkError("The baseline needs HTTP 200 and rising ESP counters in both directions.")
    started, restarted, first_failed, failed_probes = _restart_and_sample(lab)
    reapplied = _restore_managed_ipsec(lab)
    for attempt in range(VERIFY_ATTEMPTS):
        if attempt:
            sleep(POLL_GAP)
        esp = _confirm_protected_http(lab)
        if esp is not None:
            verified = perf_counter()
            return {"restart_ms": (restarted - started) * 1000, "recovery_ms": (verified - restarted) * 1000,
                    "restart_to_verified_ms": (verified - started) * 1000,
                    "downtime_ms": (verified - first_failed) * 1000 if first_failed is not None else None,
                    "failed_probes": failed_probes, "reapplied": reapplied, "esp": esp}
    return {"restart_ms": (restarted - started) * 1000, "recovery_ms": None, "restart_to_verified_ms": None,
            "downtime_ms": None, "failed_probes": failed_probes, "reapplied": reapplied, "esp": None}


def validate_report(report: Report) -> None:
    schema = json.loads((ROOT / "schemas/TunnelRecoveryBenchmark-v1.json").read_text(encoding="utf-8"))
    try:
        Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)
    except ValidationError as exc:
        raise ValueError("Invalid tunnel recovery benchmark report.") from exc
    trials = report["trials"]
    if len(trials) > report["requested_trials"] or any(row["esp"] is None for row in trials[:-1]):
        raise ValueError("Trial counts or recovery outcomes do not match the benchmark run.")
    if len(trials) < report["requested_trials"] and trials[-1]["esp"] is not None:
        raise ValueError("A partial benchmark run must end with an unconfirmed recovery.")
    for row in trials:
        restart, recovery, total, downtime = (
            row[key] for key in ("restart_ms", "recovery_ms", "restart_to_verified_ms", "downtime_ms")
        )
        if any(value is not None and not math.isfinite(value) for value in (restart, recovery, total, downtime)):
            raise ValueError("Tunnel recovery timings must be finite.")
        if row["esp"] is None:
            if any(value is not None for value in (recovery, total, downtime)):
                raise ValueError("Unconfirmed recovery has no verified durations.")
            continue
        if recovery is None or total is None or not math.isclose(total, restart + recovery, abs_tol=0.001):
            raise ValueError("Verified recovery must include matching restart and recovery timings.")
        if (downtime is not None) != (row["failed_probes"] > 0) or (downtime is not None and downtime > total):
            raise ValueError("Observed downtime must start at a failed probe during the restart.")


def write_report(path: Path, report: Report) -> None:
    """Publish only a complete, validated JSON document."""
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
    parser.add_argument("--trials", type=int, default=5, help="Number of controlled Docker restarts (1–20)")
    parser.add_argument("--report", type=Path, default=REPORT_PATH)
    args = parser.parse_args()
    if not 1 <= args.trials <= MAX_TRIALS:
        parser.error(f"Choose between 1 and {MAX_TRIALS} trials.")
    trials = []
    try:
        with disposable_lab() as lab:
            lab.enable()
            for _ in range(args.trials):
                trial = measure_trial(lab)
                trials.append(trial)
                if trial["esp"] is None:
                    break  # An unconfirmed tunnel cannot serve as the next trial's baseline.
        report: Report = {"schema_version": 1, "completed_at": datetime.now(timezone.utc).isoformat(),
                          "peer": viva.SERVER, "requested_trials": args.trials, "trials": trials}
        write_report(args.report, report)
    except (BenchmarkError, evidence.EvidenceError, OSError, ValueError) as exc:
        print(f"Tunnel recovery benchmark failed: {exc}", file=sys.stderr)
        return 1
    for index, trial in enumerate(trials, 1):
        restart = f"restart {trial['restart_ms']:.1f} ms, {trial['failed_probes']} failed HTTP probes"
        if trial["esp"] is None:
            print(f"Trial {index}: {restart}, recovery unconfirmed")
            continue
        downtime = (f"{trial['downtime_ms']:.1f} ms" if trial["downtime_ms"] is not None
                    else "unobserved")
        print(f"Trial {index}: {restart}, observed downtime {downtime}, "
              f"post-restart recovery {trial['recovery_ms']:.1f} ms, "
              f"restart to protected HTTP {trial['restart_to_verified_ms']:.1f} ms, "
              "HTTP 200 with ESP growth in both directions")
    recovered = sum(trial["esp"] is not None for trial in trials)
    print(f"Verified recoveries: {recovered}/{len(trials)} attempted ({args.trials} planned)")
    print(f"Report saved to {args.report}")
    return 0 if recovered == args.trials else 1


if __name__ == "__main__":
    raise SystemExit(main())

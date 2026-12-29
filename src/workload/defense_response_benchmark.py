"""Measure replay decisions and HTTP recovery in a disposable Docker lab."""
import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from random import Random
import sys
from tempfile import NamedTemporaryFile
from time import perf_counter, sleep
from typing import TypedDict

from jsonschema import Draft202012Validator, ValidationError

from src.agents.orchestrator import preview_defense
from src.enforcer.defenses import DEFENSE_CLASSES, run_defense
from src.enforcer.mitigations import MitigationEnforcer
from src.enforcer.verifier import ActiveHealthVerifier, ProbeResult
from src.sensor.observation_replay import SCENARIOS
from src.sensor.offline_trials import paired_trials
from src.workload.ipsec_benchmark import ROOT, BenchmarkError, BenchmarkLab, disposable_lab

REPORT_PATH = ROOT / "logs/defense-response-benchmark.json"
MAX_FOLLOW_UP = 3
SERVER = "target-server"


class ReplayResult(TypedDict):
    attack_class: str
    trials: int
    benign_alerted: int
    detection_ms: list[float]
    decision_ms: list[float]


class RecoveryTrial(TypedDict):
    pause_ms: float
    health_probe_ms: float
    rollback_ms: float
    recovery_ms: float | None
    follow_up: list[bool]


class BenchmarkReport(TypedDict):
    schema_version: int
    completed_at: str
    seed: int
    replay: list[ReplayResult]
    docker: list[RecoveryTrial]


def _elapsed(started: float) -> float:
    return (perf_counter() - started) * 1000


def measure_replay(trials: int, seed: int) -> list[ReplayResult]:
    """Run receive-only observations and deterministic policy previews."""
    rng = Random(seed)
    enforcer = MitigationEnforcer(live_execution=False)
    results = []
    for label, (engine, _) in SCENARIOS.items():
        row: ReplayResult = {
            "attack_class": label, "trials": trials, "benign_alerted": 0,
            "detection_ms": [], "decision_ms": [],
        }
        for trial in paired_trials(engine, trials, rng):
            row["benign_alerted"] += trial.benign_alerted
            if trial.observation is None or trial.elapsed_ms is None:
                continue
            row["detection_ms"].append(trial.elapsed_ms)
            started = perf_counter()
            if label in DEFENSE_CLASSES:
                run_defense(trial.observation, enforcer=enforcer)
            else:
                preview_defense(trial.observation)
            row["decision_ms"].append(_elapsed(started))
        results.append(row)
    return results


class DockerRecoveryCheck(ActiveHealthVerifier):
    """Use the normal verifier with an HTTP-only probe and scoped Compose rollback."""

    def __init__(self, lab: BenchmarkLab) -> None:
        super().__init__(enforcement_engine=self)
        self.lab = lab
        self.probe: ProbeResult | None = None
        self.failed_at: float | None = None
        self.rollback_ms: float | None = None

    async def async_probe(self) -> ProbeResult:
        started = perf_counter()
        healthy = self.lab.request() is not None
        self.probe = ProbeResult(success=healthy, latency_ms=_elapsed(started), icmp_ok=False, http_ok=healthy,
                                 error=None if healthy else "HTTP 200 unavailable while server was paused")
        if not healthy:
            self.failed_at = perf_counter()
        return self.probe

    def rollback(self) -> None:
        started = perf_counter()
        self.lab.lifecycle(["unpause", SERVER], timeout=10)
        self.rollback_ms = _elapsed(started)


def measure_recovery(lab: BenchmarkLab) -> RecoveryTrial:
    """Verify a baseline, observe an outage, and time the first recovered HTTP 200."""
    if lab.request() is None:
        raise BenchmarkError("The pre-fault HTTP baseline was unavailable.")
    verifier = DockerRecoveryCheck(lab)
    started = perf_counter()
    lab.lifecycle(["pause", SERVER], timeout=10)
    pause_ms = _elapsed(started)
    try:
        healthy = verifier.verify_and_remediate(event_sink=lambda *_: None)
        if healthy or verifier.probe is None or verifier.failed_at is None or verifier.rollback_ms is None:
            raise BenchmarkError("The controlled Docker fault and verifier rollback could not be confirmed.")
    finally:
        if verifier.rollback_ms is None:
            lab.lifecycle(["unpause", SERVER], timeout=10)

    follow_up = []
    recovered = None
    for attempt in range(MAX_FOLLOW_UP):
        if attempt:
            sleep(0.1)
        passed = lab.request() is not None
        follow_up.append(passed)
        if passed:
            recovered = _elapsed(verifier.failed_at)
            break
    return {"pause_ms": pause_ms, "health_probe_ms": verifier.probe.latency_ms,
            "rollback_ms": verifier.rollback_ms, "recovery_ms": recovered, "follow_up": follow_up}


def validate_report(report: BenchmarkReport) -> None:
    schema = json.loads((ROOT / "schemas/DefenseResponseBenchmark-v1.json").read_text(encoding="utf-8"))
    try:
        Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)
    except ValidationError as exc:
        raise ValueError("Invalid defense response benchmark report.") from exc
    if {row["attack_class"] for row in report["replay"]} != set(SCENARIOS):
        raise ValueError("Report does not contain all seven detector classes.")
    for row in report["replay"]:
        detection, decisions = row["detection_ms"], row["decision_ms"]
        if len(detection) != len(decisions) or max(len(detection), row["benign_alerted"]) > row["trials"]:
            raise ValueError("Replay counts do not match recorded samples.")
        if any(not math.isfinite(value) for value in (*detection, *decisions)):
            raise ValueError("Replay timings must be finite.")
    for trial in report["docker"]:
        times = [trial[key] for key in ("pause_ms", "health_probe_ms", "rollback_ms", "recovery_ms")]
        follow_up = trial["follow_up"]
        if any(value is not None and not math.isfinite(value) for value in times):
            raise ValueError("Docker timings must be finite.")
        if any(follow_up[:-1]) or follow_up[-1] != (trial["recovery_ms"] is not None):
            raise ValueError("Recovery timing must correspond to the first successful follow-up probe.")


def write_report(path: Path, report: BenchmarkReport) -> None:
    """Atomically publish a complete, validated report."""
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
    parser.add_argument("--trials", type=int, default=20, help="Replay trials and benign controls per class (1–200)")
    parser.add_argument("--docker-trials", type=int, default=5, help="Controlled Docker recovery trials (1–20)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--report", type=Path, default=REPORT_PATH)
    args = parser.parse_args()
    if not 1 <= args.trials <= 200 or not 1 <= args.docker_trials <= 20:
        parser.error("Choose 1–200 replay trials per class and 1–20 Docker trials.")
    try:
        replay = measure_replay(args.trials, args.seed)
        with disposable_lab() as lab:
            docker = [measure_recovery(lab) for _ in range(args.docker_trials)]
        report: BenchmarkReport = {"schema_version": 1, "completed_at": datetime.now(timezone.utc).isoformat(),
                                   "seed": args.seed, "replay": replay, "docker": docker}
        write_report(args.report, report)
    except (BenchmarkError, OSError, ValueError, ValidationError) as exc:
        print(f"Defense response benchmark failed: {exc}", file=sys.stderr)
        return 1
    detections = sum(len(row["detection_ms"]) for row in replay)
    decisions = sum(len(row["decision_ms"]) for row in replay)
    controls = sum(row["trials"] for row in replay)
    false_positives = sum(row["benign_alerted"] for row in replay)
    print(f"Offline replay: {detections}/{controls} detections, {decisions} decisions, "
          f"{false_positives}/{controls} benign controls alerted")
    for index, trial in enumerate(docker, 1):
        recovery = trial["recovery_ms"]
        outcome = f"HTTP recovery {recovery:.3f} ms" if recovery is not None else "HTTP recovery unconfirmed"
        print(f"Docker trial {index}: failed HTTP probe {trial['health_probe_ms']:.3f} ms, "
              f"rollback {trial['rollback_ms']:.3f} ms, {outcome}")
    print(f"Report saved to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

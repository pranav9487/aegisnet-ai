"""Run the existing decoded observation cases with independent detector state."""
from collections.abc import Iterator
from dataclasses import dataclass
from random import Random
from time import perf_counter

from src.sensor.observation_replay import replay


@dataclass(frozen=True)
class DetectorTrial:
    observation: dict | None
    elapsed_ms: float | None
    benign_alerted: bool


def paired_trials(engine: str, count: int, rng: Random) -> Iterator[DetectorTrial]:
    """Use a per-instance clock to hold synthetic bursts inside the same window."""
    for _ in range(count):
        timing = []

        def capture(alert: dict) -> None:
            if alert["detection_engine"] == engine and not timing:
                timing.append((perf_counter() - started) * 1000)

        started = perf_counter()
        alerts = replay(engine, True, rng, capture, monotonic=lambda: 1.0)
        benign = replay(engine, False, rng, monotonic=lambda: 1.0)
        match = next((row for row in reversed(alerts) if row["detection_engine"] == engine), None)
        yield DetectorTrial(match, timing[0] if timing else None, bool(benign))

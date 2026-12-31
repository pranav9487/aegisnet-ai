"""Read historical incident counts and benchmark summaries for both dashboards."""
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import TypedDict

from src.memory.benchmark_history import BENCHMARKS, Run, read_history, summarize_run
from src.ui.evaluation_center import evaluation_history
from src.ui.event_normalizer import NormalizedAlert, read_alert
from src.ui.incident_evidence import identifier
from src.ui.security_analytics import _is_demo, _stamp

WINDOWS = (7, 30, 90)
DAY = 86400


class TrendRow(TypedDict):
    date: str
    alerts: int
    high_critical: int


class DetectorCount(TypedDict):
    detector: str
    alerts: int
    high_critical: int


def recorded_alerts(path: Path) -> Iterator[tuple[str, NormalizedAlert]]:
    """Read a bounded snapshot of complete sensor records and discard demo entries."""
    with path.open("rb") as stream:
        remaining = os.fstat(stream.fileno()).st_size
        while remaining:
            line = stream.readline(remaining)
            if not line.endswith(b"\n"):
                break
            remaining -= len(line)
            try:
                record = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(record, dict) or record.get("event_type") != "alert" or record.get("source") != "sensor":
                continue
            data = record.get("data")
            if not isinstance(data, dict) or _is_demo(record) or _is_demo(data):
                continue
            ref = identifier(data.get("alert_id"))
            if ref and (alert := read_alert(record)) and _stamp(alert["timestamp"]) is not None:
                yield ref, alert


def incident_trends(path: Path, days: int, *, now: float) -> dict:
    """Read complete, genuine sensor records across the current log within the selected UTC window."""
    if days not in WINDOWS:
        raise ValueError("Choose a 7, 30, or 90 day incident window.")
    cutoff = (int(now) // DAY - days + 1) * DAY
    incidents: dict[str, tuple[float, str, bool]] = {}
    missing = False
    try:
        for ref, alert in recorded_alerts(path):
            stamp = alert["timestamp"]
            if not cutoff <= stamp <= now:
                continue
            candidate = (stamp, alert["attack_class"], alert["severity"] in ("HIGH", "CRITICAL"))
            if ref not in incidents or stamp < incidents[ref][0]:
                incidents[ref] = candidate
    except FileNotFoundError:
        missing = True

    by_day = defaultdict(lambda: [0, 0])
    by_detector = defaultdict(lambda: [0, 0])
    for stamp, detector, urgent in incidents.values():
        day = datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()
        for counts in (by_day[day], by_detector[detector]):
            counts[0] += 1
            counts[1] += urgent
    trend: list[TrendRow] = [
        {"date": day, "alerts": total, "high_critical": urgent}
        for day, (total, urgent) in sorted(by_day.items())
    ]
    detectors: list[DetectorCount] = [
        {"detector": detector, "alerts": total, "high_critical": urgent}
        for detector, (total, urgent) in sorted(by_detector.items(), key=lambda item: (-item[1][0], item[0]))
    ]
    return {"days": days, "missing": missing, "total": len(incidents), "trend": trend, "detectors": detectors}


def benchmark_trends(path: Path, kind: str) -> dict:
    """Select one benchmark series. Each metric keeps its own sample count."""
    label, metrics = BENCHMARKS[kind]
    runs: list[Run] = []
    if kind == "evaluation":
        for report in evaluation_history(path):
            try:
                runs.append(summarize_run(kind, report))
            except (KeyError, TypeError, ValueError):
                continue
        runs.sort(key=lambda run: run["at"])
    else:
        runs = read_history(path, kind)
    return {"id": kind, "name": label, "runs": runs,
            "metrics": [{"key": key, "name": name, "unit": unit} for key, (name, unit) in metrics.items()]}

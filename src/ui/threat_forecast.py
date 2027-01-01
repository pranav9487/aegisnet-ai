"""Forecast recorded sensor-alert days and evaluate them chronologically."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import mean
from time import time

from src.memory.network_graph import NetworkGraph
from src.sensor.health import coverage_path, covered_seconds, read_segments
from src.ui.incident_correlation import observed_source
from src.ui.security_history import DAY, recorded_alerts

ROOT = Path(__file__).resolve().parents[2]
MAX_DAYS = 90
LOOKBACK = 7
WARMUP = 2 * LOOKBACK
MIN_TRAIN = 14
MIN_TEST = 7
THRESHOLD = 0.35
PRIOR_WEIGHT = 4


def _date(day: int) -> str:
    return datetime.fromtimestamp(day * DAY, timezone.utc).date().isoformat()


def _activity(counts: list[int], index: int) -> tuple[int, int]:
    recent = sum(count > 0 for count in counts[index - LOOKBACK:index])
    prior = sum(count > 0 for count in counts[index - WARMUP:index - LOOKBACK])
    return recent, prior


def _state(counts: list[int], index: int) -> tuple[int, bool]:
    recent, prior = _activity(counts, index)
    return min(recent, 2), recent > prior


def _fit(counts: list[int], end: int) -> tuple[float, Counter, Counter]:
    totals: Counter = Counter()
    positives: Counter = Counter()
    for index in range(WARMUP, end):
        state = _state(counts, index)
        totals[state] += 1
        positives[state] += counts[index] > 0
    prevalence = (sum(positives.values()) + 1) / (sum(totals.values()) + 2)
    return prevalence, totals, positives


def _predict(model: tuple[float, Counter, Counter], counts: list[int], index: int) -> float:
    prevalence, totals, positives = model
    state = _state(counts, index)
    return (positives[state] + PRIOR_WEIGHT * prevalence) / (totals[state] + PRIOR_WEIGHT)


def _score(predictions: list[dict], baseline: float) -> dict:
    actual = [row["alert_recorded"] for row in predictions]
    estimates = [row["probability"] for row in predictions]
    flags = [value >= THRESHOLD for value in estimates]
    true_positives = sum(flag and target for flag, target in zip(flags, actual))
    false_alarms = sum(flag and not target for flag, target in zip(flags, actual))
    actual_positive = sum(actual)
    actual_negative = len(actual) - actual_positive
    return {
        "days": len(actual), "alert_days": actual_positive, "warnings": sum(flags),
        "true_positives": true_positives, "false_alarms": false_alarms,
        "misses": actual_positive - true_positives,
        "precision": true_positives / sum(flags) if any(flags) else None,
        "recall": true_positives / actual_positive if actual_positive else None,
        "false_alarm_rate": false_alarms / actual_negative if actual_negative else None,
        "brier": mean((value - target) ** 2 for value, target in zip(estimates, actual)),
        "baseline_brier": mean((baseline - target) ** 2 for target in actual),
    }


def forecast_series(counts: list[int], first_day: int, *, covered_days: frozenset[str] = frozenset()) -> dict:
    """Fit on past days, freeze the fit for the holdout, then refit for the forecast."""
    holdout = max(MIN_TEST, len(counts) // 4)
    split = len(counts) - holdout
    row = {
        "total_alerts": sum(counts),
        "trend": [{"date": _date(first_day + index), "alerts": count} for index, count in enumerate(counts)],
        "recent_alert_days": None, "prior_alert_days": None,
        "probability": None, "training_days": max(0, split - WARMUP),
        "holdout_start": None, "evaluation": None, "holdout": [], "covered_evaluation": None,
    }
    if len(counts) >= WARMUP:
        row["recent_alert_days"], row["prior_alert_days"] = _activity(counts, len(counts))
    if split - WARMUP < MIN_TRAIN:
        return {**row, "notice": "More recorded history is needed for training and holdout."}

    targets = [count > 0 for count in counts[WARMUP:split]]
    if not any(targets) or all(targets):
        return {**row, "notice": "Training needs both days with alerts and days without a recorded alert."}

    model = _fit(counts, split)
    predictions = [
        {"date": _date(first_day + index), "alert_recorded": counts[index] > 0,
         "probability": _predict(model, counts, index)}
        for index in range(split, len(counts))
    ]
    covered_predictions = [item for item in predictions if item["date"] in covered_days]
    return {**row, "notice": None, "holdout_start": _date(first_day + split),
            "probability": _predict(_fit(counts, len(counts)), counts, len(counts)),
            "covered_evaluation": _score(covered_predictions, model[0]) if covered_predictions else None,
            "evaluation": _score(predictions, model[0]), "holdout": predictions}


def load_forecast(events: Path, topology: NetworkGraph, *, now: float) -> dict:
    """Use one bounded snapshot of the historical event log and inventory attribution."""
    today = int(now // DAY)
    earliest = today - MAX_DAYS
    alerts = {}
    try:
        for ref, alert in recorded_alerts(events):
            stamp = alert["timestamp"]
            if not earliest * DAY <= stamp <= now:
                continue
            if ref not in alerts or stamp < alerts[ref]["timestamp"]:
                alerts[ref] = alert
    except FileNotFoundError:
        pass

    if not alerts:
        return {"forecast_date": None, "historical": False, "threshold": THRESHOLD, "series": []}

    first_day = min(int(alert["timestamp"] // DAY) for alert in alerts.values())
    last_day = max(int(alert["timestamp"] // DAY) for alert in alerts.values())
    # Today is partial. Trailing days after the last alert have unknown coverage.
    cutoff = min(today, last_day + 1)
    scopes: dict[str, Counter] = defaultdict(Counter)
    names = {"lab": "Lab-wide"}
    for alert in alerts.values():
        day = int(alert["timestamp"] // DAY)
        if day >= cutoff:
            continue
        attack_class = alert["attack_class"]
        scopes["lab"][day] += 1
        detector = f"detector:{attack_class}"
        names[detector] = attack_class
        scopes[detector][day] += 1
        if source := observed_source(alert, topology):
            device = f"source:{source[0]}"
            names[device] = topology.graph.nodes[source[0]]["hostname"] or source[0]
            scopes[device][day] += 1

    segments = read_segments(coverage_path(events), first_day * DAY) or []
    covered_days = frozenset(
        _date(day) for day in range(first_day, cutoff)
        if covered_seconds(segments, day * DAY, (day + 1) * DAY) >= DAY
    )
    series = [
        {"id": key, "name": names[key], **forecast_series(
            [scopes[key][day] for day in range(first_day, cutoff)], first_day, covered_days=covered_days,
        )}
        for key in ("lab", *sorted(names.keys() - {"lab"}))
    ]
    return {"forecast_date": _date(cutoff), "historical": cutoff < today, "threshold": THRESHOLD, "series": series}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, default=ROOT / "logs/aegis_events.jsonl")
    parser.add_argument("--topology", type=Path, default=ROOT / "data/topology_graph.json")
    args = parser.parse_args()
    print(json.dumps(load_forecast(args.events, NetworkGraph(args.topology), now=time()), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

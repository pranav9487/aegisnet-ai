"""Keep bounded, numeric snapshots alongside the existing benchmark reports."""
from contextlib import closing, suppress
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import sqlite3
from statistics import median
from tempfile import NamedTemporaryFile
from typing import TypedDict

RUN_LIMIT = 100

# Metric order defines the default chart and table columns.
BENCHMARKS = {
    "detectors": ("Detector replay", {"recall": ("Detector recall", "%"), "false_positive": ("Benign false-positive rate", "%")}),
    "ablation": ("SERA-IDS ablation", {"accuracy": ("Guarded recommendation accuracy", "%"), "latency": ("Decision p95", "ms")}),
    "ipsec": ("IPsec performance", {"off_p95": ("IPsec off p95", "ms"), "on_p95": ("IPsec on p95", "ms"),
                                    "off_success": ("IPsec off HTTP success", "%"), "on_success": ("IPsec on HTTP success", "%")}),
    "response": ("Defense response", {"detected": ("Replay detection rate", "%"), "false_positive": ("Benign false-positive rate", "%"),
                                      "recovery": ("Docker median HTTP recovery", "ms"), "success": ("Docker recovery success", "%")}),
    "tunnel": ("Tunnel recovery", {"downtime": ("Median observed downtime", "ms"), "recovery": ("Median post-restart recovery", "ms"),
                                   "success": ("Verified tunnel recovery", "%")}),
    "evaluation": ("Offline evaluation", {"recall": ("Detector recall", "%"), "policy": ("Policy safety pass rate", "%"),
                                          "recovery": ("Simulated recovery pass rate", "%")}),
}


class Measure(TypedDict):
    value: float | int | None
    samples: int


class Run(TypedDict):
    at: str
    time_source: str
    metrics: dict[str, Measure]


def _measure(value: float | int | None, samples: int) -> Measure:
    if (type(samples) is not int or samples < 0 or
            (value is not None and (type(value) not in (int, float) or not 0 <= value < math.inf))):
        raise ValueError("Invalid historical benchmark measurement.")
    return {"value": round(value, 3) if value is not None else None, "samples": samples}


def _rate(passed: int, total: int) -> Measure:
    if type(passed) is not int or type(total) is not int or not 0 <= passed <= total:
        raise ValueError("Invalid benchmark sample counts.")
    return _measure(100 * passed / total if total else None, total)


def _timing(values: list, *, p95: bool = False) -> Measure:
    seen = sorted(value for value in values if value is not None)
    if any(type(value) not in (int, float) or not 0 <= value < math.inf for value in seen):
        raise ValueError("Invalid benchmark timing.")
    value = None
    if seen:
        value = seen[math.ceil(0.95 * len(seen)) - 1] if p95 else median(seen)
    return _measure(value, len(seen))


def _detectors(report: dict) -> dict[str, Measure]:
    rows = list(report["classes"].values())
    return {
        "recall": _rate(sum(row["hits"] for row in rows), sum(row["trials"] for row in rows)),
        "false_positive": _rate(report["false_positives"], report["benign_controls"])
        if "false_positives" in report and "benign_controls" in report else _measure(None, 0),
    }


def _ablation(report: dict) -> dict[str, Measure]:
    summary = report["methods"]["diverse_symbolic"]["summary"]
    count = report["case_count"]
    return {"accuracy": _rate(summary["guarded_response_correct"], count),
            "latency": _measure(summary["decision_latency_ms"]["p95"], count)}


def _ipsec(report: dict) -> dict[str, Measure]:
    off, on = report["off_ms"], report["on_ms"]
    return {"off_p95": _timing(off, p95=True), "on_p95": _timing(on, p95=True),
            "off_success": _rate(sum(value is not None for value in off), len(off)),
            "on_success": _rate(sum(value is not None for value in on), len(on))}


def _response(report: dict) -> dict[str, Measure]:
    replay, docker = report["replay"], report["docker"]
    controls = sum(row["trials"] for row in replay)
    recovery = _timing([row["recovery_ms"] for row in docker])
    return {"detected": _rate(sum(len(row["detection_ms"]) for row in replay), controls),
            "false_positive": _rate(sum(row["benign_alerted"] for row in replay), controls),
            "recovery": recovery, "success": _rate(recovery["samples"], len(docker))}


def _tunnel(report: dict) -> dict[str, Measure]:
    trials = report["trials"]
    recovery = _timing([row["recovery_ms"] for row in trials])
    return {"downtime": _timing([row["downtime_ms"] for row in trials]),
            "recovery": recovery, "success": _rate(recovery["samples"], len(trials))}


def _evaluation(report: dict) -> dict[str, Measure]:
    summary = report["summary"]
    return {"recall": _rate(summary["detections"], summary["detector_trials"]),
            "policy": _rate(summary["policy_passed"], summary["policy_checks"]),
            "recovery": _rate(summary["recovery_passed"], summary["recovery_checks"])}


_SUMMARIZE = {"detectors": _detectors, "ablation": _ablation, "ipsec": _ipsec,
              "response": _response, "tunnel": _tunnel, "evaluation": _evaluation}


def _stamp(text: str) -> str:
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        raise ValueError("Benchmark timestamp needs a timezone.")
    return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def summarize_run(kind: str, report: dict, *, modified: float | None = None) -> Run:
    reported_at = report.get("completed_at") or (report.get("started_at") if kind == "evaluation" else None)
    if reported_at:
        at = _stamp(reported_at)
        source = "Run started" if kind == "evaluation" else "Run completed"
    elif modified is not None:
        at = datetime.fromtimestamp(modified, timezone.utc).isoformat(timespec="microseconds")
        source = "Report file time"
    else:
        raise ValueError("Missing timestamp for benchmark run.")
    return {"at": at, "time_source": source, "metrics": _SUMMARIZE[kind](report)}


def _history_file(path: Path) -> Path:
    return path.with_name(path.name + ".history.db")


def _latest_run(path: Path, kind: str) -> Run | None:
    try:
        with path.open(encoding="utf-8") as stream:
            modified = os.fstat(stream.fileno()).st_mtime
            return summarize_run(kind, json.load(stream), modified=modified)
    except (FileNotFoundError, AttributeError, KeyError, OverflowError, TypeError, ValueError):
        # A legacy or invalid report must not prevent the next valid report from being published.
        return None


def publish_report(path: Path, kind: str, report: dict) -> None:
    """Publish the current report and retain both its summary and the previous report's."""
    report = {**report}
    report.setdefault("completed_at", datetime.now(timezone.utc).isoformat())
    current = summarize_run(kind, report)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(report, stream, allow_nan=False)
            stream.write("\n")
            stream.close()
            with closing(sqlite3.connect(_history_file(path))) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS runs (kind TEXT NOT NULL, at TEXT NOT NULL, "
                           "summary TEXT NOT NULL, PRIMARY KEY (kind, at))")
                previous = _latest_run(path, kind)
                for run in (previous, current):
                    if run is not None:
                        db.execute("INSERT OR REPLACE INTO runs VALUES (?, ?, ?)",
                                   (kind, run["at"], json.dumps(run, allow_nan=False)))
                db.execute("DELETE FROM runs WHERE kind = ? AND at IN "
                           "(SELECT at FROM runs WHERE kind = ? ORDER BY at DESC LIMIT -1 OFFSET ?)",
                           (kind, kind, RUN_LIMIT))
                pending.replace(path)
        except sqlite3.Error as exc:
            raise OSError("Unable to save benchmark history.") from exc
        finally:
            pending.unlink(missing_ok=True)


def read_history(path: Path, kind: str) -> list[Run]:
    """Read archived rows and the latest report, including reports saved before history existed."""
    runs = {}
    history = _history_file(path)
    if history.is_file():
        with closing(sqlite3.connect(f"{history.resolve().as_uri()}?mode=ro", uri=True)) as db:
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'").fetchone()
            if exists:
                rows = db.execute("SELECT at, summary FROM runs WHERE kind = ? ORDER BY at DESC LIMIT ?",
                                  (kind, RUN_LIMIT))
                for at, summary in rows:
                    with suppress(ValueError):
                        runs[at] = json.loads(summary)
    if latest := _latest_run(path, kind):
        runs[latest["at"]] = latest
    return [runs[at] for at in sorted(runs)[-RUN_LIMIT:]]

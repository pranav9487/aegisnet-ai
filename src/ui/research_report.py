"""Assemble a research report from local evidence without starting any experiment."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import TypedDict

from src.memory.benchmark_history import BENCHMARKS, Measure, Run
from src.ui.security_history import DetectorCount, TrendRow, WINDOWS, benchmark_trends, incident_trends

FORMATS = {"pdf": "application/pdf", "json": "application/json"}
LIMITATIONS = (
    "Live counts describe recorded sensor alerts, not independently confirmed incidents. "
    "The current log may have gaps or may have been rotated.",
    "The incident window applies to the live log. Benchmark results use the two newest saved runs per benchmark.",
    "Differences between runs are descriptive. Sample size, configuration, hardware, and workload may vary.",
    "Offline replay, simulated policy checks, and controlled Docker measurements represent different kinds of evidence.",
)
EVIDENCE = {
    "detectors": ("Offline replay", "Labeled detector trials and paired benign controls."),
    "ablation": ("Offline synthetic cases", "Guarded SERA-IDS recommendations and decision latency."),
    "ipsec": ("Controlled Docker lab", "HTTP success and p95 among successful probes, with IPsec off and on."),
    "response": ("Offline replay and controlled Docker lab",
                 "Replay detection and benign controls alongside measured HTTP recovery after a temporary server pause."),
    "tunnel": ("Controlled Docker lab", "A disposable server restart, sampled downtime, and HTTP and ESP recovery verification."),
    "evaluation": ("Offline scenarios and simulated recovery", "Detector checks, policy safety checks, and simulated recovery checks."),
}
BENCHMARK_CONFIG = {
    "detectors": "DETECTORS", "ablation": "ABLATION", "ipsec": "IPSEC_BENCHMARK",
    "response": "RESPONSE_BENCHMARK", "tunnel": "TUNNEL_RECOVERY_BENCHMARK", "evaluation": "EVALUATIONS",
}


class IncidentSummary(TypedDict):
    status: str
    days: int
    start_date: str
    end_date: str
    total: int | None
    daily: list[TrendRow]
    by_detector: list[DetectorCount]


class RunReference(TypedDict):
    at: str
    time_source: str


class MetricComparison(TypedDict):
    key: str
    name: str
    unit: str
    latest: Measure | None
    previous: Measure | None


class BenchmarkSummary(TypedDict):
    id: str
    name: str
    evidence_source: str
    method: str
    status: str
    run_count: int
    latest: RunReference | None
    previous: RunReference | None
    metrics: list[MetricComparison]


class ResearchReport(TypedDict):
    schema_version: int
    generated_at: str
    incidents: IncidentSummary
    benchmarks: list[BenchmarkSummary]
    limitations: list[str]


def _reference(run: Run | None) -> RunReference | None:
    return {"at": run["at"], "time_source": run["time_source"]} if run else None


def _summarize_benchmark(kind: str, path: Path) -> BenchmarkSummary:
    name, fields = BENCHMARKS[kind]
    source, method = EVIDENCE[kind]
    try:
        runs = benchmark_trends(path, kind)["runs"]
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
        runs = []
        status = "unreadable"
    else:
        status = "available" if runs else "unavailable"
    latest = runs[-1] if runs else None
    previous = runs[-2] if len(runs) > 1 else None
    return {
        "id": kind, "name": name, "evidence_source": source, "method": method, "status": status,
        "run_count": len(runs), "latest": _reference(latest), "previous": _reference(previous),
        "metrics": [
            {"key": key, "name": label, "unit": unit,
             "latest": latest["metrics"].get(key) if latest else None,
             "previous": previous["metrics"].get(key) if previous else None}
            for key, (label, unit) in fields.items()
        ] if runs else [],
    }


def build_research_report(events: Path, reports: dict[str, Path], days: int, *, now: float) -> ResearchReport:
    """Read each evidence source independently so a missing file leaves the others usable."""
    if days not in WINDOWS:
        raise ValueError("Choose a 7, 30, or 90 day incident window.")
    generated = datetime.fromtimestamp(now, timezone.utc)
    try:
        observations = incident_trends(events, days, now=now)
    except OSError:
        observations = {"trend": [], "detectors": [], "total": None}
        status = "unreadable"
    else:
        status = "missing" if observations["missing"] else "available"
    incidents: IncidentSummary = {
        "status": status, "days": days,
        "start_date": (generated.date() - timedelta(days=days - 1)).isoformat(),
        "end_date": generated.date().isoformat(),
        "total": observations["total"] if status == "available" else None,
        "daily": observations["trend"], "by_detector": observations["detectors"],
    }
    return {"schema_version": 1, "generated_at": generated.isoformat(), "incidents": incidents,
            "benchmarks": [_summarize_benchmark(kind, reports[kind]) for kind in BENCHMARKS],
            "limitations": list(LIMITATIONS)}


def export_research_report(report: ResearchReport, file_format: str) -> tuple[bytes, str, str]:
    if file_format == "pdf":
        from src.ui.research_report_pdf import render_pdf

        content = render_pdf(report)
    elif file_format == "json":
        content = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode("utf-8")
    else:
        raise ValueError("Choose PDF or JSON.")
    return content, FORMATS[file_format], f"aegisnet-research-report-{report['generated_at'][:10]}.{file_format}"

"""Aggregate measured lab, benchmark, and simulation evidence independently."""
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from statistics import mean, median
from typing import TypedDict

from jsonschema import ValidationError

from src.memory.failure_history import load_demo_failures
from src.ui.ablation_view import METHOD_LABELS, load_ablation_report
from src.ui.defense_workflow import recent_runs
from src.ui.event_normalizer import METRICS, feed_records, read_alert
from src.ui.incident_evidence import identifier

from src.workload.defense_response_benchmark import (
    REPORT_PATH as RESPONSE_REPORT_PATH, validate_report as validate_response_report,
)
from src.workload.ipsec_benchmark import REPORT_PATH as IPSEC_REPORT_PATH, summarize, validate_report

from src.workload.tunnel_recovery_benchmark import (
    REPORT_PATH as TUNNEL_RECOVERY_REPORT_PATH, validate_report as validate_tunnel_recovery_report,
)

WINDOWS = (24, 168, 720)
WORKFLOW_LIMIT = 500
_TEST_PREFIXES = ("REPLAY-", "DEMO-", "TEST-", "SIM-")


class Metric(TypedDict):
    label: str
    value: float | int | None
    unit: str
    basis: str


class Table(TypedDict):
    title: str
    columns: list[str]
    rows: list[list[str | float | int | None]]


def metric(label: str, value: float | int | None, basis: str, unit: str = "") -> Metric:
    return {"label": label, "value": value, "unit": unit, "basis": basis}


def ratio(label: str, hits: int, total: int, basis: str) -> Metric:
    return metric(label, 100 * hits / total if total else None, f"{hits}/{total} {basis}", "%")


def average(label: str, values: list[float], basis: str) -> Metric:
    return metric(label, mean(values) if values else None, f"{len(values)} {basis}", "ms")


def _stamp(value: object) -> float | None:
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
            value = date.timestamp() if date.tzinfo else None
        except (ValueError, OverflowError, OSError):
            return None
    return value if type(value) in (int, float) and 0 <= value < 253402300800 else None


def _nonnegative(value: object) -> bool:
    return type(value) in (int, float) and 0 <= value < math.inf


def _is_demo(row: dict) -> bool:
    return bool(row.get("replay") or row.get("simulated") or row.get("dry_run")
                or row.get("source") in ("fixture", "replay", "simulation", "benchmark")
                or row.get("mode") in ("replay", "simulation", "simulated", "dry_run")
                or any(str(row.get(key, "")).upper().startswith(_TEST_PREFIXES)
                       for key in ("alert_id", "alert_ref", "incident_id", "policy_id")))


def detector_report(path: Path) -> tuple[list[dict], dict]:
    report = json.loads(path.read_text(encoding="utf-8"))
    classes = report["classes"]
    if not isinstance(classes, dict):
        raise ValueError("Expected detector classes")
    rows = []
    for label, stats in classes.items():
        if label not in METRICS:
            continue
        hits, trials = stats["hits"], stats["trials"]
        latency = stats["replay_mttd_ms"]
        if (type(hits) is not int or type(trials) is not int or not 0 <= hits <= trials
                or (latency is not None and not _nonnegative(latency))):
            raise ValueError("Invalid detector results")
        rows.append({"attack_class": label, "hits": hits, "trials": trials,
                     "recall_pct": 100 * hits / trials if trials else None,
                     "replay_mttd_ms": latency})
    return rows, report


def live_analytics(path: Path, now: float, hours: int) -> dict:
    alerts = {}
    triage = defaultdict(list)
    enforcements = defaultdict(list)
    health = defaultdict(list)
    unique = set()
    checks = []
    requests = []
    seen_times = []
    notices = ["Live data covers complete events found in the newest 512 KiB within the selected window.",
               "Sampled HTTP success reflects user-requested checks. Live MTTD requires measured onset. The IPsec benchmark view shows the separate lab comparison."]
    width = 3600 if hours == 24 else 86400
    trend = defaultdict(lambda: {"Alerts": 0, "HTTP checks": 0})
    try:
        records = list(feed_records(path))
    except FileNotFoundError:
        records = []
        notices.append("No live event log yet.")

    for _, row in records:
        data = row.get("data")
        if not isinstance(data, dict) or _is_demo(row) or _is_demo(data):
            continue
        event, source = row.get("event_type"), row.get("source")
        ts = _stamp(row.get("ts"))
        if event == "alert" and source == "sensor":
            alert = read_alert(row)
            ref = identifier(data.get("alert_id"))
            if alert and ref and (stamp := _stamp(alert["timestamp"])) is not None and now-hours*3600 <= stamp <= now:
                alerts.setdefault(ref, (stamp, alert["attack_class"]))
            continue
        if ts is None or not now - hours * 3600 <= ts <= now:
            continue
        ref, policy = identifier(data.get("alert_ref")), identifier(data.get("policy_id"))
        if event == "triage" and source == "orchestrator" and ref:
            triage[ref].append(ts)
        elif event == "enforcement" and source == "enforcer" and policy and ref and (
                data.get("mac_isolation") is True or data.get("ipsec_applied") is True):
            enforcements[policy].append((ts, ref))
        elif event == "health_check" and source == "verifier" and data.get("probe_mode") == "active":
            passed = data.get("passed")
            if type(passed) is not bool:
                continue
            rolled_back = data.get("rollback_triggered") is True and not passed
            key = (ts, ref, policy, passed, rolled_back)
            if key in unique:
                continue
            unique.add(key)
            checks.append(passed)
            seen_times.append(ts)
            if policy:
                health[policy].append((ts, ref, passed, rolled_back))
        elif event == "ipsec_evidence" and source == "dashboard":
            code, elapsed, directions = (data.get(key) for key in ("http_status", "latency_ms", "esp_directions"))
            if type(code) is int and 100 <= code <= 599 and _nonnegative(elapsed) and type(directions) is int and directions in (0, 1, 2):
                requests.append((ts, code, elapsed, directions))
                seen_times.append(ts)
                trend[int(ts // width) * width]["HTTP checks"] += 1

    delays = []
    for ref, (ts, _) in alerts.items():
        seen_times.append(ts)
        trend[int(ts // width) * width]["Alerts"] += 1
        valid = [at for at in triage[ref] if at >= ts]
        if valid:
            delays.append(1000 * (min(valid) - ts))

    applied = verified = passed = rollbacks = 0
    recovery = []
    for policy, events in enforcements.items():
        owners = {ref for _, ref in events}
        if len(owners) != 1:
            continue
        applied += 1
        applied_at, ref = min(events)
        outcomes = sorted((ts, ok, rollback) for ts, owner, ok, rollback in health[policy]
                          if ts >= applied_at and owner in (ref, None))
        if not outcomes:
            continue
        verified += 1
        rollback_at = next((ts for ts, _, rollback in outcomes if rollback), None)
        if rollback_at is None:
            passed += any(ok for _, ok, _ in outcomes)
            continue
        rollbacks += 1
        restored = next((ts for ts, ok, _ in outcomes if ts > rollback_at and ok), None)
        if restored is not None:
            recovery.append(1000 * (restored - rollback_at))

    by_class = Counter(label for _, label in alerts.values())
    response_times = [elapsed for _, code, elapsed, _ in requests if 200 <= code < 300]
    return {
        "metrics": [
            metric("Live alerts", len(alerts), "Unique sensor alert IDs"),
            average("Alert-to-triage delay", delays, "linked alerts"),
            ratio("Verifier pass rate", sum(checks), len(checks), "active checks passed"),
            ratio("Sampled HTTP success", len(response_times), len(requests), "completed HTTP checks returned 2xx"),
            ratio("Bidirectional ESP evidence", sum(code == 200 and n == 2 for _, code, _, n in requests),
                  len(requests), "completed checks with HTTP 200 and ESP growth"),
            average("Successful HTTP latency", response_times, "HTTP 2xx samples"),
            ratio("Verified defense success", passed, verified, f"policies checked · {applied} applied"),
            ratio("Observed rollback rate", rollbacks, verified, "verified policies rolled back"),
            average("Mean recovery time", recovery, "linked rollback-to-passing-check pairs"),
        ],
        "tables": [Table(title="Live alerts by detector", columns=["Detector", "Alerts"],
                         rows=[[label, count] for label, count in sorted(by_class.items())])],
        "trend": [{"time": datetime.fromtimestamp(ts, timezone.utc).isoformat(), **counts}
                  for ts, counts in sorted(trend.items())],
        "notices": notices,
        "latest_at": datetime.fromtimestamp(max(seen_times), timezone.utc).isoformat() if seen_times else None,
    }


def replay_analytics(detectors: Path, ablation: Path) -> dict:
    metrics = []
    tables = []
    notices = ["Offline benchmark data uses labeled inputs. Decision timing covers the retrieval benchmark."]
    try:
        rows, report = detector_report(detectors)
        total = sum(row["trials"] for row in rows)
        metrics.append(ratio("Detector recall", sum(row["hits"] for row in rows), total, "labeled detector trials detected"))
        controls, false_positives = report.get("benign_controls"), report.get("false_positives")
        if type(controls) is int and type(false_positives) is int and 0 <= false_positives <= controls:
            metrics.append(ratio("Detector false-positive rate", false_positives, controls, "benign controls raised alerts"))
        else:
            notices.append("The saved detector report has no benign-control counts. Regenerate it to measure detector false-positive rate.")
        tables.append(Table(title="Detector benchmark", columns=["Detector", "Hits", "Trials", "Recall (%)", "Mean replay detection time (ms)"],
                            rows=[[row[key] for key in ("attack_class", "hits", "trials", "recall_pct", "replay_mttd_ms")] for row in rows]))
    except FileNotFoundError:
        notices.append("No saved detector benchmark report.")
    except (ValueError, KeyError, TypeError):
        notices.append("The saved detector benchmark report could not be validated.")

    try:
        report = load_ablation_report(ablation)
        benign = report["case_class_counts"].get("BENIGN_SPIKE", 0)
        rows = []
        for key, label in METHOD_LABELS.items():
            summary = report["methods"][key]["summary"]
            rows.append([label, summary["guarded_response_correct"], summary["cases"],
                         summary["benign_class_false_positives"], benign,
                         summary["decision_latency_ms"]["p50"], summary["decision_latency_ms"]["p95"]])
        tables.append(Table(title="SERA-IDS method comparison",
                            columns=["Method", "Correct guarded responses", "Cases", "Benign misclassifications",
                                     "Benign cases", "Decision p50 (ms)", "Decision p95 (ms)"], rows=rows))
    except FileNotFoundError:
        notices.append("No saved SERA-IDS ablation report.")
    except (ValueError, KeyError, TypeError, ValidationError):
        notices.append("The saved SERA-IDS ablation report could not be validated.")

    return {"metrics": metrics, "tables": tables, "trend": [], "notices": notices}


def simulated_analytics(workflows: Path, failures: Path, now: float, hours: int) -> dict:
    suffix = {"Simulated response kept": "kept", "Simulated recovery verified": "recovered",
              "Simulated recovery unconfirmed": "unconfirmed"}
    modes = defaultdict(Counter)
    lower = now - hours * 3600
    for run in recent_runs(workflows, limit=WORKFLOW_LIMIT):
        stamp = _stamp(run.get("started_at"))
        if (run.get("scope") in ("fixture", "simulation") and stamp is not None and lower <= stamp <= now
                and run.get("status") in suffix and run.get("mode") in ("assisted", "autonomous")):
            modes[run["mode"]][suffix[run["status"]]] += 1
    kept = sum(row["kept"] for row in modes.values())
    recovered = sum(row["recovered"] for row in modes.values())
    unconfirmed = sum(row["unconfirmed"] for row in modes.values())
    rollbacks = recovered + unconfirmed
    failures_seen = [row for row in load_demo_failures(failures)
                     if (stamp := _stamp(row.recorded_at)) is not None and lower <= stamp <= now]
    return {
        "metrics": [metric("Completed workflow simulations", kept + rollbacks, "Defenses exercised in memory"),
                    ratio("Workflow rollback rate", rollbacks, kept + rollbacks, "workflow simulations rolled back"),
                    ratio("Simulated recovery verified", recovered, rollbacks, "workflow rollbacks passed follow-up"),
                    metric("Standalone demo rollbacks", len(failures_seen), "Separate recovery demo history")],
        "tables": [
            Table(title="Simulated workflow outcomes", columns=["Mode", "Kept", "Recovered", "Recovery unconfirmed"],
                  rows=[[key.capitalize(), row["kept"], row["recovered"], row["unconfirmed"]]
                        for key, row in sorted(modes.items())]),
            Table(title="Standalone recovery demo", columns=["Recorded at (UTC)", "Scenario", "Synthetic latency (ms)", "Follow-up passed"],
                  rows=[[row.recorded_at, row.scenario, row.latency_ms, "Yes" if row.recovery_passed else "No"]
                        for row in failures_seen]),
        ],
        "trend": [],
        "notices": [f"The selected window filters the newest {WORKFLOW_LIMIT} workflow runs by start time and the newest 25 standalone demo rollbacks.",
                    "Synthetic probes cannot measure live service availability or elapsed recovery time."],
    }


def ipsec_analytics(path: Path) -> dict:
    notices = [
        "Measured in a disposable Docker lab using the same client, server, and HTTP request in both modes.",
        "Success means HTTP 200 with a complete response. Median and nearest-rank p95 use successful requests only. Warm-ups are excluded.",
    ]
    snapshot = {"metrics": [], "tables": [], "trend": [], "notices": notices}
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        validate_report(report)
    except FileNotFoundError:
        notices.append("No benchmark report yet. Run python -m src.workload.ipsec_benchmark from the repository root.")
        return snapshot
    labels = ("IPsec off", "IPsec on")
    results = [summarize(report[key]) for key in ("off_ms", "on_ms")]
    rows = [[label, attempts, successes, round(rate, 3),
             round(p50, 3) if p50 is not None else None, round(p95, 3) if p95 is not None else None]
            for label, (attempts, successes, rate, p50, p95) in zip(labels, results)]
    snapshot["tables"] = [
        Table(title="IPsec latency and success", columns=["Mode", "Samples", "HTTP 200", "Success (%)", "Median (ms)", "p95 (ms)"], rows=rows),
        Table(title="ESP evidence during measured requests", columns=["Direction", "Packets added", "Bytes added"],
              rows=[[label, report["esp"][key]["packets"], report["esp"][key]["bytes"]]
                    for label, key in (("Client to server", "client_to_server"), ("Server to client", "server_to_client"))]),
    ]
    for label, column in (("Median latency change", 3), ("p95 latency change", 4)):
        plain, protected = (result[column] for result in results)
        if plain is not None and protected is not None:
            snapshot["metrics"].append(metric(label, round(protected - plain, 3), "IPsec on minus IPsec off", "ms"))
    snapshot["latest_at"] = report["completed_at"]
    return snapshot


def _timing_stats(values: list[float]) -> list[float | None]:
    if not values:
        return [None, None, None]
    p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1]
    return [round(value, 3) for value in (mean(values), median(values), p95)]


def response_analytics(path: Path) -> dict:
    notices = [
        "Replay times seven detectors and validated deterministic decisions using offline observations.",
        "Docker measures an HTTP-only health check and unpause in a disposable lab. Recovery starts at the failed HTTP check and ends at the first confirmed HTTP 200.",
        "Sampled HTTP success includes the deliberate outage probes. Unconfirmed recoveries count against recovery success and have no recovery duration.",
    ]
    snapshot = {"metrics": [], "tables": [], "trend": [], "notices": notices}
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        validate_response_report(report)
    except FileNotFoundError:
        notices.append("No benchmark report yet. Run python -m src.workload.defense_response_benchmark from the repository root.")
        return snapshot
    replay = report["replay"]
    docker = report["docker"]
    recovered = [trial["recovery_ms"] for trial in docker if trial["recovery_ms"] is not None]
    # Each trial has a verified baseline and deliberate failed probe before the recorded follow-ups.
    checks = 2 * len(docker) + sum(len(trial["follow_up"]) for trial in docker)
    successes = len(docker) + sum(sum(trial["follow_up"]) for trial in docker)
    snapshot["metrics"] = [
        ratio("Replay false positives", sum(row["benign_alerted"] for row in replay),
              sum(row["trials"] for row in replay), "benign controls alerted"),
        ratio("Docker recovery success", len(recovered), len(docker), "trials recovered"),
        ratio("Docker sampled HTTP success", successes, checks, "requests returned HTTP 200"),
    ]
    replay_rows = []
    for row in replay:
        for stage, key in (("Detection", "detection_ms"), ("Decision", "decision_ms")):
            values = row[key]
            replay_rows.append([row["attack_class"], stage, row["trials"], len(values), *_timing_stats(values)])
    stages = [
        ("Docker pause", [trial["pause_ms"] for trial in docker]),
        ("Failed HTTP health check", [trial["health_probe_ms"] for trial in docker]),
        ("Rollback (Docker unpause)", [trial["rollback_ms"] for trial in docker]),
        ("HTTP recovery (failed check to HTTP 200)", recovered),
    ]
    snapshot["tables"] = [
        Table(title="Offline replay timing by detector",
              columns=["Class", "Stage", "Trials", "Timed samples", "Mean (ms)", "Median (ms)", "p95 (ms)"],
              rows=replay_rows),
        Table(title="Measured Docker response timing",
              columns=["Stage", "Trials", "Timed samples", "Mean (ms)", "Median (ms)", "p95 (ms)"],
              rows=[[label, len(docker), len(values), *_timing_stats(values)] for label, values in stages]),
    ]
    snapshot["latest_at"] = report["completed_at"]
    return snapshot


def tunnel_recovery_analytics(path: Path) -> dict:
    notices = [
        "Each trial restarts the server peer in a disposable Docker lab. Recovery requires HTTP 200 and increasing ESP packet and byte counters in both directions.",
        "Observed downtime runs from the start of the first failed HTTP probe to verified recovery. It is an estimate based on probes. Post-restart recovery starts when Docker returns.",
        "If no failed probe is sampled, observed downtime is unavailable. Results measure the benchmark runner's repair and verification cadence.",
    ]
    snapshot = {"metrics": [], "tables": [], "trend": [], "notices": notices}
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        validate_tunnel_recovery_report(report)
    except FileNotFoundError:
        notices.append("No benchmark report yet. Run python -m src.workload.tunnel_recovery_benchmark from the repository root.")
        return snapshot
    trials = report["trials"]
    attempted = len(trials)
    recovered = sum(trial["esp"] is not None for trial in trials)
    snapshot["metrics"] = [
        ratio("Verified tunnel recovery", recovered, attempted, "attempted trials recovered"),
        metric("Trials attempted", attempted, f"{report['requested_trials']} planned"),
        metric("Failed HTTP probes", sum(trial["failed_probes"] for trial in trials), "while Docker restarted"),
    ]
    stages = [
        ("Docker restart", "restart_ms"),
        ("Observed downtime", "downtime_ms"),
        ("Post-restart recovery", "recovery_ms"),
        ("Restart to verified HTTP", "restart_to_verified_ms"),
    ]
    timing_rows = []
    for label, key in stages:
        times = [trial[key] for trial in trials if trial[key] is not None]
        timing_rows.append([label, len(times), *_timing_stats(times)])
    trial_rows = []
    for index, trial in enumerate(trials, 1):
        esp = trial["esp"]
        increments = [
            f"+{entry['packets']} packets, +{entry['bytes']} bytes"
            for entry in (esp[name] for name in ("client_to_server", "server_to_client"))
        ] if esp else [None, None]
        trial_rows.append([
            index, "Verified" if esp else "Unconfirmed", "Reapplied" if trial["reapplied"] else "Retained",
            trial["failed_probes"],
            *(round(trial[key], 3) if trial[key] is not None else None for _, key in stages),
            *increments,
        ])
    snapshot["tables"] = [
        Table(title="Tunnel recovery timing",
              columns=["Stage", "Timed samples", "Mean (ms)", "Median (ms)", "p95 (ms)"],
              rows=timing_rows),
        Table(title="Docker restart trials",
              columns=["Trial", "Protected HTTP", "Managed IPsec", "Failed probes",
                       "Restart (ms)", "Downtime (ms)", "Post-restart (ms)", "Restart to verified (ms)",
                       "Client to server ESP", "Server to client ESP"],
              rows=trial_rows),
    ]
    snapshot["latest_at"] = report["completed_at"]
    return snapshot


def load_analytics(source: str, hours: int, *, events: Path, detectors: Path, ablation: Path,
                   workflows: Path, failures: Path, now: float, ipsec: Path = IPSEC_REPORT_PATH,
                   response: Path = RESPONSE_REPORT_PATH,
                   tunnel_recovery: Path = TUNNEL_RECOVERY_REPORT_PATH) -> dict:
    if source == "live" and hours in WINDOWS:
        return live_analytics(events, now, hours)
    if source == "replay":
        return replay_analytics(detectors, ablation)
    if source == "simulated" and hours in WINDOWS:
        return simulated_analytics(workflows, failures, now, hours)
    if source == "ipsec":
        return ipsec_analytics(ipsec)
    if source == "response":
        return response_analytics(response)
    if source == "tunnel-recovery":
        return tunnel_recovery_analytics(tunnel_recovery)
    raise ValueError("Choose a supported analytics source and time window.")

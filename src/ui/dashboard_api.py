"""Local JSON API for the React dashboard."""
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path

from flask import Flask, Response, jsonify
from jsonschema import ValidationError

from src.ui.event_normalizer import METRICS, NormalizedAlert, feed_records
from src.ui.dashboard_workflows import (
    MAX_ALERTS, SIMULATIONS, create_workflows, feed_alert, public_preview,
)
from src.ui.defense_workflow import simulation
from src.ui.replay import REPLAY_CLASSES, preview_replay, replay_alert

ROOT = Path(__file__).resolve().parents[2]
METHOD_NAMES = {
    "rule_only": "Rule-only",
    "vector_top_k": "Vector top-k",
    "diverse_symbolic": "SERA-IDS",
}


def public_alert(event: NormalizedAlert, alert_id: str) -> dict:
    """Publish the normalized evidence fields used by the dashboard."""
    stamp = event["timestamp"]
    try:
        timestamp = datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp is not None else None
    except (OverflowError, ValueError, OSError):
        timestamp = None
    metric = event["metric_value"]
    return {
        "id": alert_id,
        "attack_class": event["attack_class"],
        "severity": event["severity"],
        "technique": event["mitre_technique"],
        "source": event["src_ip"] or event["src_mac"],
        "metric_name": event["metric_name"],
        "metric_value": metric if isinstance(metric, (int, float)) and math.isfinite(metric) else None,
        "timestamp": timestamp,
    }


def recent_alerts(path: Path) -> list[dict]:
    """Scan a bounded slice, ignoring incomplete lines and recorded replays."""
    alerts = []
    seen = set()
    for offset, record in feed_records(path):
        pair = feed_alert(offset, record)
        if not pair:
            continue
        ref, event = pair
        if ref in seen:
            continue
        seen.add(ref)
        alerts.append(public_alert(event, ref))
        if len(alerts) == MAX_ALERTS:
            break
    return alerts


def object_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def detector_rows(path: Path) -> list[dict]:
    classes = object_file(path)["classes"]
    if not isinstance(classes, dict):
        raise ValueError("Expected detector classes")
    rows = []
    for name, stats in classes.items():
        if name not in METRICS:
            continue
        hits, trials = stats["hits"], stats["trials"]
        recall, latency = stats["recall_pct"], stats["replay_mttd_ms"]
        if (
            type(hits) is not int or type(trials) is not int or not 0 <= hits <= trials
            or not 0 <= recall <= 100 or not math.isfinite(latency) or latency < 0
        ):
            raise ValueError("Invalid detector summary")
        rows.append({"attack_class": name, "hits": hits, "trials": trials,
                     "recall_pct": recall, "replay_mttd_ms": latency})
    return rows


def ablation_summary(path: Path) -> dict:
    report = object_file(path)
    count = report["case_count"]
    if type(count) is not int or count <= 0:
        raise ValueError("Expected a positive case count")
    methods = []
    for key, name in METHOD_NAMES.items():
        correct = report["methods"][key]["summary"]["guarded_response_correct"]
        if type(correct) is not int or not 0 <= correct <= count:
            raise ValueError("Invalid method summary")
        methods.append({"name": name, "correct": correct})
    return {"case_count": count, "methods": methods}


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        EVENTS=Path(os.getenv("AEGIS_EVENTS_FILE", ROOT / "logs/aegis_events.jsonl")),
        TOPOLOGY=ROOT / "data/topology_graph.json",
        DETECTORS=Path(os.getenv("AEGIS_BENCHMARK_FILE", ROOT / "logs/extended_benchmark.json")),
        TUNNEL_RECOVERY_BENCHMARK=Path(os.getenv(
            "AEGIS_TUNNEL_RECOVERY_BENCHMARK_FILE", ROOT / "logs/tunnel-recovery-benchmark.json",
        )),
        RESPONSE_BENCHMARK=Path(os.getenv("AEGIS_RESPONSE_BENCHMARK_FILE", ROOT / "logs/defense-response-benchmark.json")),
        IPSEC_BENCHMARK=Path(os.getenv("AEGIS_IPSEC_BENCHMARK_FILE", ROOT / "logs/ipsec-benchmark.json")),
        ABLATION=Path(os.getenv("AEGIS_SERA_ABLATION_FILE", ROOT / "logs/sera_ablation.json")),
    )

    app.config.update(
        ADAPTIVE=app.config["EVENTS"].with_name("adaptive_rates.json"),
        RULES=ROOT / "data/raw_rules",
        REVIEWS=Path(os.getenv("AEGIS_REVIEWS_FILE", ROOT / "logs/decision_reviews.db")),
        FAILURES=Path(os.getenv("AEGIS_FAILURE_HISTORY_FILE", ROOT / "logs/recovery_failures.db")),
        DEFENSE_WORKFLOWS=Path(os.getenv("AEGIS_DEFENSE_WORKFLOWS_FILE", ROOT / "logs/defense_workflows.db")),
        EVALUATIONS=Path(os.getenv("AEGIS_EVALUATIONS_FILE", ROOT / "logs/evaluations.db")),
    )
    app.register_blueprint(create_workflows())

    @app.after_request
    def disable_cache(response: Response) -> Response:
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/health")
    def health() -> Response:
        return jsonify(status="ok")

    @app.get("/api/incidents")
    def incidents() -> Response | tuple[Response, int]:
        try:
            return jsonify(alerts=recent_alerts(app.config["EVENTS"]), feed_status="ready")
        except FileNotFoundError:
            return jsonify(alerts=[], feed_status="waiting")
        except OSError:
            app.logger.warning("Could not read the lab event feed", exc_info=True)
            return jsonify(error="Could not read the lab event feed."), 503

    @app.get("/api/topology")
    def topology() -> Response | tuple[Response, int]:
        try:
            data = object_file(app.config["TOPOLOGY"])
            node_fields = ("id", "hostname", "role", "can_block_ip")
            edge_fields = ("src", "dst", "label")
            return jsonify(
                nodes=[{field: node[field] for field in node_fields} for node in data["nodes"]],
                edges=[{field: edge[field] for field in edge_fields} for edge in data["edges"]],
            )
        except (OSError, KeyError, ValueError, TypeError):
            app.logger.warning("Could not read the lab topology", exc_info=True)
            return jsonify(error="Could not read the lab topology."), 503

    @app.get("/api/benchmarks")
    def benchmarks() -> Response:
        results = {}
        for label, (reader, config, empty) in {
            "detectors": (detector_rows, "DETECTORS", []),
            "ablation": (ablation_summary, "ABLATION", None),
        }.items():
            try:
                results[label] = reader(app.config[config])
            except (OSError, KeyError, ValueError, TypeError):
                results[label] = empty
        return jsonify(results)

    @app.get("/api/replays/<attack_class>")
    def replay(attack_class: str) -> Response | tuple[Response, int]:
        if attack_class not in REPLAY_CLASSES:
            return jsonify(error="This detector has no saved replay fixture."), 404
        try:
            event = replay_alert(attack_class)
            result = preview_replay(event)
        except (OSError, ValueError, KeyError, ValidationError):
            app.logger.warning("Saved replay failed validation: %s", attack_class, exc_info=True)
            return jsonify(error="Saved replay could not be loaded or validated."), 422
        return jsonify(
            alert=public_alert(event, event["incident_id"]),
            status=result["status"], reason=result["reason"],
            actions=[item["action"] for item in result["mitigations"]],
            mode="dry_run",
        )

    @app.get("/api/simulations/<attack_class>")
    def simulated_observation(attack_class: str) -> Response | tuple[Response, int]:
        if attack_class not in SIMULATIONS:
            return jsonify(error="Choose an ARP or TCP observation."), 404
        event, preview = simulation(attack_class)
        return jsonify(alert=public_alert(event, event["raw_payload"]["alert_id"]),
                       **public_preview(preview), mode="dry_run", source="simulation")

    return app

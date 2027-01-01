"""Investigation, demonstration, and lab health routes for the React dashboard."""
from collections import OrderedDict
from dataclasses import asdict
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
import json
from secrets import token_urlsafe
import sqlite3
from threading import Lock
import time

from flask import Blueprint, abort, current_app, jsonify, request, send_file
from jsonschema import ValidationError

from src.enforcer.defenses import DEFENSE_CLASSES
from src.memory.decision_reviews import NOTE_LIMIT, VERDICTS, export_evidence, load_reviews, save_review
from src.memory.defense_impact import simulate_impact
from src.memory.failure_history import DemoFailure, load_demo_failures, save_demo_failure
from src.memory.network_graph import NetworkGraph
from src.sensor.adaptive import WARMUP
from src.sensor.health import coverage_path, sensor_health
from src.sensor.packet_engine import MAC_FLOOD_THRESHOLD, UDP_RATE_THRESHOLD
from src.ui.ablation_view import load_ablation_report
from src.ui.adaptive_view import comparison, example_windows, read_snapshot
from src.ui.correlation_view import guided_replay
from src.ui.counterfactual import compare_responses
from src.ui.decision_comparison import compare_decisions
from src.ui.decision_review_view import decisions_for
from src.ui.defense_workflow import (
    MODES, SIMULATIONS, WorkflowConflict, decide_run, public_run, recent_runs, save_run, saved_observation, start_run, start_saved_run,
)
from src.ui.evaluation_center import evaluation_history, run_evaluation
from src.ui.event_normalizer import feed_records, read_alert
from src.ui.forensic_audit import (
    MAX_CHECKPOINT_BYTES, audit_path, export_json, load_archive, parse_checkpoint,
    recent_seals, save_seal, verify_archive,
)
from src.ui.incident_correlation import correlate
from src.ui.live_topology import DockerTopologyCache, topology_snapshot
from src.ui.network_risk import WINDOW_HOURS, network_risk
from src.ui.decision_comparison import knowledge_path
from src.ui.knowledge_workflow import change_knowledge, knowledge_snapshot
from src.ui.incident_evidence import identifier, incident_event, load_rule_catalog, matching_rules, related_events
from src.ui.incident_playback import build_playback
from src.ui.incident_reports import FORMATS, build_report, render_report
from src.ui.recovery_demo import DEMO_POLICY_ID, SCENARIOS, run_recovery_demo
from src.ui.replay import REPLAY_CLASSES, preview_replay
from src.agents.providers import metrics as provider_metrics
from src.ui.security_analytics import WINDOWS, load_analytics
from src.ui.security_history import WINDOWS as HISTORY_WINDOWS, benchmark_trends, incident_trends
from src.ui.research_report import BENCHMARK_CONFIG, FORMATS as RESEARCH_FORMATS, build_research_report, export_research_report
from src.ui.threat_forecast import load_forecast
from src.workload import defense_effectiveness, ipsec_evidence, tunnel_health

MAX_ALERTS = 100
LOCAL_UI_ORIGINS = {
    f"http://{host}:{port}" for host in ("localhost", "127.0.0.1") for port in (5173, 4173)
}


def feed_alert(offset: int, record: dict):
    event = read_alert(record)
    if not event:
        return None
    raw = event["raw_payload"]
    if raw.get("replay") or (raw.get("source") == "fixture" and raw.get("replay") is not False):
        return None
    return identifier(raw.get("alert_id")) or f"LOG-{offset}", event


def investigation(scope: str, ref: str, *, include_preview: bool = True):
    events = []
    replay_mode = scope != "live"
    if (scope == "fixture" and ref in REPLAY_CLASSES) or (scope == "simulation" and ref in SIMULATIONS):
        alert, preview = saved_observation(scope, ref)
    elif scope == "live" and identifier(ref):
        alert = None
        for offset, record in feed_records(current_app.config["EVENTS"]):
            pair = feed_alert(offset, record)
            if pair and pair[0] == ref and alert is None:
                alert = pair[1]
            if event := incident_event(record):
                events.append(event)
        if alert is None:
            abort(404, description="The selected alert is outside the current feed.")
        events = related_events(identifier(alert["raw_payload"].get("alert_id")), reversed(events))
        preview = preview_replay(alert) if include_preview and alert["attack_class"] in DEFENSE_CLASSES else None
    else:
        abort(404, description="Unknown incident selection.")
    rules = matching_rules(alert, load_rule_catalog(current_app.config["RULES"]))
    decisions = decisions_for(alert, replay_mode, preview, events, rules)
    return alert, preview, events, rules, decisions


def public_preview(preview: dict | None) -> dict | None:
    if not preview:
        return None
    return {
        "status": preview["status"],
        "reason": preview.get("reason"),
        "actions": [item["action"] for item in preview.get("mitigations", [])],
        "ipsec_proposed": preview.get("ipsec_proposed", False),
    }


def observation_json(observation: ipsec_evidence.Observation) -> dict:
    rows = []
    advancing = set()
    for association in sorted(observation.before.keys() | observation.after.keys()):
        before = observation.before.get(association)
        after = observation.after.get(association)
        delta = after.increase_from(before) if before and after else None
        direction = ("Client → Server" if association.source == ipsec_evidence.CLIENT_IP
                     else "Server → Client")
        if delta and delta.bytes > 0 and delta.packets > 0:
            advancing.add(direction)
        rows.append({
            "direction": direction, "spi": f"0x{association.spi:08x}", "mode": association.mode,
            "before": asdict(before) if before else None, "after": asdict(after) if after else None,
            "delta": asdict(delta) if delta else None,
        })
    return {"http_status": observation.http_status, "latency_ms": observation.latency_ms,
            "observed_at": observation.observed_at, "rows": rows, "advancing": len(advancing)}


def monitor_json(monitor: tunnel_health.Monitor) -> dict:
    sample = monitor.last
    repair = monitor.last_recovery
    return {
        "armed": monitor.armed, "confirming": monitor.missing_since is not None,
        "checked": monitor.checked, "attempts": monitor.attempts,
        "status": sample.status if sample else None, "detail": sample.detail if sample else None,
        "evidence": observation_json(sample.verification.observation)
        if sample and sample.verification else None,
        "repair": {"mode": repair.mode, "outcome": repair.outcome, "finished": repair.finished,
                   "elapsed_ms": repair.elapsed_ms} if repair else None,
    }


def serialize_review(review) -> dict:
    return {**asdict(review), "id": review.decision.decision_id}


def scenario_from(data) -> str:
    scenario = data.get("scenario")
    if not isinstance(scenario, str) or scenario not in SCENARIOS:
        abort(400, description="Choose a supported recovery scenario.")
    return scenario


def create_workflows() -> Blueprint:
    api = Blueprint("workflows", __name__, url_prefix="/api")
    monitors: OrderedDict[str, tuple[float, tunnel_health.Monitor]] = OrderedDict()
    monitor_lock = Lock()
    topology_cache = DockerTopologyCache()

    @api.before_request
    def guard_json_actions():
        if request.method == "POST":
            if request.endpoint == "workflows.verify_audit_seal":
                request.max_content_length = MAX_CHECKPOINT_BYTES * 4
            if not request.is_json:
                abort(415, description="Send a JSON request.")
            origin = request.headers.get("Origin")
            if origin and origin not in LOCAL_UI_ORIGINS | {request.host_url.rstrip("/")}:
                abort(403, description="Open the local dashboard to use this action.")
            if not isinstance(request.get_json(), dict):
                abort(400, description="Expected a JSON object.")

    @api.errorhandler(Exception)
    def workflow_error(error):
        from werkzeug.exceptions import HTTPException

        if isinstance(error, HTTPException):
            return jsonify(error=error.description), error.code
        if isinstance(error, (OSError, ValueError, KeyError, sqlite3.Error, ValidationError, ipsec_evidence.EvidenceError)):
            current_app.logger.warning("Dashboard workflow failed", exc_info=True)
            return jsonify(error="This workflow could not read its data or complete its check."), 503
        raise error

    def evaluate_workflow(scope: str, ref: str, mode: str, scenario: str | None):
        config = current_app.config
        if (scope == "fixture" and ref in REPLAY_CLASSES) or (scope == "simulation" and ref in SIMULATIONS):
            return start_saved_run(ref, mode, scenario, rules=config["RULES"], topology=config["TOPOLOGY"])
        alert, preview, events, rules, _ = investigation(scope, ref, include_preview=False)
        alert_id = identifier(alert["raw_payload"].get("alert_id")) or ref
        return start_run(scope=scope, ref=ref, mode=mode, scenario=scenario, alert=alert,
                         alert_id=alert_id, rules=rules, preview=preview,
                         topology=NetworkGraph(config["TOPOLOGY"]), events=events)

    @api.get("/defense-workflows")
    def workflow_history():
        return jsonify(runs=recent_runs(current_app.config["DEFENSE_WORKFLOWS"]))

    @api.post("/defense-workflows")
    def workflow_start():
        data = request.get_json()
        scope, ref, mode, scenario = (data.get(key) for key in ("scope", "ref", "mode", "scenario"))
        if scope not in ("live", "fixture", "simulation") or not identifier(ref) or mode not in MODES:
            abort(400, description="Choose a supported alert source, incident, and workflow mode.")
        if scope == "live" and mode != "monitor":
            abort(400, description="Recorded lab alerts support Monitor Only.")
        if mode == "monitor":
            scenario = None
        else:
            scenario = scenario_from(data)
        run = evaluate_workflow(scope, ref, mode, scenario)
        save_run(current_app.config["DEFENSE_WORKFLOWS"], run)
        return jsonify(run=public_run(run)), 201

    @api.post("/defense-workflows/<run_id>/decision")
    def workflow_decision(run_id: str):
        data = request.get_json()
        decision = data.get("decision")
        if not identifier(run_id) or decision not in ("approve", "reject"):
            abort(400, description="Choose Approve simulation or Decline.")
        if decision == "approve" and data.get("confirm") is not True:
            abort(400, description="Confirm approval for this run.")

        def recheck(run):
            return evaluate_workflow(run["scope"], run["ref"], "assisted", run["scenario"])

        try:
            run = decide_run(current_app.config["DEFENSE_WORKFLOWS"], run_id, decision, recheck)
        except WorkflowConflict as exc:
            abort(409, description=str(exc))
        return jsonify(run=public_run(run))

    @api.get("/evaluation")
    def evaluation_runs():
        return jsonify(runs=evaluation_history(current_app.config["EVALUATIONS"]))

    @api.post("/evaluation")
    def evaluation_run():
        if request.get_json():
            abort(400, description="The offline evaluation uses a fixed profile.")
        return jsonify(run=run_evaluation(current_app.config["EVALUATIONS"], current_app.config["RULES"])), 201

    @api.get("/history/incidents")
    def historical_incidents():
        days = request.args.get("days", "30")
        if days not in {str(value) for value in HISTORY_WINDOWS}:
            abort(400, description="Choose a 7, 30, or 90 day incident window.")
        return jsonify(incident_trends(current_app.config["EVENTS"], int(days), now=time.time()))

    @api.get("/history/benchmarks/<kind>")
    def historical_benchmarks(kind: str):
        if kind not in BENCHMARK_CONFIG:
            abort(404, description="Unknown benchmark.")
        return jsonify(benchmark_trends(current_app.config[BENCHMARK_CONFIG[kind]], kind))

    @api.get("/research-report")
    def research_report():
        days = request.args.get("days", "30")
        file_format = request.args.get("format")
        if days not in {str(value) for value in HISTORY_WINDOWS}:
            abort(400, description="Choose a 7, 30, or 90 day incident window.")
        if file_format is not None and file_format not in RESEARCH_FORMATS:
            abort(400, description="Choose PDF or JSON.")
        config = current_app.config
        reports = {kind: config[key] for kind, key in BENCHMARK_CONFIG.items()}
        report = build_research_report(config["EVENTS"], reports, int(days), now=time.time())
        if file_format is None:
            return jsonify(report)
        try:
            content, mime, filename = export_research_report(report, file_format)
        except ImportError:
            abort(503, description="PDF export requires ReportLab. Install the project requirements or choose JSON.")
        return send_file(BytesIO(content), mimetype=mime, as_attachment=True, download_name=filename)

    @api.get("/provider-status")
    def provider_status():
        return jsonify(provider_metrics.snapshot())

    @api.get("/sensor-health")
    def capture_health():
        return jsonify(sensor_health(coverage_path(current_app.config["EVENTS"]), now=time.time()))

    @api.get("/threat-forecast")
    def threat_forecast():
        config = current_app.config
        return jsonify(load_forecast(config["EVENTS"], NetworkGraph(config["TOPOLOGY"]), now=time.time()))

    @api.get("/analytics")
    def analytics():
        source = request.args.get("source", "live")
        hours = request.args.get("hours", "168")
        if source not in ("live", "replay", "simulated", "ipsec", "response", "tunnel-recovery") or hours not in {str(value) for value in WINDOWS}:
            abort(400, description="Choose a supported analytics source and time window.")
        config = current_app.config
        result = load_analytics(source, int(hours), events=config["EVENTS"], detectors=config["DETECTORS"],
                                ablation=config["ABLATION"], workflows=config["DEFENSE_WORKFLOWS"],
                                failures=config["FAILURES"], now=time.time(), ipsec=config["IPSEC_BENCHMARK"],
                                response=config["RESPONSE_BENCHMARK"],
                                tunnel_recovery=config["TUNNEL_RECOVERY_BENCHMARK"])
        return jsonify(source=source, **result)

    @api.get("/topology/risk")
    def risk_heatmap():
        source = request.args.get("source", "saved")
        phase = request.args.get("phase", "observed")
        hours = request.args.get("hours", "24")
        if (source not in ("saved", "recorded") or phase not in ("observed", "modeled")
                or hours not in {str(window) for window in WINDOW_HOURS}
                or source == "recorded" and phase == "modeled"):
            abort(400, description="Choose a supported risk source, window and view.")
        config = current_app.config
        return jsonify(network_risk(config["EVENTS"], NetworkGraph(config["TOPOLOGY"]),
                                    source=source, hours=int(hours), phase=phase, now=time.time()))

    @api.get("/topology/live")
    def live_topology():
        graph = NetworkGraph(current_app.config["TOPOLOGY"])
        path = current_app.config["EVENTS"]
        try:
            alerts = [pair for offset, record in feed_records(path) if (pair := feed_alert(offset, record))]
            feed_state = "Ready"
        except FileNotFoundError:
            alerts, feed_state = [], "Waiting for events"
        except OSError:
            alerts, feed_state = [], "Unavailable"
        return jsonify(**topology_snapshot(graph, alerts, topology_cache.read(), time.time()),
                       feed_state=feed_state)

    @api.get("/activity")
    def activity():
        rows = []
        path = current_app.config["EVENTS"]
        if path.exists():
            for offset, record in feed_records(path):
                if event := incident_event(record):
                    rows.append({key: event[key] for key in ("stage", "timestamp", "policy_id", "details", "alert_ref")})
                elif pair := feed_alert(offset, record):
                    ref, alert = pair
                    stamp = alert["timestamp"]
                    date = datetime.fromtimestamp(stamp, timezone.utc) if stamp and 0 <= stamp < 253402300800 else None
                    rows.append({"stage": "Sensor", "timestamp": date, "policy_id": None,
                                 "details": alert["attack_class"], "alert_ref": ref})
                if len(rows) >= 30:
                    break
        return jsonify(rows=rows)

    @api.get("/adaptive")
    def adaptive():
        example = request.args.get("source") == "example"
        if example:
            ended, windows = None, example_windows()
        else:
            try:
                ended, windows = read_snapshot(current_app.config["ADAPTIVE"])
            except FileNotFoundError:
                return jsonify(windows=[], state="waiting")
        limits = {"udp": UDP_RATE_THRESHOLD, "mac": MAC_FLOOD_THRESHOLD}
        return jsonify(windows=[
            {key: {**window[key], "comparison": comparison(window[key], fixed)}
             for key, fixed in limits.items()} for window in windows
        ], limits=limits, warmup=WARMUP, ended_at=ended,
            state="example" if example else "stale" if not -2 <= time.time() - ended <= 5 else "live")

    @api.get("/correlation")
    def correlation():
        seconds = request.args.get("window", 60, type=int)
        if seconds not in (10, 60, 300):
            abort(400, description="Choose a correlation window of 10, 60, or 300 seconds.")
        guided = request.args.get("source") == "guided"
        if guided:
            alerts = guided_replay()
        else:
            alerts = []
            path = current_app.config["EVENTS"]
            if path.exists():
                for offset, record in feed_records(path):
                    if pair := feed_alert(offset, record):
                        alerts.append(pair[1])
                        if len(alerts) >= MAX_ALERTS:
                            break
        graph = NetworkGraph(current_app.config["TOPOLOGY"])
        cases = correlate(alerts, graph, replay_enabled=guided, window_seconds=seconds)
        fixture_by_ref = {alert["raw_payload"]["alert_id"]: alert["attack_class"] for alert in alerts} if guided else {}
        return jsonify(cases=[
            {**asdict(case), "severity": case.severity, "duration": case.duration, "classes": case.classes,
             "stages": [{**asdict(stage), "selection": fixture_by_ref.get(stage.ref, stage.ref)}
                        for stage in case.stages]}
            for case in cases
        ])

    def audit_selection(scope: str, ref: str) -> Path:
        if not ((scope == "fixture" and ref in REPLAY_CLASSES) or (scope == "simulation" and ref in SIMULATIONS)
                or (scope == "live" and identifier(ref))):
            abort(404, description="Choose an incident to audit.")
        return audit_path(current_app.config["EVENTS"])

    def selected_audit(scope: str, ref: str, audit_id: str):
        archive = load_archive(audit_selection(scope, ref), scope, ref, audit_id)
        if archive is None:
            abort(404, description="The selected audit seal was not found.")
        return archive

    @api.route("/incident-audit/<scope>/<ref>", methods=["GET", "POST"])
    def incident_audit(scope: str, ref: str):
        path = audit_selection(scope, ref)
        if request.method == "GET":
            return jsonify(seals=recent_seals(path, scope, ref))
        alert, preview, events, rules, _ = investigation(scope, ref)
        origin = {"fixture": "replay", "simulation": "simulated"}.get(scope, "live")
        report = build_report(alert, origin, ref=ref if scope == "live" else None,
                              rules=rules, preview=preview, events=events)
        return jsonify(seal=save_seal(path, scope, ref, report)), 201

    @api.get("/incident-audit/<scope>/<ref>/<audit_id>")
    def export_audit_seal(scope: str, ref: str, audit_id: str):
        archive = selected_audit(scope, ref, audit_id)
        kind = request.args.get("format", "bundle")
        if kind not in ("bundle", "checkpoint"):
            abort(400, description="Choose an audit bundle or checkpoint.")
        return send_file(BytesIO(export_json(archive[kind])), mimetype="application/json", as_attachment=True,
                         download_name=f"forensic-{kind}-{audit_id}.json")

    @api.post("/incident-audit/<scope>/<ref>/<audit_id>/verify")
    def verify_audit_seal(scope: str, ref: str, audit_id: str):
        archive = selected_audit(scope, ref, audit_id)
        raw_checkpoint = request.get_json().get("checkpoint")
        checkpoint = None
        if raw_checkpoint is not None:
            if not isinstance(raw_checkpoint, str):
                abort(400, description="Provide a checkpoint JSON file.")
            try:
                checkpoint = parse_checkpoint(raw_checkpoint.encode("utf-8"))
            except (UnicodeError, ValueError) as exc:
                abort(400, description=str(exc))
        return jsonify(audit_id=audit_id, basis="External checkpoint" if checkpoint else "Stored checkpoint",
                       **verify_archive(archive, checkpoint))

    @api.get("/incident-report/<scope>/<ref>")
    def incident_report(scope: str, ref: str):
        file_format = request.args.get("format", "pdf").lower()
        if file_format not in FORMATS:
            abort(400, description="Choose PDF, JSON, or CSV.")
        alert, preview, events, rules, _ = investigation(scope, ref)
        origin = "replay" if scope == "fixture" else "simulated" if scope == "simulation" else "live"
        report = build_report(alert, origin, ref=ref if scope == "live" else None,
                              rules=rules, preview=preview, events=events)
        try:
            content, mime, filename = render_report(report, file_format)
        except ImportError:
            abort(503, description="PDF export requires ReportLab. Install project requirements or choose JSON or CSV.")
        return send_file(BytesIO(content), mimetype=mime, as_attachment=True, download_name=filename)

    @api.get("/investigation/<scope>/<ref>")
    def investigate(scope, ref):
        alert, preview, events, rules, decisions = investigation(scope, ref)
        origin = {"fixture": "replay", "simulation": "simulated"}.get(scope, "live")
        report = build_report(alert, origin, ref=ref if scope == "live" else None, rules=rules,
                              preview=preview, events=events)
        try:
            graph = NetworkGraph(current_app.config["TOPOLOGY"]).graph
            nodes = [dict(data, id=node) for node, data in graph.nodes(data=True)]
        except (OSError, ValueError, KeyError, TypeError):
            nodes = []
        return jsonify(playback=build_playback(report, nodes), rules=rules, preview=public_preview(preview), events=[
            {key: event[key] for key in ("stage", "timestamp", "policy_id", "details", "rule_ids")}
            for event in events
        ], decisions=[{**asdict(decision), "id": decision.decision_id} for decision in decisions])

    @api.route("/decision-comparison/<scope>/<ref>", methods=["GET", "POST"])
    def decision_comparison(scope: str, ref: str):
        run_llm = request.method == "POST"
        if run_llm and request.get_json().get("run_llm") is not True:
            abort(400, description="Confirm the request to run LLM triage.")
        alert, _, events, _, _ = investigation(scope, ref, include_preview=False)
        return jsonify(compare_decisions(alert, scope, events, run_llm=run_llm))

    @api.get("/counterfactual/<scope>/<ref>")
    def counterfactual(scope: str, ref: str):
        if not ((scope == "fixture" and ref in REPLAY_CLASSES) or (scope == "simulation" and ref in SIMULATIONS)):
            abort(404, description="Choose a saved detector observation.")
        return jsonify(compare_responses(scope, ref, NetworkGraph(current_app.config["TOPOLOGY"])))

    @api.get("/impact")
    def impact():
        graph = NetworkGraph(current_app.config["TOPOLOGY"])
        mode = request.args.get("mode")
        if mode == "isolation":
            node = graph.get_node(request.args.get("source", ""))
            if not node:
                abort(400, description="Choose a source from the lab inventory.")
            proposal = {"status": "Would isolate source MAC", "target_mac": node["mac"]}
        elif mode == "proposal":
            _, preview, events, _, _ = investigation(request.args.get("scope", ""),
                                                     request.args.get("ref", ""))
            proposal = preview
            if not proposal:
                policy = next((entry for entry in reversed(events) if entry["kind"] == "policy"), None)
                if policy and any(entry["kind"] == "policy_validated" and entry["policy_id"] == policy["policy_id"]
                                  for entry in events):
                    proposal = policy["impact"]
            if not proposal:
                abort(404, description="No validated proposal is available for this incident.")
        elif mode == "baseline":
            proposal = {"status": "No change"}
        else:
            abort(400, description="Choose a comparison mode.")
        return jsonify(asdict(simulate_impact(graph, proposal)))

    @api.get("/sera-knowledge")
    def list_knowledge():
        return jsonify(knowledge_snapshot(knowledge_path(), current_app.config["REVIEWS"]))

    @api.post("/sera-knowledge")
    def update_knowledge():
        data = request.get_json()
        try:
            revision = change_knowledge(knowledge_path(), current_app.config["REVIEWS"], data.get("action"), data)
        except ValueError as exc:
            abort(400, description=str(exc))
        return jsonify(revision=revision)

    @api.get("/reviews")
    def reviews():
        rows = load_reviews(current_app.config["REVIEWS"], replay=request.args.get("feed") == "replay")
        return jsonify(reviews=[serialize_review(row) for row in rows], verdicts=VERDICTS, note_limit=NOTE_LIMIT)

    @api.post("/reviews")
    def review_save():
        data = request.get_json()
        for key in ("scope", "ref", "id", "verdict", "note"):
            if not isinstance(data.get(key), str):
                abort(400, description="Supply an incident, decision, verdict, and note.")
        if data["verdict"] not in VERDICTS or len(data["note"]) > NOTE_LIMIT:
            abort(400, description=f"Choose a verdict and use at most {NOTE_LIMIT} characters.")
        if data["scope"] in ("saved-live", "saved-replay"):
            stored = load_reviews(current_app.config["REVIEWS"], replay=data["scope"] == "saved-replay",
                                  decision_id=data["id"])
            decision = stored[0].decision if stored else None
        else:
            decisions = investigation(data["scope"], data["ref"])[-1]
            decision = next((item for item in decisions if item.decision_id == data["id"]), None)
        if decision is None:
            abort(404, description="This decision is no longer available for review.")
        saved = save_review(current_app.config["REVIEWS"], decision, data["verdict"], data["note"])
        return jsonify(review=serialize_review(saved), evidence=json.loads(export_evidence(decision, saved)))

    @api.get("/failure-history")
    def failures():
        return jsonify(failures=[{**asdict(row), "reason": row.reason}
                                for row in load_demo_failures(current_app.config["FAILURES"])])

    @api.post("/recovery-demo")
    def recovery():
        result = run_recovery_demo(scenario_from(request.get_json()))
        if (result.failure_id and result.failure_confidence is not None
                and result.post_policy["rollback_triggered"] and not result.policy_active):
            post = result.post_policy
            save_demo_failure(current_app.config["FAILURES"], DemoFailure(
                result.failure_id, result.scenario, DEMO_POLICY_ID, datetime.now(timezone.utc).isoformat(),
                post["latency_ms"], result.threshold_ms, post["icmp_ok"], post["http_ok"],
                bool(result.follow_up and result.follow_up["passed"]), result.failure_confidence,
            ))
        return jsonify(asdict(result))

    @api.post("/repeat-case")
    def repeat_case():
        scenario = scenario_from(request.get_json())
        matches = load_demo_failures(current_app.config["FAILURES"], match=(scenario, DEMO_POLICY_ID))
        match = matches[0] if matches else None
        return jsonify(scenario=scenario, recommendation="MONITOR_ONLY" if match else None,
                       match={**asdict(match), "reason": match.reason} if match else None)

    @api.get("/ablation")
    def ablation():
        try:
            return jsonify(load_ablation_report(current_app.config["ABLATION"]))
        except FileNotFoundError:
            abort(404, description="Generate the SERA-IDS ablation report to compare individual cases.")

    @api.post("/defense-effectiveness")
    def verify_defense():
        try:
            return jsonify(defense_effectiveness.run_verification())
        except defense_effectiveness.BenchmarkError as exc:
            abort(503, description=str(exc))

    @api.post("/ipsec-evidence")
    def evidence():
        observation = ipsec_evidence.collect_evidence()
        ipsec_evidence.record_dashboard_observation(current_app.config["EVENTS"], observation)
        return jsonify(observation_json(observation))

    @api.post("/tunnel")
    def tunnel():
        data = request.get_json()
        action = data.get("action")
        token = data.get("token")
        if action not in ("check", "poll", "arm", "disarm", "repair"):
            abort(400, description="Choose a supported tunnel action.")
        if token is not None and (not isinstance(token, str) or len(token) != 32):
            abort(400, description="Invalid tunnel session.")
        with monitor_lock:
            now = time.monotonic()
            while monitors and now - next(iter(monitors.values()))[0] > 45:
                monitors.popitem(last=False)
            entry = monitors.get(token)
            if entry is None:
                if action in ("repair", "arm"):
                    abort(409, description="Check tunnel health again before requesting repair.")
                token = token_urlsafe(24)
            monitor = entry[1] if entry else tunnel_health.Monitor()
            if action == "repair":
                if data.get("confirm") is not True or not monitor.last or monitor.last.status != "Incomplete":
                    abort(409, description="Confirm repair after a check reports missing managed entries.")
                monitor.tick(manual=True)
            elif action == "arm":
                if data.get("confirm") is not True:
                    abort(400, description="Confirm one automatic repair.")
                monitor.disarm()
                monitor.armed = True
            elif action == "disarm":
                monitor.disarm()
            else:
                monitor.tick(force=action == "check")
            monitors[token] = (time.monotonic(), monitor)
            monitors.move_to_end(token)
            if len(monitors) > 30:
                monitors.popitem(last=False)
            return jsonify(token=token, **monitor_json(monitor))

    return api

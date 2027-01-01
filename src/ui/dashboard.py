"""src/ui/dashboard.py
--------------------
AegisNet-AI Real-Time SOC Dashboard (Version 1.0, Step 1).

Run with:
    streamlit run src/ui/dashboard.py   # http://localhost:8501

All data is read from live log files / shared state; no LLM calls originate here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter, OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from jsonschema import ValidationError

from src.agents.orchestrator import is_monitor_only_alert
from src.enforcer.defenses import DEFENSE_CLASSES, run_defense
from src.ui.ablation_view import render_ablation
from src.ui.adaptive_view import render_adaptive
from src.ui.analytics_view import render_analytics
from src.ui.correlation_view import render_correlation
from src.ui.counterfactual_view import render_counterfactual
from src.ui.decision_comparison_view import render_decision_comparison
from src.ui.decision_review_view import render_decision_review
from src.ui.defense_impact_view import render_defense_impact
from src.ui.defense_workflow_view import render_defense_workflow
from src.ui.evaluation_view import render_evaluation
from src.ui.event_normalizer import METRICS, observation_node, read_alert, tail_records
from src.ui.failure_history_view import render_failure_history
from src.ui.forensic_audit_view import render_forensic_audit
from src.ui.knowledge_view import render_knowledge_base
from src.ui.incident_evidence import identifier, incident_event, load_rule_catalog, matching_rules, related_events
from src.ui.incident_report_view import render_report_download
from src.ui.incident_playback import build_playback
from src.ui.incident_playback_view import render_playback
from src.ui.incident_reports import build_report
from src.ui.ipsec_evidence_view import render_ipsec_evidence
from src.ui.tunnel_health_view import render_tunnel_health
from src.ui.recovery_demo import render_recovery_demo
from src.ui.replay import REPLAY_CLASSES, preview_replay, replay_alert

# ---------------------------------------------------------------------------
# Page configuration (MUST be first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AegisNet-AI - SOC Dashboard",
    page_icon="shield",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Constants / paths
# ---------------------------------------------------------------------------
TOPOLOGY_PATH = _REPO_ROOT / "data" / "topology_graph.json"
TUNNEL_RECOVERY_BENCHMARK_PATH = Path(os.environ.get(
    "AEGIS_TUNNEL_RECOVERY_BENCHMARK_FILE", _REPO_ROOT / "logs/tunnel-recovery-benchmark.json",
))
RESPONSE_BENCHMARK_PATH = Path(os.environ.get("AEGIS_RESPONSE_BENCHMARK_FILE", _REPO_ROOT / "logs/defense-response-benchmark.json"))
IPSEC_BENCHMARK_PATH = Path(os.environ.get("AEGIS_IPSEC_BENCHMARK_FILE", _REPO_ROOT / "logs/ipsec-benchmark.json"))
ABLATION_REPORT_PATH = Path(os.environ.get("AEGIS_SERA_ABLATION_FILE", _REPO_ROOT / "logs" / "sera_ablation.json"))
REVIEWS_PATH = Path(os.environ.get("AEGIS_REVIEWS_FILE", _REPO_ROOT / "logs" / "decision_reviews.db"))
FAILURE_HISTORY_PATH = Path(os.environ.get("AEGIS_FAILURE_HISTORY_FILE", _REPO_ROOT / "logs" / "recovery_failures.db"))
WORKFLOWS_PATH = Path(os.environ.get("AEGIS_DEFENSE_WORKFLOWS_FILE", _REPO_ROOT / "logs" / "defense_workflows.db"))
EVALUATIONS_PATH = Path(os.environ.get("AEGIS_EVALUATIONS_FILE", _REPO_ROOT / "logs" / "evaluations.db"))
ALERT_LOG_PATH = Path("/tmp/sensor_alerts.log")
EVENTS_LOG_PATH = Path(os.environ.get("AEGIS_EVENTS_FILE", _REPO_ROOT / "logs" / "aegis_events.jsonl"))

# ---------------------------------------------------------------------------
# Layout styling uses the browser's active Streamlit theme.
st.markdown("""
<style>
[data-testid="stMainBlockContainer"] {
    padding-top: 2.5rem;
    padding-inline: clamp(1rem, 4vw, 3rem);
    max-width: 92rem;
}
[data-testid="stMetric"] { padding-block: .25rem; }
[data-testid="stForm"] { border-radius: .85rem; }
</style>
""", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Topology loading
# ---------------------------------------------------------------------------
@st.cache_data(ttl=60)
def load_topology() -> Dict[str, Any]:
    if TOPOLOGY_PATH.exists():
        with open(TOPOLOGY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "nodes": [
            {"id": "172.28.0.1",  "hostname": "aegisnet-gateway", "role": "GATEWAY",   "mac": "02:42:ac:1c:00:01", "can_block_ip": False},
            {"id": "172.28.0.10", "hostname": "victim-client",    "role": "CLIENT",    "mac": "02:42:ac:1c:00:0a", "can_block_ip": False},
            {"id": "172.28.0.20", "hostname": "target-server",    "role": "SERVER",    "mac": "02:42:ac:1c:00:14", "can_block_ip": False},
            {"id": "172.28.0.2",  "hostname": "blue-ai-defender", "role": "DEFENDER",  "mac": "02:42:ac:1c:00:02", "can_block_ip": False},
            {"id": "172.28.0.66", "hostname": "red-attacker",     "role": "UNTRUSTED", "mac": "02:42:ac:1c:00:42", "can_block_ip": True},
        ],
        "edges": [
            {"src": "172.28.0.10", "dst": "172.28.0.20", "label": "http-workload"},
            {"src": "172.28.0.10", "dst": "172.28.0.20", "label": "udp-heartbeat"},
            {"src": "172.28.0.66", "dst": "172.28.0.20", "label": "attack-path"},
            {"src": "172.28.0.2",  "dst": "172.28.0.10", "label": "monitor"},
            {"src": "172.28.0.2",  "dst": "172.28.0.20", "label": "monitor"},
            {"src": "172.28.0.2",  "dst": "172.28.0.66", "label": "enforce"},
        ],
    }

# ---------------------------------------------------------------------------
# Topology figure builder
# ---------------------------------------------------------------------------
_ROLE_COLOR = {"GATEWAY": "#f59e0b", "CLIENT": "#3b82f6", "SERVER": "#10b981",
               "DEFENDER": "#8b5cf6", "UNTRUSTED": "#94a3b8"}
_ROLE_SYMBOL = {"GATEWAY": "diamond", "CLIENT": "circle", "SERVER": "square",
                "DEFENDER": "star", "UNTRUSTED": "x"}
_EDGE_COLOR = {"http-workload": "#3b82f6", "udp-heartbeat": "#06b6d4",
               "attack-path": "#ef4444", "monitor": "#8b5cf6", "enforce": "#10b981"}

_POS: Dict[str, tuple] = {
    "172.28.0.1":  (0.5,  1.0),
    "172.28.0.10": (0.0,  0.5),
    "172.28.0.20": (1.0,  0.5),
    "172.28.0.2":  (0.5,  0.0),
    "172.28.0.66": (0.85, 0.15),
}


def get_current_node_states(topo: dict, alert: dict | None) -> dict[str, dict[str, str]]:
    """Expose the latest observation badge for the node supported by telemetry."""
    observed_node = observation_node(topo["nodes"], alert) if alert else None
    return {
        node["hostname"]: {"attack_class_badge": alert["attack_class"] if node["id"] == observed_node else ""}
        for node in topo["nodes"]
    }


def build_topology_figure(topo: Dict[str, Any], active_alert: Optional[Dict[str, Any]] = None) -> go.Figure:
    nodes_data = topo.get("nodes", [])
    edges_data = topo.get("edges", [])

    edge_traces = []
    for e in edges_data:
        src, dst, label = e["src"], e["dst"], e.get("label", "")
        x0, y0 = _POS.get(src, (0.5, 0.5))
        x1, y1 = _POS.get(dst, (0.5, 0.5))
        color = _EDGE_COLOR.get(label, "#334155")
        width = 3 if label == "attack-path" else 1.5
        dash  = "dot" if label in ("monitor", "enforce") else "solid"
        edge_traces.append(go.Scatter(
            x=[x0, x1, None], y=[y0, y1, None],
            mode="lines",
            line=dict(width=width, color=color, dash=dash),
            hoverinfo="skip", showlegend=False,
        ))

    node_x, node_y, node_text, node_hover = [], [], [], []
    node_colors, node_sizes, node_symbols = [], [], []
    node_line_widths, node_line_colors = [], []
    node_states = get_current_node_states(topo, active_alert)
    for n in nodes_data:
        nid  = n["id"]
        x, y = _POS.get(nid, (0.5, 0.5))
        role = n.get("role", "")
        color = _ROLE_COLOR.get(role, "#64748b")
        hostname = n.get("hostname", nid)
        badge = node_states[hostname]["attack_class_badge"]
        is_att = bool(badge)
        if is_att and active_alert:
            color = "#ff2020"
        node_x.append(x); node_y.append(y)
        node_colors.append(color)
        node_sizes.append(28 if is_att and active_alert else 22)
        node_symbols.append(_ROLE_SYMBOL.get(role, "circle"))
        node_line_widths.append(3 if is_att and active_alert else 1.5)
        node_line_colors.append("#ffffff")
        node_text.append(f"<b>{n.get('hostname', nid)}</b><br>{nid}<br>{n.get('mac','')}")
        if is_att:
            node_text[-1] += f"<br><b>{CLASS_LABELS[badge]}</b>"
        node_hover.append(f"{hostname} · {role}<br>{nid}<br>{n.get('mac', '')}"
                          + (f"<br>{badge}" if badge else ""))

    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers+text",
        marker=dict(
            size=node_sizes,
            color=node_colors,
            symbol=node_symbols,
            line=dict(width=node_line_widths, color=node_line_colors),
            opacity=0.95,
        ),
        text=node_text,
        textposition="top center",
        textfont=dict(size=9, color="#cbd5e1", family="Inter"),
        hovertext=node_hover, hoverinfo="text", showlegend=False,
    )

    legend_traces = [
        go.Scatter(x=[None], y=[None], mode="markers",
                   marker=dict(size=10, color=_ROLE_COLOR[r], symbol=_ROLE_SYMBOL[r]),
                   name=r, showlegend=True)
        for r in ["GATEWAY", "CLIENT", "SERVER", "DEFENDER", "UNTRUSTED"]
    ]

    fig = go.Figure(data=edge_traces + [node_trace] + legend_traces)
    fig.update_layout(
        paper_bgcolor="#0a0e1a", plot_bgcolor="#0a0e1a",
        margin=dict(l=10, r=10, t=10, b=10), height=300,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.15, 1.15]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.15, 1.15]),
        legend=dict(font=dict(size=10, color="#cbd5e1"), bgcolor="rgba(10,14,26,0.8)",
                    bordercolor="#1e293b", borderwidth=1, x=1.01, y=1),
        hoverlabel=dict(bgcolor="#1a2235", bordercolor="#334155", font_size=11, font_family="Inter"),
    )
    return fig

# ---------------------------------------------------------------------------
LIVE = "Live network monitoring"
REPLAY = "Receive-only Docker replay"
BENCHMARK_PATH = Path(os.environ.get("AEGIS_BENCHMARK_FILE", _REPO_ROOT / "logs" / "extended_benchmark.json"))
CLASS_LABELS = {
    "ARP_POISON_MITM": "ARP poisoning",
    "TCP_SESSION_HIJACK": "TCP session hijack",
    "ICMP_REDIRECT_POISON": "ICMP redirect",
    "DNS_SPOOF_MITM": "DNS spoofing",
    "ROGUE_DHCP_MITM": "Rogue DHCP",
    "MAC_FLOOD_CAM_OVERFLOW": "MAC flooding",
    "UDP_FLOOD": "UDP flooding",
}


def new_feed() -> dict:
    return {"alerts": deque(maxlen=500), "trace": deque(maxlen=80),
            "counts": Counter(), "enforcements": 0,
            "pending_alerts": OrderedDict(), "policy_refs": OrderedDict(),
            "applied_alerts": OrderedDict(),
            "mttr_sum": Counter(), "mttr_count": Counter(), "offset": 0, "identity": None}


def remember(pending: OrderedDict, key: str, value: object) -> None:
    pending[key] = value
    pending.move_to_end(key)
    if len(pending) > 4096:
        pending.popitem(last=False)


def ingest_alert(feed: dict, alert: dict) -> None:
    attack = alert["attack_class"]
    feed["alerts"].append(alert)
    feed["counts"][attack] += 1
    raw = alert["raw_payload"]
    ref = raw.get("alert_id")
    if ref and not alert.get("replay"):
        remember(feed["pending_alerts"], ref, (attack, alert["timestamp"]))
    stage = "Fixture replay" if alert.get("replay") else "Sensor"
    feed["trace"].append((raw.get("timestamp_utc", ""), stage, f"{attack} · {alert['severity']}"))


def ingest(feed: dict, record: dict) -> None:
    alert = read_alert(record)
    if alert:
        ingest_alert(feed, alert)
        if alert["attack_class"] in DEFENSE_CLASSES:
            raw = alert["raw_payload"]
            try:
                result = run_defense(raw)
                if ref := identifier(raw.get("alert_id")):
                    remember(feed.setdefault("mitigation_previews", OrderedDict()), ref, {
                        "status": result["status"], "output": result["output"], "reason": result["reason"],
                        "mitigations": result["policy"]["mitigations"],
                    })
                details = result["output"]
            except (KeyError, OSError, ValueError, ValidationError) as exc:
                details = f"Mitigation preview rejected · {exc}"
                if ref := identifier(raw.get("alert_id")):
                    remember(feed.setdefault("mitigation_previews", OrderedDict()), ref, {
                        "status": "Mitigation preview rejected", "reason": "Policy or runtime validation failed.",
                    })
            feed["trace"].append((raw.get("timestamp_utc", ""), "Mitigation preview", details))
        return
    if evidence := incident_event(record):
        feed.setdefault("incident_events", deque(maxlen=4096)).append(evidence)
    kind = record.get("event_type")
    data = record.get("data")
    if not isinstance(data, dict):
        return
    fields = {"triage": ("attack_class", "confidence"), "policy": ("policy_id",),
              "enforcement": ("policy_id", "mac_isolation", "ipsec_applied"),
              "rollback": ("reason",), "health_check": ("passed", "latency_ms")}
    if kind in fields:
        details = ", ".join(f"{key}={data[key]}" for key in fields[kind] if key in data)
        feed["trace"].append((record.get("ts", ""), kind.title(), details))
        policy_id = data.get("policy_id")
        if kind == "policy" and policy_id and data.get("alert_ref"):
            remember(feed["policy_refs"], policy_id, data["alert_ref"])
        if kind == "enforcement":
            feed["enforcements"] += 1
            ref = feed["policy_refs"].pop(policy_id, None)
            entry = feed["pending_alerts"].get(ref)
            if entry:
                remember(feed["applied_alerts"], ref, policy_id)
                del feed["pending_alerts"][ref]
                if entry[1] is None or not record.get("ts"):
                    return
                try:
                    applied = datetime.fromisoformat(record["ts"].replace("Z", "+00:00"))
                except (ValueError, AttributeError):
                    return
                attack, detected = entry
                if applied.tzinfo and applied.timestamp() >= detected:
                    feed["mttr_sum"][attack] += (applied.timestamp() - detected) * 1000
                    feed["mttr_count"][attack] += 1


def poll_live(feed: dict) -> None:
    source = EVENTS_LOG_PATH
    if not source.exists() and not os.environ.get("AEGIS_EVENTS_FILE") and ALERT_LOG_PATH.is_file():
        source = ALERT_LOG_PATH
    try:
        info = source.stat()
        identity = (str(source), info.st_dev, info.st_ino)
        if feed["identity"] != identity:
            feed["offset"] = 0
            feed["identity"] = identity
        records, feed["offset"] = tail_records(source, feed["offset"])
        for record in records:
            ingest(feed, record)
    except FileNotFoundError:
        st.caption("Waiting for the shared Docker event log.")
    except OSError as exc:
        st.error(f"Could not read the sensor log: {exc}")


def scorecard(feed: dict, report: dict, replay_enabled: bool) -> pd.DataFrame:
    rows = []
    for attack in METRICS:
        result = report.get(attack, {})
        counts = feed["counts"]
        completed = feed["mttr_count"][attack]
        replay_measured = bool(result.get("trials") or (replay_enabled and counts[attack]))
        rows.append({
            "Class": attack,
            "Alerts": counts[attack],
            "Replay trials": result.get("trials"),
            "Replay recall (%)": result.get("recall_pct"),
            "Replay MTTD (ms)": result.get("replay_mttd_ms"),
            "Live MTTR (ms)": feed["mttr_sum"][attack] / completed if completed else None,
            "Sensor tokens / alert": 0 if counts[attack] else None,
            "Replay token cost / incident": 0.0 if replay_measured else None,
        })
    return pd.DataFrame(rows)


def show_replay_results() -> None:
    st.session_state["soc_replay_enabled"] = True


st.title("Security Operations Centre")
with st.form("defense_replay"):
    st.subheader("Docker detector simulation")
    st.caption("Inspect an in-memory Docker simulation or a saved alert replay and see the defender’s decision.")
    scenario_col, run_col = st.columns([3, 1], vertical_alignment="bottom")
    with scenario_col:
        scenario = st.selectbox("Scenario", list(CLASS_LABELS), format_func=CLASS_LABELS.__getitem__)
    with run_col:
        run_replay = st.form_submit_button("Simulate attack", type="primary",
                                          on_click=show_replay_results, use_container_width=True)

replay_enabled = st.toggle(
    "Show replay results",
    key="soc_replay_enabled",
    help="Turn this off to return to live alerts and response events from Docker.",
)
mode = REPLAY if replay_enabled else LIVE
st.caption("Simulation and replay results" if replay_enabled else "Live network monitoring")

with st.sidebar:
    st.header("AegisNet-AI")
    st.markdown("[AI Decision Review](#ai-decision-review)")
    st.markdown("[SERA-IDS Knowledge Base](#sera-ids-knowledge-base)")
    st.markdown("[Adaptive Anomaly Detection](#adaptive-anomaly-detection)")
    st.markdown("[Multi-Stage Incident Correlation](#incident-correlation)")
    st.markdown("[Defense Impact Simulator](#defense-impact-simulator)")
    if replay_enabled:
        st.markdown("[Counterfactual AI Decision Analysis](#counterfactual-ai-decision-analysis)")
    st.markdown("[Defense Workflow](#defense-workflow)")
    st.markdown("[Recovery and rollback demo](#recovery-and-rollback-demo)")
    st.markdown("[Failure History](#failure-history)")
    st.markdown("[Tunnel health](#tunnel-health)")
    st.markdown("[IPsec Evidence Panel](#ipsec-evidence-panel)")
    st.markdown("[Security Performance Analytics](#security-performance-analytics)")
    st.markdown("[Automated Evaluation Center](#automated-evaluation-center)")
    if not replay_enabled:
        refresh = st.slider("Refresh interval (s)", 1, 10, 2)
        st.caption(f"Event log · {EVENTS_LOG_PATH.name}")

feed = st.session_state.setdefault("soc_feeds", {}).setdefault(mode, new_feed())
if run_replay and scenario in REPLAY_CLASSES:
    try:
        event = replay_alert(scenario)
        preview = preview_replay(event)
        raw = event["raw_payload"]
        ingest_alert(feed, event)
        remember(feed.setdefault("replay_previews", OrderedDict()), raw["alert_id"], preview)
        feed["trace"].append((raw["timestamp_utc"], "Defender preview", preview["dry_run"]))
    except (OSError, ValueError, ValidationError) as exc:
        st.error(str(exc))
elif run_replay:
    try:
        result = subprocess.run(
            ["docker", "compose", "exec", "-T", "-w", "/", "blue-ai-defender",
             "python3", "-m", "src.sensor.observation_replay", scenario, "--preview-response"],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=15, check=True,
        )
        replay_result = json.loads(result.stdout)
        alert = replay_result["alert"]
        preview = replay_result["defense_preview"]
        ingest(feed, alert)
        remember(feed.setdefault("replay_previews", OrderedDict()), alert["alert_id"], preview)
        ipsec = "IPsec ESP proposed" if preview["ipsec_proposed"] else "No IPsec action proposed"
        feed["trace"].append((alert["timestamp_utc"], "Defender preview",
                              f"{preview['status']} · {preview['reason']} · {ipsec}"))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        st.error("Docker replay failed. Check that Docker Desktop and the blue-ai-defender service are running, then try again.")

def response_status(feed: dict, alert: dict, replay_enabled: bool) -> str:
    raw = alert["raw_payload"]
    if replay_enabled:
        preview = feed.get("replay_previews", {}).get(raw.get("alert_id"))
        return preview["status"] if preview else "Replay only"
    if raw.get("alert_id") in feed["applied_alerts"]:
        return "Enforcement recorded"
    preview = feed.get("mitigation_previews", {}).get(raw.get("alert_id"))
    if preview and preview["status"] != "No mitigation proposed":
        return preview["status"]
    if is_monitor_only_alert(raw):
        return "Monitor only"
    return "No enforcement recorded"


@st.cache_data(ttl=60)
def load_incident_rules() -> list[dict]:
    return load_rule_catalog(_REPO_ROOT / "data" / "raw_rules")


def render_incident(feed: dict, alerts: list[dict], replay_enabled: bool) -> None:
    st.subheader("Incident Evidence and Recovery")
    if not alerts:
        st.caption("Run a scenario or wait for a live alert to inspect its evidence.")
        render_decision_review(REVIEWS_PATH, replay_enabled, CLASS_LABELS)
        render_defense_impact(None, None)
        return

    by_id = {}
    for item in reversed(alerts):
        ref = identifier(item["raw_payload"].get("alert_id"))
        if ref:
            by_id.setdefault(ref, item)

    def incident_label(ref: str) -> str:
        if ref == "Follow latest":
            return ref
        item = by_id[ref]
        return f"{CLASS_LABELS[item['attack_class']]} · {item.get('incident_id', ref)}"

    selection = st.selectbox(
        "Incident", ["Follow latest", *by_id], format_func=incident_label,
        key=f"incident_selection_{'replay' if replay_enabled else 'live'}",
    )
    alert = by_id[selection] if selection != "Follow latest" else alerts[-1]
    raw = alert["raw_payload"]
    ref = identifier(raw.get("alert_id"))
    events = related_events(ref, feed.get("incident_events", ())) if not replay_enabled else []
    preview_key = "replay_previews" if replay_enabled else "mitigation_previews"
    preview = feed.get(preview_key, {}).get(ref)
    origin = ("Saved fixture replay" if alert.get("replay") else "In-memory Docker simulation") if replay_enabled else "Live alert feed"

    with st.container(border=True):
        st.markdown(f"**{CLASS_LABELS[alert['attack_class']]}** · {alert['severity']} · {origin}")
        st.caption(f"{alert.get('incident_id') or ref or 'Alert ID unavailable'} · {raw.get('timestamp_utc') or raw.get('timestamp') or 'Timestamp unavailable'}")
        observation, decision = st.columns(2)
        with observation:
            st.markdown("**Alert evidence**")
            value = alert["metric_value"]
            st.write(f"{alert['metric_name']} · {value if value is not None else 'Unavailable'}")
            st.caption(f"Source IP · {alert['src_ip'] or 'Unattributed'}  |  Source MAC · {alert['src_mac'] or 'Unattributed'}")
        with decision:
            st.markdown("**Defender decision**")
            st.write(preview["status"] if preview else response_status(feed, alert, replay_enabled))
            if preview and preview.get("reason"):
                st.caption(preview["reason"])
            elif not events:
                st.caption("Waiting for a linked decision event.")
            else:
                policy = next((event for event in reversed(events) if event["kind"] == "policy"), None)
                if policy and policy["details"]:
                    st.caption(policy["details"])

        catalog = load_incident_rules()
        rules = matching_rules(alert, catalog)
        with st.expander(f"Matched catalog rules ({len(rules)})", expanded=True):
            st.caption("Predicates evaluated against this alert using the current rule catalog.")
            if rules:
                st.table(rules)
            else:
                st.caption("No matching rule in the current catalog." if catalog else "Rule catalog unavailable.")
            recorded = list(dict.fromkeys(ref for event in events for ref in event["rule_ids"]))
            if recorded:
                st.text("Rules supplied to triage · " + ", ".join(recorded))
            else:
                st.caption("No triage rule IDs recorded for this incident.")

        st.markdown("**Recovery and follow-up**")
        if replay_enabled:
            st.caption("Dry run only. Enforcement and recovery measurements are unavailable for this simulation.")
        elif not any(event["kind"] in ("enforcement", "health_check", "rollback") for event in events):
            st.caption("No linked enforcement, health check, or rollback recorded.")
        if events:
            st.table([{
                "Time (UTC)": event["timestamp"] or "Unrecorded",
                "Stage": event["stage"],
                "Policy": event["policy_id"] or "—",
                "Evidence": event["details"] or "Recorded by backend",
            } for event in events])
        report_origin = ("replay" if alert.get("replay") else "simulated") if replay_enabled else "live"
        report = build_report(alert, report_origin, ref=ref, rules=rules, preview=preview, events=events)
        render_report_download(report)
        plan = preview and (preview.get("dry_run") or preview.get("output"))
        if plan:
            with st.expander("Incident dry-run plan"):
                st.code(plan, language=None)

    render_playback(build_playback(report, load_topology().get("nodes", [])))
    audit_scope = {"replay": "fixture", "simulated": "simulation"}.get(report_origin, "live")
    audit_ref = alert["attack_class"] if replay_enabled else ref
    if audit_ref:
        render_forensic_audit(EVENTS_LOG_PATH, audit_scope, audit_ref, report)
    render_decision_comparison(alert, {"replay": "fixture", "simulated": "simulation"}.get(report_origin, "live"),
                               events, CLASS_LABELS)
    if replay_enabled:
        render_counterfactual("fixture" if report_origin == "replay" else "simulation",
                              alert["attack_class"], TOPOLOGY_PATH)
    render_decision_review(REVIEWS_PATH, replay_enabled, CLASS_LABELS, alert, preview, events, rules)

    if not preview and not replay_enabled and alert["attack_class"] not in DEFENSE_CLASSES:
        # Only use the recorded, redacted proposal linked to this incident and its validation.
        policy = next((e for e in reversed(events) if e["kind"] == "policy"), None)
        if policy and policy["policy_id"] and any(
            e["kind"] == "policy_validated" and e["policy_id"] == policy["policy_id"] for e in events
        ):
            preview = policy.get("impact")
    render_defense_impact(alert, preview)


@st.fragment(run_every=None if replay_enabled else refresh)
def render_feed() -> None:
    if not replay_enabled:
        poll_live(feed)
    alerts = list(feed["alerts"])
    latest = alerts[-1] if alerts else None
    columns = st.columns(2 if replay_enabled else 3)
    total, classes = columns[:2]
    total.metric("Sensor alerts", sum(feed["counts"].values()))
    classes.metric("Classes observed", f"{len(feed['counts'])} / {len(METRICS)}")
    if not replay_enabled:
        columns[2].metric("Enforcement events", feed["enforcements"])

    if not replay_enabled and latest:
        plan = feed.get("mitigation_previews", {}).get(latest["raw_payload"].get("alert_id"))
        if plan and plan.get("output") and plan["status"] == "Mitigation planned":
            with st.expander("Latest mitigation dry run"):
                st.code(plan["output"], language=None)

    if replay_enabled and latest:
        preview = feed.get("replay_previews", {}).get(latest["raw_payload"].get("alert_id"))
        if preview:
            st.subheader("Defender preview")
            if latest.get("replay"):
                st.markdown(f"**Replay (no live traffic)** · {latest['incident_id']}")
                st.code(preview["dry_run"], language=None)
            status = preview["status"]
            if preview["target_mac"]:
                mac = preview["target_mac"]
                nodes = load_topology()["nodes"]
                host = next((n["hostname"] for n in nodes if n.get("mac", "").lower() == mac), mac)
                status = f"Would isolate {host} ({mac})" if host != mac else f"Would isolate {mac}"
            st.info(f"{status}. {preview['reason']}")
            if preview.get("ipsec_proposed"):
                st.markdown("**Client–target link** · Would apply IPsec ESP in transport mode.")
            else:
                st.markdown("**Client–target link** · No IPsec action proposed for this alert.")
            if not latest.get("replay"):
                st.caption("Dry run. This result represents the proposed policy.")

    left, right = st.columns([1, 1])
    with left:
        st.subheader("Network topology")
        topo = load_topology()
        st.plotly_chart(build_topology_figure(topo, latest), use_container_width=True,
                        config={"displayModeBar": False})
        if latest:
            node_id = observation_node(topo["nodes"], latest)
            node = next((n["hostname"] for n in topo["nodes"] if n["id"] == node_id), "Unknown")
            st.caption(f"Latest observation · {node} · {latest['attack_class']}")
            status = response_status(feed, latest, replay_enabled)
            st.caption(f"Response · {status}")
    with right:
        st.subheader("Detector metrics")
        choice = st.selectbox("Metric panel", ["Follow latest", *METRICS],
                              format_func=lambda value: CLASS_LABELS.get(value, value), key="metric_class")
        attack = (latest["attack_class"] if latest else next(iter(METRICS))) if choice == "Follow latest" else choice
        st.markdown(f"**{CLASS_LABELS[attack]}**")
        points = [a for a in alerts if a["attack_class"] == attack and a["metric_value"] is not None]
        if points:
            # Legacy entropy and duplicate-ACK alerts have different units.
            units = list(dict.fromkeys(a["metric_name"] for a in reversed(points)))
            unit = st.selectbox("Measurement", units) if len(units) > 1 else units[0]
            points = [a for a in points if a["metric_name"] == unit]
            fig = go.Figure(go.Scatter(x=pd.to_datetime([a["timestamp"] for a in points], unit="s", utc=True, errors="coerce"),
                                       y=[a["metric_value"] for a in points], mode="lines+markers"))
            fig.update_layout(height=200, margin=dict(l=10, r=10, t=12, b=10), yaxis_title=unit)
            st.plotly_chart(fig, use_container_width=True)
            st.caption(f"{unit} · latest {points[-1]['metric_value']}")
        else:
            st.caption("Waiting for a matching measurement.")

    render_adaptive(EVENTS_LOG_PATH.with_name("adaptive_rates.json"), replay_enabled)
    st.subheader("Recent alerts")
    if alerts:
        alert_class = st.selectbox("Filter alerts by detector", ["All detectors", *METRICS],
                                   format_func=lambda value: CLASS_LABELS.get(value, value))
        matching = [a for a in alerts if alert_class in ("All detectors", a["attack_class"])]
        rows = [{"Class": a["attack_class"], "Engine": a["raw_payload"].get("detection_engine"),
                 "Severity": a["severity"], "ATT&CK": a["mitre_technique"],
                 "Response": response_status(feed, a, replay_enabled),
                 "Observed source IP": a["src_ip"], "Observed source MAC": a["src_mac"],
                 "Timestamp (UTC)": a["raw_payload"].get("timestamp_utc", a["raw_payload"].get("timestamp"))}
                for a in reversed(matching[-30:])]
        if matching:
            st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
            with st.expander("Latest matching alert evidence"):
                technique = matching[-1]["mitre_technique"]
                if technique != "UNMAPPED":
                    technique_path = technique.replace(".", "/")
                    st.markdown(f"[MITRE ATT&CK · {technique}](https://attack.mitre.org/techniques/{technique_path}/)")
                st.json(matching[-1]["raw_payload"])
        else:
            st.caption("No alerts match this detector.")
    else:
        st.caption("No alerts in this feed yet.")
    render_correlation(alerts, replay_enabled, CLASS_LABELS)
    render_incident(feed, alerts, replay_enabled)
    st.subheader("Per-class scorecard")
    try:
        report = json.loads(BENCHMARK_PATH.read_text())["classes"]
    except (OSError, ValueError, KeyError):
        report = {}
        st.caption("Generate benchmark measurements with the seven-class benchmark and --report logs/extended_benchmark.json.")
    st.dataframe(
        scorecard(feed, report, replay_enabled), hide_index=True, use_container_width=True,
        column_config={
            "Replay MTTD (ms)": st.column_config.NumberColumn(format="%.3f"),
            "Live MTTR (ms)": st.column_config.NumberColumn(format="%.2f"),
            "Replay token cost / incident": st.column_config.NumberColumn(format="$%.2f"),
        },
    )
    st.caption("Replay MTTD is time to detection. Live MTTR uses linked alert and enforcement events. "
               "Token cost covers the deterministic replay, which makes zero model calls.")
    st.subheader("Sensor and agent activity")
    if feed["trace"]:
        st.dataframe(pd.DataFrame(reversed(feed["trace"]), columns=["Timestamp (UTC)", "Stage", "Event"]),
                     hide_index=True, use_container_width=True)
    else:
        st.caption("Waiting for backend events.")


render_feed()
render_defense_workflow(WORKFLOWS_PATH, _REPO_ROOT / "data/raw_rules", TOPOLOGY_PATH, CLASS_LABELS)
render_ablation(ABLATION_REPORT_PATH, CLASS_LABELS)
new_recovery_run = render_recovery_demo()
render_failure_history(FAILURE_HISTORY_PATH, new_recovery_run)
render_tunnel_health(replay_enabled)
render_ipsec_evidence(EVENTS_LOG_PATH)
render_analytics(events=EVENTS_LOG_PATH, detectors=BENCHMARK_PATH, ablation=ABLATION_REPORT_PATH,
                 workflows=WORKFLOWS_PATH, failures=FAILURE_HISTORY_PATH, class_labels=CLASS_LABELS,
                 ipsec=IPSEC_BENCHMARK_PATH, response=RESPONSE_BENCHMARK_PATH,
                 tunnel_recovery=TUNNEL_RECOVERY_BENCHMARK_PATH, evaluations=EVALUATIONS_PATH, topology=TOPOLOGY_PATH)
render_knowledge_base(REVIEWS_PATH)
render_evaluation(EVALUATIONS_PATH, _REPO_ROOT / "data" / "raw_rules", CLASS_LABELS)

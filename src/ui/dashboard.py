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

from src.agents.orchestrator import is_monitor_only_alert
from src.ui.event_normalizer import METRICS, observation_node, read_alert, tail_records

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
ALERT_LOG_PATH = Path("/tmp/sensor_alerts.log")
EVENTS_LOG_PATH = Path(os.environ.get("AEGIS_EVENTS_FILE", _REPO_ROOT / "logs" / "aegis_events.jsonl"))

# ---------------------------------------------------------------------------
# CSS - dark premium theme
# ---------------------------------------------------------------------------
CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
    --bg-primary:    #0a0e1a;
    --bg-card:       #111827;
    --bg-card2:      #1a2235;
    --accent-blue:   #3b82f6;
    --accent-cyan:   #06b6d4;
    --accent-green:  #10b981;
    --accent-red:    #ef4444;
    --accent-amber:  #f59e0b;
    --accent-purple: #8b5cf6;
    --text-primary:  #f1f5f9;
    --text-muted:    #64748b;
    --border:        #1e293b;
}

html, body, [data-testid="stAppViewContainer"] {
    background-color: var(--bg-primary) !important;
    font-family: 'Inter', sans-serif;
    color: var(--text-primary);
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0f172a 0%, #1e1b4b 100%) !important;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] * { color: var(--text-primary) !important; }

.block-container { padding: 1rem 2rem !important; max-width: 100% !important; }

#MainMenu, footer, header { visibility: hidden; }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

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
               "DEFENDER": "#8b5cf6", "UNTRUSTED": "#ef4444"}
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
    observed_node = observation_node(nodes_data, active_alert) if active_alert else None
    for n in nodes_data:
        nid  = n["id"]
        x, y = _POS.get(nid, (0.5, 0.5))
        role = n.get("role", "")
        color = _ROLE_COLOR.get(role, "#64748b")
        is_att = nid == observed_node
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
            node_text[-1] += f"<br><b>{active_alert['attack_class']}</b>"
        node_hover.append(f"{n.get('hostname',nid)} [{role}]<br>IP: {nid}<br>MAC: {n.get('mac','')}")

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
BENCHMARK_PATH = _REPO_ROOT / "logs" / "extended_benchmark.json"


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


def ingest(feed: dict, record: dict) -> None:
    alert = read_alert(record)
    if alert:
        attack = alert["attack_class"]
        feed["alerts"].append(alert)
        feed["counts"][attack] += 1
        ref = alert["raw_payload"].get("alert_id")
        if ref:
            remember(feed["pending_alerts"], ref, (attack, alert["timestamp"]))
        feed["trace"].append((alert["raw_payload"].get("timestamp_utc", ""), "Sensor",
                              f"{attack} · {alert['severity']}"))
        return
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


def scorecard(feed: dict, report: dict) -> pd.DataFrame:
    rows = []
    for attack in METRICS:
        result = report.get(attack, {})
        counts = feed["counts"]
        completed = feed["mttr_count"][attack]
        rows.append({"Class": attack, "Alerts": counts[attack], "Replay trials": result.get("trials"),
                     "Replay recall (%)": result.get("recall_pct"),
                     "Replay MTTD (ms)": result.get("replay_mttd_ms"),
                     "Live MTTR (ms)": feed["mttr_sum"][attack] / completed if completed else None, "Sensor tokens / alert": 0 if counts[attack] else None})
    return pd.DataFrame(rows)


def show_replay_results() -> None:
    st.session_state["soc_replay_enabled"] = True


st.title("Security Operations Centre")
with st.form("defense_replay"):
    st.subheader("Docker detector simulation")
    st.caption("Run a selected scenario in memory and see the defender's response preview.")
    scenario = st.selectbox("Scenario", list(METRICS))
    run_replay = st.form_submit_button("Simulate attack", type="primary", on_click=show_replay_results)

replay_enabled = st.toggle(
    "Show replay results",
    key="soc_replay_enabled",
    help="Turn this off to return to live alerts and response events from Docker.",
)
mode = REPLAY if replay_enabled else LIVE
st.caption("Receive-only Docker replay" if replay_enabled else "Live network monitoring")

with st.sidebar:
    st.header("AegisNet-AI")
    if not replay_enabled:
        refresh = st.slider("Refresh interval (s)", 1, 10, 2)
        st.caption(f"Event log · {EVENTS_LOG_PATH.name}")

feed = st.session_state.setdefault("soc_feeds", {}).setdefault(mode, new_feed())
if run_replay:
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
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        st.error(f"Docker replay failed. Check that blue-ai-defender is running. {exc}")

def response_status(feed: dict, alert: dict, replay_enabled: bool) -> str:
    raw = alert["raw_payload"]
    if replay_enabled:
        preview = feed.get("replay_previews", {}).get(raw.get("alert_id"))
        return preview["status"] if preview else "Replay only"
    if raw.get("alert_id") in feed["applied_alerts"]:
        return "Enforcement recorded"
    if is_monitor_only_alert(raw):
        return "Monitor only"
    return "No enforcement recorded"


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

    if replay_enabled and latest:
        preview = feed.get("replay_previews", {}).get(latest["raw_payload"].get("alert_id"))
        if preview:
            st.subheader("Defender preview")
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
        choice = st.selectbox("Metric panel", ["Follow latest", *METRICS])
        attack = (latest["attack_class"] if latest else next(iter(METRICS))) if choice == "Follow latest" else choice
        st.markdown(f"**{attack}**")
        points = [a for a in alerts if a["attack_class"] == attack and a["metric_value"] is not None]
        if points:
            # Legacy entropy and duplicate-ACK alerts have different units.
            units = list(dict.fromkeys(a["metric_name"] for a in reversed(points)))
            unit = st.selectbox("Measurement", units) if len(units) > 1 else units[0]
            points = [a for a in points if a["metric_name"] == unit]
            fig = go.Figure(go.Scatter(x=pd.to_datetime([a["timestamp"] for a in points], unit="s", utc=True),
                                       y=[a["metric_value"] for a in points], mode="lines+markers"))
            fig.update_layout(height=200, margin=dict(l=10, r=10, t=12, b=10), yaxis_title=unit)
            st.plotly_chart(fig, use_container_width=True)
            st.caption(f"{unit} · latest {points[-1]['metric_value']}")
        else:
            st.caption("Waiting for a matching measurement.")

    st.subheader("Recent alerts")
    if alerts:
        rows = [{"Class": a["attack_class"], "Engine": a["raw_payload"].get("detection_engine"),
                 "Severity": a["severity"], "ATT&CK": a["mitre_technique"],
                 "Response": response_status(feed, a, replay_enabled),
                 "Observed source IP": a["src_ip"], "Observed source MAC": a["src_mac"],
                 "Timestamp (UTC)": a["raw_payload"].get("timestamp_utc", a["raw_payload"].get("timestamp"))}
                for a in reversed(alerts[-30:])]
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
        with st.expander("Latest sensor evidence"):
            st.json(latest["raw_payload"])
    else:
        st.caption("No alerts in this feed yet.")
    st.subheader("Per-class scorecard")
    try:
        report = json.loads(BENCHMARK_PATH.read_text())["classes"]
    except (OSError, ValueError, KeyError):
        report = {}
        st.caption("Generate benchmark measurements with the seven-class benchmark and --report logs/extended_benchmark.json.")
    st.dataframe(scorecard(feed, report), hide_index=True, use_container_width=True)
    st.caption("Replay MTTD measures time to a detector alert in memory. Live MTTR measures alert to first enforcement for linked alert and policy IDs. Token counts cover the deterministic sensor only.")
    st.subheader("Sensor and agent activity")
    if feed["trace"]:
        st.dataframe(pd.DataFrame(reversed(feed["trace"]), columns=["Timestamp (UTC)", "Stage", "Event"]),
                     hide_index=True, use_container_width=True)
    else:
        st.caption("Waiting for backend events.")


render_feed()

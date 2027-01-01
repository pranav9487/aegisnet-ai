"""Render the shared analytics snapshots in Streamlit."""
from pathlib import Path
import sqlite3
import time

import pandas as pd
import streamlit as st

from src.ui.defense_effectiveness_view import render_defense_effectiveness
from src.ui.provider_status_view import render_provider_status
from src.ui.research_report_view import render_research_report
from src.ui.security_history_view import render_history
from src.ui.sensor_health_view import render_sensor_health
from src.ui.threat_forecast import ROOT
from src.ui.threat_forecast_view import render_threat_forecast
from src.ui.security_analytics import IPSEC_REPORT_PATH, RESPONSE_REPORT_PATH, TUNNEL_RECOVERY_REPORT_PATH, load_analytics

_WINDOW_LABELS = {24: "Last 24 hours", 168: "Last 7 days", 720: "Last 30 days"}


def render_analytics(*, events: Path, detectors: Path, ablation: Path, workflows: Path,
                     failures: Path, class_labels: dict[str, str], ipsec: Path = IPSEC_REPORT_PATH,
                     response: Path = RESPONSE_REPORT_PATH,
                     tunnel_recovery: Path = TUNNEL_RECOVERY_REPORT_PATH, evaluations: Path | None = None,
                     topology: Path = ROOT / "data/topology_graph.json") -> None:
    st.subheader("Security Performance Analytics", anchor="security-performance-analytics")
    sources = {"Live": "live", "Replay": "replay", "Simulated": "simulated",
               "IPsec benchmark": "ipsec", "Defense response benchmark": "response",
               "Tunnel recovery benchmark": "tunnel-recovery", "Defense effectiveness": "effectiveness",
               "AI provider status": "providers", "Sensor health": "sensor-health", "Predictive threat intelligence": "forecast", "History": "history", "Research report": "research-report"}
    selected = st.radio("Analytics source", list(sources), horizontal=True)
    source = sources[selected]
    if source == "sensor-health":
        render_sensor_health(events)
        return
    if source == "forecast":
        render_threat_forecast(events, topology, class_labels)
        return
    if source == "providers":
        render_provider_status()
        return
    if source == "effectiveness":
        render_defense_effectiveness()
        return
    if source in ("history", "research-report"):
        reports = {"detectors": detectors, "ablation": ablation, "ipsec": ipsec, "response": response,
                   "tunnel": tunnel_recovery, "evaluation": evaluations or events.with_name("evaluations.db")}
        if source == "history":
            render_history(events, reports, class_labels)
        else:
            render_research_report(events, reports)
        return
    hours = 168
    if source in ("live", "simulated"):
        hours = st.selectbox("Analytics window", list(_WINDOW_LABELS), index=1, format_func=_WINDOW_LABELS.__getitem__)
    st.button("Refresh analytics")
    try:
        snapshot = load_analytics(source, hours, events=events, detectors=detectors, ablation=ablation,
                                  workflows=workflows, failures=failures, now=time.time(), ipsec=ipsec,
                                  response=response, tunnel_recovery=tunnel_recovery)
    except (OSError, ValueError, sqlite3.Error):
        st.error("Analytics could not read its local data.")
        return

    for note in snapshot["notices"]:
        st.caption(note)
    if snapshot.get("latest_at"):
        caption = "Benchmark completed" if source in ("ipsec", "response", "tunnel-recovery") else "Latest contributing event"
        st.caption(f"{caption} · {snapshot['latest_at']}")
    metrics = snapshot["metrics"]
    precision = 3 if source == "ipsec" else 2
    for start in range(0, len(metrics), 3):
        batch = metrics[start:start + 3]
        for column, item in zip(st.columns(3), batch):
            value = item["value"]
            text = "—" if value is None else f"{value:,.{precision}f}".rstrip("0").rstrip(".")
            if value is not None and item["unit"]:
                text += "%" if item["unit"] == "%" else f" {item['unit']}"
            column.metric(item["label"], text)
            column.caption(item["basis"])
    if snapshot["trend"]:
        st.markdown("**Live event counts over time**")
        trend = pd.DataFrame(snapshot["trend"]).rename(columns={"time": "UTC bucket"})
        trend["UTC bucket"] = pd.to_datetime(trend["UTC bucket"], utc=True)
        st.bar_chart(trend, x="UTC bucket", y=["Alerts", "HTTP checks"], stack=False)
    for table in snapshot["tables"]:
        st.markdown(f"**{table['title']}**")
        if table["rows"]:
            rows = [[class_labels.get(cell, cell) if isinstance(cell, str) else cell for cell in row]
                    for row in table["rows"]]
            st.dataframe(pd.DataFrame(rows, columns=table["columns"]), hide_index=True)
        else:
            st.caption("No matching measurements.")

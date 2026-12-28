"""Render the shared analytics snapshots in Streamlit."""
from pathlib import Path
import sqlite3
import time

import pandas as pd
import streamlit as st

from src.ui.security_analytics import load_analytics

_WINDOW_LABELS = {24: "Last 24 hours", 168: "Last 7 days", 720: "Last 30 days"}


def render_analytics(*, events: Path, detectors: Path, ablation: Path, workflows: Path,
                     failures: Path, class_labels: dict[str, str]) -> None:
    st.subheader("Security Performance Analytics", anchor="security-performance-analytics")
    source = st.radio("Analytics source", ["Live", "Replay", "Simulated"], horizontal=True).lower()
    hours = 168
    if source != "replay":
        hours = st.selectbox("Analytics window", list(_WINDOW_LABELS), index=1, format_func=_WINDOW_LABELS.__getitem__)
    st.button("Refresh analytics")
    try:
        snapshot = load_analytics(source, hours, events=events, detectors=detectors, ablation=ablation,
                                  workflows=workflows, failures=failures, now=time.time())
    except (OSError, ValueError, sqlite3.Error):
        st.error("Analytics could not read its local data.")
        return

    for note in snapshot["notices"]:
        st.caption(note)
    if snapshot.get("latest_at"):
        st.caption(f"Latest contributing event · {snapshot['latest_at']}")
    metrics = snapshot["metrics"]
    for start in range(0, len(metrics), 3):
        batch = metrics[start:start + 3]
        for column, item in zip(st.columns(3), batch):
            value = item["value"]
            text = "—" if value is None else f"{value:,.2f}".rstrip("0").rstrip(".")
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

"""Streamlit views for historical incidents and benchmark runs."""
from pathlib import Path
import sqlite3
import time

import altair as alt
import pandas as pd
import streamlit as st

from src.memory.benchmark_history import BENCHMARKS
from src.ui.security_history import WINDOWS, benchmark_trends, incident_trends


def render_history(events: Path, reports: dict[str, Path], labels: dict[str, str]) -> None:
    st.subheader("Historical Security Intelligence")
    days = st.selectbox("Incident window", WINDOWS, index=1, format_func=lambda count: f"Last {count} days (UTC)")
    st.button("Refresh history")
    st.markdown("**Incident trends**")
    st.caption("Live sensor alerts from the event log. The window includes today in UTC. Only days with recorded alerts appear.")
    try:
        incidents = incident_trends(events, days, now=time.time())
    except OSError:
        st.error("The incident log could not be read.")
    else:
        if incidents["trend"]:
            st.metric("Unique sensor alerts", incidents["total"])
            daily = pd.DataFrame([{"Day (UTC)": row["date"], "Alerts": row["alerts"], "High or critical": row["high_critical"]}
                                  for row in incidents["trend"]])
            st.bar_chart(daily, x="Day (UTC)", y=["Alerts", "High or critical"], stack=False)
            st.dataframe(pd.DataFrame([
                {"Detector": labels.get(row["detector"], row["detector"]), "Alerts": row["alerts"],
                 "High or critical": row["high_critical"]} for row in incidents["detectors"]
            ]), hide_index=True)
        else:
            st.info("No live incident log yet." if incidents["missing"] else "No live sensor alerts in this window.")

    st.markdown("**Benchmark trends**")
    kind = st.selectbox("Benchmark", list(BENCHMARKS), format_func=lambda key: BENCHMARKS[key][0])
    try:
        benchmark = benchmark_trends(reports[kind], kind)
    except (OSError, sqlite3.Error, ValueError):
        st.error("Benchmark history could not be read.")
        return
    names = {field["key"]: f"{field['name']} ({field['unit']})" for field in benchmark["metrics"]}
    metric = st.selectbox("Benchmark metric", list(names), format_func=names.__getitem__, key=f"history_metric_{kind}")
    if not benchmark["runs"]:
        st.info("No saved runs for this benchmark yet.")
        return

    records = []
    for run in benchmark["runs"]:
        entry = run["metrics"].get(metric, {"value": None, "samples": 0})
        records.append({"Run (UTC)": run["at"], "Timestamp source": run["time_source"],
                        names[metric]: entry["value"], "Samples": entry["samples"]})
    values = pd.DataFrame(records)
    points = values.dropna(subset=[names[metric]])
    if len(points) >= 2:
        plotted = points.assign(chart_time=pd.to_datetime(points["Run (UTC)"], utc=True, format="ISO8601"))
        chart = alt.Chart(plotted).mark_line(point=True).encode(
            x=alt.X("chart_time:T", title="Run (UTC)", scale=alt.Scale(type="utc")),
            y=alt.Y(field=names[metric], type="quantitative"),
            tooltip=[alt.Tooltip(field="Run (UTC)", type="nominal"),
                     alt.Tooltip(field=names[metric], type="quantitative"), "Samples:Q"],
        )
        st.altair_chart(chart)
    else:
        st.caption("At least two measured runs are needed to plot a trend.")
    st.dataframe(values.iloc[::-1], hide_index=True)

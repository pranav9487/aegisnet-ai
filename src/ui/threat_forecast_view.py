"""Present the forecast and its held-out observations in Streamlit."""
from pathlib import Path
import time

import pandas as pd
import streamlit as st

from src.memory.network_graph import NetworkGraph
from src.ui.threat_forecast import load_forecast


def _percentage(value: float | None) -> str:
    return f"{value:.1%}" if value is not None else "—"


def render_threat_forecast(events: Path, topology: Path, labels: dict[str, str]) -> None:
    st.markdown("#### Predictive threat intelligence")
    st.caption("Estimates the chance that the sensor log will record an alert during a UTC day. "
               "See Sensor health for capture coverage.")
    st.button("Refresh forecast")
    try:
        data = load_forecast(events, NetworkGraph(topology), now=time.time())
    except (OSError, ValueError, TypeError, KeyError):
        st.error("Could not read incident history or the lab topology.")
        return
    if not data["series"]:
        st.info("No eligible recorded sensor alerts in the last 90 days.")
        return

    options = {row["id"]: row for row in data["series"]}
    selected = st.selectbox("Forecast scope", list(options),
                            format_func=lambda key: labels.get(options[key]["name"], options[key]["name"]))
    row = options[selected]
    label = "Historical forecast" if data["historical"] else "Forecast for the current UTC day"
    st.caption(f"{label} · {data['forecast_date']} · Warning threshold {data['threshold']:.0%}")
    columns = st.columns(3)
    columns[0].metric("Chance of a recorded alert", _percentage(row["probability"]))
    columns[1].metric("Alert days in the last 7", row["recent_alert_days"] if row["recent_alert_days"] is not None else "—")
    columns[2].metric("Alert days in the prior 7", row["prior_alert_days"] if row["prior_alert_days"] is not None else "—")
    if row["notice"]:
        st.info(row["notice"])
    if row["trend"]:
        st.line_chart(pd.DataFrame(row["trend"]).set_index("date"), y="alerts")

    if result := row["evaluation"]:
        st.markdown("**Chronological holdout**")
        st.caption(f"{row['training_days']} training days · {result['days']} held-out days starting "
                   f"{row['holdout_start']} · {result['alert_days']} days with recorded alerts")
        st.table([
            {"Measure": "Warnings", "Result": str(result["warnings"])},
            {"Measure": "False alarms / missed alert days", "Result": f"{result['false_alarms']} / {result['misses']}"},
            {"Measure": "Precision / recall", "Result": f"{_percentage(result['precision'])} / {_percentage(result['recall'])}"},
            {"Measure": "False alarm rate", "Result": _percentage(result["false_alarm_rate"])},
            {"Measure": "Brier score / baseline Brier", "Result": f"{result['brier']:.3f} / {result['baseline_brier']:.3f}"},
        ])
        st.caption("Lower Brier scores are better. The baseline uses the same training window’s overall alert-day rate.")
        if covered := row["covered_evaluation"]:
            st.caption(f"Fully covered holdout · {covered['days']} of {result['days']} days · "
                       f"{covered['misses']} missed alert days · {covered['false_alarms']} false alarms · "
                       f"Brier {covered['brier']:.3f} / baseline {covered['baseline_brier']:.3f}. "
                       "Uses the same historically fitted model.")
        else:
            st.caption("No held-out UTC day has full recorded sensor coverage.")
        with st.expander("Held-out predictions"):
            st.dataframe([{
                "UTC day": item["date"], "Estimated chance": _percentage(item["probability"]),
                "Warning": "Yes" if item["probability"] >= data["threshold"] else "—",
                "Outcome": "Alert recorded" if item["alert_recorded"] else "No alert recorded",
            } for item in row["holdout"]], hide_index=True)

"""Show live sensor health and UTC coverage in Streamlit."""
from pathlib import Path
import time

import streamlit as st

from src.sensor.health import coverage_path, sensor_health


def render_sensor_health(events: Path) -> None:
    st.markdown("#### Sensor health and monitoring coverage")
    st.caption("Coverage measures intervals confirmed by the passive capture loop. "
               "Quiet traffic can be covered. Gaps indicate missing evidence.")
    st.toggle("Auto-refresh sensor health", value=True, key="sensor_health_live")

    @st.fragment(run_every=5 if st.session_state.sensor_health_live else None)
    def panel() -> None:
        st.button("Refresh sensor health")
        result = sensor_health(coverage_path(events), now=time.time())
        latest = result["latest"]
        columns = st.columns(3)
        columns[0].metric("Capture status", result["status"])
        columns[1].metric("Packets this session", f"{latest['packets']:,}" if latest else "—")
        coverage = result["coverage_24h"]
        columns[2].metric("Coverage in last 24 hours", f"{coverage:.2%}" if coverage is not None else "—")
        if latest:
            st.caption(f"Interface {latest['interface']} · Last heartbeat {latest['heartbeat_at']} · "
                       f"Processing errors this session {latest['errors']}")
        if result["status"] != "Capturing":
            st.info("Check the Docker defender and shared log directory for fresh heartbeat evidence.")
        if result["days"]:
            st.dataframe([{
                "UTC day": row["date"] + (" (in progress)" if row["partial"] else ""),
                "Covered seconds": round(row["covered_seconds"], 1),
                "Unverified seconds": round(row["window_seconds"] - row["covered_seconds"], 1),
            } for row in result["days"]], hide_index=True)

    panel()

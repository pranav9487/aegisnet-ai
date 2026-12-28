"""Dashboard display for a live HTTP check and adjacent IPsec counters."""

from pathlib import Path

import pandas as pd
import streamlit as st

from src.workload.ipsec_evidence import (
    CLIENT_IP, REQUEST_URL, SERVER_IP, EvidenceError, collect_evidence, record_dashboard_observation,
)


def render_ipsec_evidence(events_path: Path) -> None:
    """Run the read-only lab check on demand and keep the last observation visible."""
    st.subheader("IPsec Evidence Panel", anchor="ipsec-evidence-panel")
    st.caption("Live Docker lab · one client GET and before/after ESP counters from target-server.")
    if st.button("Check client request", key="check_ipsec_evidence", type="primary"):
        st.session_state.pop("ipsec_observation", None)
        try:
            with st.spinner("Checking the client request and ESP counters…"):
                observation = collect_evidence()
                record_dashboard_observation(events_path, observation)
                st.session_state["ipsec_observation"] = observation
        except EvidenceError as exc:
            st.error(str(exc))
            return

    observation = st.session_state.get("ipsec_observation")
    if observation is None:
        st.caption("Run a check while the client and server are running. Configured IPsec associations appear when present.")
        return

    status = f"HTTP {observation.http_status} · {observation.latency_ms:.2f} ms"
    if 200 <= observation.http_status < 300:
        st.success(status)
    else:
        st.warning(status)
    st.caption(f"GET {REQUEST_URL} from {CLIENT_IP} · {observation.observed_at:%H:%M:%S UTC}")

    rows = []
    advancing_directions = set()
    for sa in sorted(observation.before.keys() | observation.after.keys()):
        before = observation.before.get(sa)
        after = observation.after.get(sa)
        delta = after.increase_from(before) if before is not None and after is not None else None
        direction = "Client → Server" if sa.source == CLIENT_IP and sa.destination == SERVER_IP else "Server → Client"
        if delta is not None and delta.packets > 0 and delta.bytes > 0:
            advancing_directions.add(direction)
        rows.append({
            "Direction": direction,
            "Packets Δ": delta.packets if delta is not None else None,
            "Bytes Δ": delta.bytes if delta is not None else None,
            "SPI": f"0x{sa.spi:08x}",
            "Mode": sa.mode,
            "Packets before": before.packets if before is not None else None,
            "Packets after": after.packets if after is not None else None,
            "Bytes before": before.bytes if before is not None else None,
            "Bytes after": after.bytes if after is not None else None,
            "Association": "Added" if before is None else "Removed" if after is None else
                           "Counters reset" if delta is None else "Stable",
        })

    if not rows:
        st.info("No ESP security associations were observed for the lab pair.")
        return

    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    if len(advancing_directions) == 2:
        st.info("ESP packet and byte counters increased in both directions during the check.")
    elif advancing_directions:
        st.info("ESP packet and byte counters increased in one direction during the check.")
    else:
        st.info("No ESP packet and byte increase was observed on a stable association.")
    st.caption("These are aggregate ESP counters. Other lab traffic can contribute during the check.")

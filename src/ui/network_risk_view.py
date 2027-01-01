"""Display the same risk snapshots and incident evidence in Streamlit."""
from pathlib import Path
import time

import plotly.graph_objects as go
import streamlit as st

from src.memory.network_graph import NetworkGraph
from src.ui.network_risk import WINDOW_HOURS, network_risk

COLORS = {"High": "red", "Elevated": "orange", "Low": "green", "No recent evidence": "gray"}
LABELS = {
    "ARP_POISON_MITM": "ARP poisoning", "TCP_SESSION_HIJACK": "TCP session hijack",
    "ICMP_REDIRECT_POISON": "ICMP redirect", "DNS_SPOOF_MITM": "DNS spoofing",
    "ROGUE_DHCP_MITM": "Rogue DHCP", "MAC_FLOOD_CAM_OVERFLOW": "MAC flooding", "UDP_FLOOD": "UDP flooding",
}


def render_network_risk(events: Path, topology: Path) -> None:
    st.subheader("Network-wide security risk heatmap", anchor="network-risk")
    evidence = st.radio("Risk evidence", ("Saved incidents", "Recorded lab alerts"), horizontal=True)
    hours = st.selectbox("Risk window", WINDOW_HOURS, format_func=lambda value: "24 hours" if value == 24 else "7 days")
    saved = evidence == "Saved incidents"
    modeled = saved and st.checkbox("Show simulated DNS containment")

    @st.fragment(run_every=None if saved else 15)
    def risk_panel() -> None:
        st.button("Refresh risk")
        try:
            result = network_risk(events, NetworkGraph(topology), source="saved" if saved else "recorded",
                                  hours=hours, phase="modeled" if modeled else "observed", now=time.time())
        except (OSError, ValueError, TypeError, KeyError):
            st.error("Could not read the incident evidence or topology.")
            return

        stage = " · Simulated response" if modeled else ""
        st.caption(f"{result['feed']} · {'Example time' if saved else 'As of'} {result['as_of']}{stage}")
        summary = st.columns(3)
        summary[0].metric("Overall risk", f"{result['overall']}/100", help="Highest device or unattributed score.")
        summary[1].metric("Devices with recent evidence", sum(node["count"] > 0 for node in result["nodes"]))
        summary[2].metric("Unattributed alerts", result["unattributed"]["count"])
        rows = {row["id"]: row for row in [*result["nodes"], result["unattributed"]]}
        layout = st.columns(3)
        for index, row in enumerate(rows.values()):
            slot = layout[index % len(layout)]
            with slot.container(border=True):
                st.markdown(f"**{row['hostname']}**")
                st.badge(f"{row['score']}/100 · {row['level']}", color=COLORS[row["level"]])

        default = max(rows, key=lambda key: rows[key]["score"])
        selected = st.selectbox("Inspect risk evidence", list(rows), index=list(rows).index(default),
                                format_func=lambda key: rows[key]["hostname"], key="network_risk_selection")
        row = rows[selected]
        st.markdown("**Risk trend**")
        chart = go.Figure(go.Bar(
            x=[point["at"] for point in result["trend"]],
            y=[point["scores"][selected] for point in result["trend"]],
            marker_color="#70aad8",
        ))
        chart.update_layout(height=220, margin=dict(l=2, r=2, t=8, b=2),
                            xaxis_title="UTC", yaxis_title="Risk", yaxis_range=[0, 100])
        st.plotly_chart(chart)
        st.markdown(f"**Recent incident evidence · {row['count']}**")
        if row["incidents"]:
            st.dataframe([{
                "Incident": item["ref"], "Detector": LABELS.get(item["attack_class"], item["attack_class"]),
                "Severity": item["severity"], "UTC": item["at"], "Source evidence": item["attribution"],
                "Response": item["response"], "Points": item["points"], "Counted": item["counted"],
            } for item in row["incidents"]], hide_index=True)
            if row["count"] > len(row["incidents"]):
                st.caption(f"Showing the latest {len(row['incidents'])} alerts.")
        else:
            st.caption("No recent alerts were attributed to this row.")
        with st.expander("How risk is scored"):
            st.write("Severity contributes 10, 25, 40, or 65 points. Points decay across the selected window. "
                     "Only the strongest alert of each detector class contributes to each row. A recorded isolation "
                     "with a linked passing probe halves that alert’s points until rollback or failed verification. "
                     "The saved example can illustrate the same adjustment for DNS. Quiet or unmonitored periods may have no evidence.")

    risk_panel()

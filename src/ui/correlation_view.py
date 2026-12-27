"""Streamlit investigation panel for multi-stage incidents."""
from datetime import datetime, timezone

import streamlit as st

from src.memory.network_graph import get_default_graph
from src.ui.incident_correlation import Incident, correlate
from src.ui.replay import replay_alert


def guided_replay() -> list[dict]:
    """Use fresh fixture summaries with illustrative times, separate from both dashboard feeds."""
    events = []
    for attack, seconds in (("ROGUE_DHCP_MITM", 0), ("DNS_SPOOF_MITM", 4), ("ICMP_REDIRECT_POISON", 12)):
        event = replay_alert(attack)
        events.append({**event, "timestamp": float(seconds)})
    return events


def _inspect(ref: str, replay_enabled: bool) -> None:
    key = "incident_selection_replay" if replay_enabled else "incident_selection_live"
    st.session_state[key] = ref


def _timeline(case: Incident, labels: dict[str, str], guided: bool, replay_enabled: bool) -> None:
    left, middle, right = st.columns(3)
    left.metric("Peak severity", case.severity)
    middle.metric("Detector classes", len(case.classes))
    right.metric("Time span", f"{case.duration:g} s")
    st.markdown(f"**Investigate · {case.hostname}** ({case.ip}) · {len(case.stages)} linked alerts")
    st.caption("Linked by observed source MAC or source IP in the same inventory entry. "
               "A match does not prove a common actor or cause.")
    if any("IP differs" in stage.evidence for stage in case.stages):
        st.caption("An IP differs from the inventory binding. The observed MAC supplied the link for that row.")
    if len({s.timestamp for s in case.stages}) < len(case.stages):
        st.caption("Equal timestamps are sorted by alert ID. Their order is unknown.")

    rows = []
    for stage in case.stages:
        stamp = (f"+{stage.timestamp:g} s" if guided else
                 datetime.fromtimestamp(stage.timestamp, timezone.utc).isoformat(timespec="milliseconds"))
        rows.append({
            "Demo time" if guided else "Time (UTC)": stamp,
            "Detector": labels[stage.attack], "Severity": stage.severity, "Source evidence": stage.evidence,
            "Destination": stage.destination, "ATT&CK": stage.technique, "Alert ID": stage.ref,
        })
    if len(rows) > 15:
        st.caption("Showing the last 15 alerts. All linked alerts are available in the evidence selector.")
    st.table(rows[-15:])
    by_ref = {stage.ref: stage for stage in case.stages}
    selected = st.selectbox("Linked alert", list(by_ref), key=f"stage_{guided}_{case.case_id}",
                            format_func=lambda ref: f"{labels[by_ref[ref].attack]} · {ref}")
    st.caption(f"Detector measurement · {by_ref[selected].measurement}")
    if not guided:
        st.button("Open in Incident Evidence", key="open_linked_alert", on_click=_inspect,
                  args=(selected, replay_enabled), help="Select this alert in the evidence and defense preview below.")


def render_correlation(alerts: list[dict], replay_enabled: bool, labels: dict[str, str]) -> None:
    st.subheader("Multi-Stage Incident Correlation", anchor="incident-correlation")
    with st.container(border=True):
        source, window = st.columns([2, 1])
        mode = source.radio("Correlation source", ["Current feed", "Guided replay"], horizontal=True,
                            key="correlation_source")
        seconds = window.selectbox("Correlation window", [10, 60, 300], index=1,
                                   format_func=lambda value: f"{value} seconds", key="correlation_window")
        guided = mode == "Guided replay"
        if guided:
            st.info("Guided replay · Three saved summaries with example timings. No live traffic or feed changes.")
        else:
            origin = "Replay" if replay_enabled else "Live"
            st.caption(f"{origin} feed · Last {len(alerts)} of up to 500 alerts across all detectors. "
                       "Repeated IDs count once. Unattributed floods stay separate.")
        try:
            cases = correlate(guided_replay() if guided else alerts, get_default_graph(),
                              replay_enabled=guided or replay_enabled, window_seconds=seconds)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            st.warning(f"Correlation unavailable · {exc}")
            return
        if not cases:
            st.caption("No multi-stage incident. Two distinct detector classes must match one untrusted lab "
                       "source within the window. Try Guided replay to see an example.")
            return
        by_id = {case.case_id: case for case in cases}
        latest = cases[0]
        choice = st.selectbox(
            f"Correlated incidents ({len(cases)})", ["Follow latest", *by_id],
            format_func=lambda ref: f"Follow latest · {latest.case_id}" if ref == "Follow latest" else
            f"{ref} · {by_id[ref].hostname} · {len(by_id[ref].stages)} alerts",
            key=f"correlated_{guided}_{replay_enabled}",
        )
        case = latest if choice == "Follow latest" else by_id[choice]
        if not guided:
            st.caption(f"{case.origin} · {case.case_id}")
        _timeline(case, labels, guided, replay_enabled)

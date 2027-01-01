"""Run and review saved defense simulations from Streamlit."""
from pathlib import Path
import sqlite3

import streamlit as st

from src.ui.defense_workflow import decide_run, public_run, save_run, start_saved_run
from src.ui.recovery_demo import SCENARIOS

MODES = {"Monitor Only": "monitor", "Assisted": "assisted", "Autonomous": "autonomous"}


def render_defense_workflow(path: Path, catalog: Path, topology: Path, labels: dict[str, str]) -> None:
    st.subheader("Defense Workflow", anchor="defense-workflow")
    st.caption("Choose a saved example to score the evidence and rehearse the defensive response in memory.")
    with st.form("saved_defense_workflow"):
        ref = st.selectbox("Saved incident", list(labels), format_func=labels.__getitem__)
        mode = st.radio("Workflow mode", list(MODES), horizontal=True)
        scenario = st.selectbox("Post-policy probe", list(SCENARIOS),
                                index=list(SCENARIOS).index("Healthy connection"))
        submitted = st.form_submit_button("Run workflow")
    if submitted:
        try:
            selected_mode = MODES[mode]
            run = start_saved_run(ref, selected_mode, scenario if selected_mode != "monitor" else None,
                                  rules=catalog, topology=topology)
            save_run(path, run)
            st.session_state["scored_defense_run"] = public_run(run)
        except (OSError, ValueError, sqlite3.Error):
            st.error("Could not score the saved incident or save its workflow.")
            return
    result = st.session_state.get("scored_defense_run")
    if not result:
        return
    if result["status"] == "Awaiting approval":
        approve, decline = st.columns(2)
        approved = approve.button("Approve simulation")
        rejected = decline.button("Decline simulation")
        if approved or rejected:
            try:
                run = decide_run(path, result["id"], "approve" if approved else "reject",
                                 lambda pending: start_saved_run(
                                     pending["ref"], "assisted", pending["scenario"],
                                     rules=catalog, topology=topology,
                                 ))
                result = public_run(run)
                st.session_state["scored_defense_run"] = result
                st.rerun()
            except (OSError, ValueError, sqlite3.Error):
                st.error("Could not advance this workflow. Start a new run to review the current evidence.")
    st.markdown(f"**{labels[result['attack_class']]} · {result['alert_id']} · {result['status']}**")
    if confidence := result.get("confidence"):
        st.markdown("#### Autonomous defense confidence")
        st.metric("Evidence score", f"{confidence['score']}/100", help="A fixed evidence score for the simulation.")
        st.caption(confidence["band"])
        cutoffs = confidence["thresholds"]
        st.caption(f"{cutoffs['automatic']}+ automatic simulation eligible · "
                   f"{cutoffs['approval']}–{cutoffs['automatic'] - 1} approval · "
                   f"{cutoffs['monitor']}–{cutoffs['approval'] - 1} increase monitoring · "
                   f"Below {cutoffs['monitor']} record and reassess.")
        st.caption("This heuristic score has no probability calibration. Policy and impact checks still apply.")
        st.table([{"Factor": row["label"], "Points": f"{row['points']}/{row['maximum']}", "Evidence": row["evidence"]}
                  for row in confidence["factors"]])
    with st.expander("Workflow timeline"):
        st.table([{"Stage": stage["name"], "Outcome": stage["outcome"], "Evidence": stage["detail"]}
                  for stage in result["stages"]])

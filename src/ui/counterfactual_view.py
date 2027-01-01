"""Show fixed alternatives for the selected saved incident in Streamlit."""
from pathlib import Path

import streamlit as st

from src.memory.network_graph import NetworkGraph
from src.ui.counterfactual import compare_responses
from src.ui.defense_workflow import SIMULATIONS
from src.ui.replay import REPLAY_CLASSES


def render_counterfactual(scope: str, ref: str, topology: Path) -> None:
    if (scope == "fixture" and ref not in REPLAY_CLASSES) or (scope == "simulation" and ref not in SIMULATIONS):
        return
    st.subheader("Counterfactual AI Decision Analysis", anchor="counterfactual-ai-decision-analysis")
    st.caption("Compare defensive responses against the same saved incident using the lab topology. "
               "Availability, containment, and recovery measurements require separate evidence.")
    key = (scope, ref, str(topology))
    if st.button("Compare responses", key="counterfactual_compare"):
        try:
            result = compare_responses(scope, ref, NetworkGraph(topology))
        except (OSError, ValueError, TypeError, KeyError):
            st.session_state.pop("counterfactual_result", None)
            st.error("The saved incident or its topology could not be compared.")
            return
        st.session_state["counterfactual_result"] = (key, result)
    selected = st.session_state.get("counterfactual_result")
    if not selected or selected[0] != key:
        return
    result = selected[1]
    st.caption(f"{result['incident_id']} · {result['source']} · {result['outcome_basis']}")
    st.write(result["recommendation"])
    st.table([{
        "Response": row["name"], "Safety": row["safety"], "Projected effect": row["effect"],
        "Actions": " · ".join(row["actions"]) or "—", "Evidence": row["reason"],
    } for row in result["responses"]])
    with st.expander("Compare projected paths"):
        rows = result["responses"]
        observed = rows[0]["paths"]
        by_response = [{path["name"]: path["after"] for path in row["paths"]} for row in rows]
        if observed:
            st.table([{"Service path": path["name"], **{
                row["name"]: states.get(path["name"], "—") for row, states in zip(rows, by_response)
            }} for path in observed])
        else:
            st.caption("The baseline topology has no modeled paths for this comparison.")
    st.caption("Saved inputs have no recorded containment or recovery outcome. All paths shown here are projections.")

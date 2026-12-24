"""Streamlit history and repeat-case recommendation for the recovery demo."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from src.memory.failure_history import DemoFailure, load_demo_failures, save_demo_failure
from src.ui.recovery_demo import DEMO_POLICY_ID, SCENARIOS, RecoveryDemo


def render_failure_history(path: Path, new_run: RecoveryDemo | None) -> None:
    """Save a completed demo rollback and explain recommendations for repeated cases."""
    st.subheader("Failure History")
    st.caption("Recovery demo only. History is saved locally and recommendations are previews.")
    try:
        if (new_run and new_run.failure_id and new_run.failure_confidence is not None
                and new_run.post_policy["rollback_triggered"] and not new_run.policy_active):
            save_demo_failure(path, DemoFailure(
                failure_id=new_run.failure_id,
                scenario=new_run.scenario,
                policy_id=DEMO_POLICY_ID,
                recorded_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                latency_ms=new_run.post_policy["latency_ms"],
                threshold_ms=new_run.threshold_ms,
                icmp_ok=new_run.post_policy["icmp_ok"],
                http_ok=new_run.post_policy["http_ok"],
                recovery_passed=bool(new_run.follow_up and new_run.follow_up["passed"]),
                confidence=new_run.failure_confidence,
            ))
        history = load_demo_failures(path)
    except (OSError, sqlite3.Error) as exc:
        st.error(f"Could not load or save local failure history. {exc}")
        return

    if history:
        st.dataframe(pd.DataFrame([{
            "Failure ID": record.failure_id,
            "Case": record.scenario,
            "Policy": record.policy_id,
            "Probe evidence": record.reason,
            "Follow-up": "Passed" if record.recovery_passed else "Unconfirmed",
            "Confidence": record.confidence,
            "Recorded (UTC)": record.recorded_at,
        } for record in history]), hide_index=True, use_container_width=True,
            column_config={"Confidence": st.column_config.NumberColumn(format="%.2f")})
    else:
        st.info("No failures recorded. Run High latency or Packet loss in the recovery and rollback demo to add one.")

    st.markdown("**Repeat-case demo**")
    with st.form("repeat_failure_form"):
        choice_col, run_col = st.columns([3, 1], vertical_alignment="bottom")
        with choice_col:
            scenario = st.selectbox("Case to repeat", list(SCENARIOS), key="failure_repeat_case")
        with run_col:
            run = st.form_submit_button("Run repeat case", type="primary")
    if run:
        try:
            matches = load_demo_failures(path, match=(scenario, DEMO_POLICY_ID))
        except (OSError, sqlite3.Error) as exc:
            st.error(f"Could not look up the repeated case. {exc}")
            return
        st.session_state["failure_repeat_result"] = (scenario, matches[0] if matches else None)

    result = st.session_state.get("failure_repeat_result")
    if result is not None:
        repeated_case, match = result
        with st.container(border=True):
            st.markdown(f"**{repeated_case}** · candidate policy {DEMO_POLICY_ID}")
            if match:
                st.success("MONITOR_ONLY recommended")
                st.write(f"Failure {match.failure_id} matched the same case and candidate policy. "
                         f"The prior health check failed: {match.reason}. The verifier rolled back that policy.")
                st.caption("The preview recommends monitoring without reapplying the demo policy.")
            else:
                st.info("No matching rollback for this case and policy. No memory-based recommendation.")

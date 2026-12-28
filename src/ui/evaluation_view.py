"""Display and run offline evaluation in the Streamlit dashboard."""
from pathlib import Path
import sqlite3

import pandas as pd
import streamlit as st

from src.ui.evaluation_center import evaluation_history, run_evaluation


def _result(passed: bool) -> str:
    return "Pass" if passed else "Fail"


def _summary(run: dict) -> dict[str, str]:
    summary = run["summary"]
    return {
        "Detector hits": f"{summary['detections']}/{summary['detector_trials']}",
        "Benign cases flagged": f"{summary['benign_alerted']}/{summary['benign_cases']}",
        "Policy safety checks passed": f"{summary['policy_passed']}/{summary['policy_checks']}",
        "Simulated recovery checks passed": f"{summary['recovery_passed']}/{summary['recovery_checks']}",
    }


def render_evaluation(path: Path, rules: Path, class_labels: dict[str, str]) -> None:
    st.subheader("Automated Evaluation Center", anchor="automated-evaluation-center")
    st.caption("Offline · 20 paired trials per detector · seed 42 · synthetic recovery")
    st.caption("This run needs no Docker, model calls, or live network traffic.")
    try:
        if st.button("Run offline evaluation", type="primary"):
            with st.spinner("Checking detectors, policy safety and simulated recovery…"):
                st.session_state["evaluation_selection"] = run_evaluation(path, rules)["id"]
        runs = {run["id"]: run for run in evaluation_history(path)}
    except (OSError, ValueError, KeyError, sqlite3.Error):
        st.error("Evaluation could not read its inputs or save its report.")
        return
    if not runs:
        st.caption("Run the evaluation to generate a report.")
        return

    def choice(run_id: str) -> str:
        run = runs[run_id]
        revision = run.get("revision")
        return f"{run['started_at'][:19].replace('T', ' ')} UTC · {_result(run['passed'])} · {revision[:7] if revision else 'Unknown revision'}"

    selection = st.session_state.get("evaluation_selection")
    if selection not in runs:
        st.session_state["evaluation_selection"] = next(iter(runs))
    selected = st.selectbox("Evaluation history", list(runs), format_func=choice, key="evaluation_selection")
    report = runs[selected]
    (st.success if report["passed"] else st.error)("Evaluation passed" if report["passed"] else "Evaluation failed")
    st.caption(f"{choice(selected)} · {report['elapsed_ms']:,.1f} ms")
    for column, (label, value) in zip(st.columns(4), _summary(report).items()):
        column.metric(label, value)

    st.markdown("**Detector and benign cases**")
    st.dataframe(pd.DataFrame([{
        "Detector": class_labels.get(row["attack_class"], row["attack_class"]), "Detected": f"{row['hits']}/{row['trials']}",
        "Recall / floor": f"{row['recall_pct']:g}% / {row['floor_pct']:g}%", "Valid alerts": f"{row['valid']}/{row['hits']}",
        "Symbolic matches": f"{row['rule_matches']}/{row['valid']}", "Benign flagged": f"{row['benign_alerted']}/{row['trials']}",
        "Mean replay (ms)": row["detection_ms"], "Result": _result(row["passed"]),
    } for row in report["detectors"]]), hide_index=True)
    st.markdown("**Policy safety**")
    st.dataframe(pd.DataFrame([{
        "Case": class_labels.get(row["case"], row["case"]), "Result": _result(row["passed"]),
        "Expected behavior": row["evidence"],
    } for row in report["policy"]]), hide_index=True)
    st.markdown("**Simulated recovery**")
    st.caption("The shared verifier runs with synthetic probes and an in-memory policy.")
    st.dataframe(pd.DataFrame([{
        "Scenario": row["scenario"], "Probe (ms)": row["latency_ms"],
        "Probe outcome": _result(row["probe_passed"]),
        "Policy": "Kept" if row["policy_active"] else "Rolled back" if row["rollback"] else "Inactive",
        "Follow-up": "—" if row["follow_up_passed"] is None else _result(row["follow_up_passed"]),
        "Result": _result(row["passed"]),
    } for row in report["recovery"]]), hide_index=True)

    ordered = list(runs)
    previous = next((runs[key] for key in ordered[ordered.index(selected) + 1:]
                     if runs[key]["profile"] == report["profile"]), None)
    if previous:
        st.markdown("**Previous comparable run**")
        prior = _summary(previous)
        st.dataframe(pd.DataFrame([{"Metric": label, "Selected run": value, "Previous run": prior[label]}
                                   for label, value in _summary(report).items()]), hide_index=True)

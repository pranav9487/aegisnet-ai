"""Streamlit controls for proposing and reviewing SERA-IDS rule revisions."""
import sqlite3

import streamlit as st

from src.ui.decision_comparison import knowledge_path
from src.ui.knowledge_workflow import change_knowledge, knowledge_snapshot


def render_knowledge_base(reviews_path) -> None:
    st.subheader("SERA-IDS Knowledge Base", anchor="sera-ids-knowledge-base")
    st.caption("Propose a rule change from a saved false-positive review and check it against the labeled replay cases.")
    path = knowledge_path()
    try:
        data = knowledge_snapshot(path, reviews_path)
    except (OSError, sqlite3.Error, ValueError):
        st.error("Could not read the local rule revisions or decision reviews.")
        return

    def request(action: str, **payload) -> None:
        try:
            revision = change_knowledge(path, reviews_path, action, payload)
        except (ValueError, OSError, sqlite3.Error) as exc:
            st.error(str(exc))
        else:
            st.session_state["sera_revision"] = revision
            st.rerun()

    reviews = {review["id"]: review for review in data["reviews"]}
    if reviews:
        review_id = st.selectbox("False-positive review", list(reviews),
                                 format_func=lambda key: f"{reviews[key]['incident']} · {reviews[key]['origin']}")
        review = reviews[review_id]
        rule_id = st.selectbox("Matching rule", review["rules"], key=f"sera_rule_{review_id}")
        st.caption(f"Proposed exclusion · {review['metric']} = {review['value']}")
        if st.button("Propose revision"):
            request("propose", review_id=review_id, rule_id=rule_id)
    else:
        st.info("Save a False positive decision review on an incident with a matching catalog rule.")

    rows = {row["revision"]: row for row in data["revisions"]}
    if not rows:
        return
    choices = list(rows)
    selected = st.session_state.get("sera_revision")
    revision = st.selectbox("Rule revision", choices, index=choices.index(selected) if selected in choices else 0,
                            format_func=lambda key: f"{rows[key]['rule_id']} · {key[:8]} · "
                            f"{'Active' if rows[key]['active'] else rows[key]['state']}")
    row = rows[revision]
    st.caption(f"Review · {row['evidence']['incident']} · {row['evidence']['origin']}")
    st.table(row["conditions"])
    report = row["report"]
    if report:
        st.write(f"{report['cases']} labeled cases · Correct classifications "
                 f"{report['baseline_correct']} → {report['candidate_correct']} · "
                 f"Rule matches {report['baseline_rule_matches']} → {report['candidate_rule_matches']}")
        if report["passed"]:
            st.success("Evaluation passed")
        else:
            st.warning("Evaluation blocked approval")
        if report["regressions"]:
            st.write("Regressions · " + ", ".join(report["regressions"]))
        if not report["evaluated_rule_cases"]:
            st.info("The rule did not appear in any evaluation shortlist.")
        if report["changes"]:
            st.dataframe(report["changes"], hide_index=True)

    if row["state"] == "Draft":
        if st.button("Evaluate revision"):
            request("evaluate", revision=revision)
        can_approve = bool(report and report["passed"] and row["evaluation_current"])
        approved = st.checkbox("Confirm approval", key=f"sera_approve_{revision}",
                               disabled=not can_approve)
        if st.button("Approve revision", disabled=not (approved and can_approve)):
            request("approve", revision=revision, confirm=True)
    if row["active"]:
        rollback = st.checkbox("Confirm rollback", key=f"sera_rollback_{revision}")
        if st.button("Roll back revision", disabled=not rollback):
            request("rollback", revision=revision, confirm=True)

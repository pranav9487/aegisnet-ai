"""Display incident-scoped decision comparison in Streamlit."""
import streamlit as st

from src.ui.decision_comparison import compare_decisions
from src.ui.incident_evidence import identifier


def render_decision_comparison(alert: dict, scope: str, events: list[dict], labels: dict[str, str]) -> None:
    ref = identifier(alert["raw_payload"].get("alert_id"))
    token = (scope, ref, alert["timestamp"])
    with st.expander("Explainable AI Decision Comparison"):
        st.caption("Compare the same observation across recorded triage, a dry-run response, and local rule retrieval.")
        run_comparison = st.button("Compare decisions", key="compare_incident_decisions")
        run_llm = st.button("Run LLM triage", key="run_incident_llm")
        st.caption("Run LLM triage sends the protocol and numeric observations to the configured provider.")
        if run_comparison or run_llm:
            with st.spinner("Comparing decisions…"):
                result = compare_decisions(alert, scope, events, run_llm=run_llm)
                st.session_state["incident_comparison"] = (token, result)
        saved = st.session_state.get("incident_comparison")
        if saved is None or saved[0] != token:
            return
        result = saved[1]
        value = result["value"] if result["value"] is not None else "Unavailable"
        st.caption(f"{result['incident_id'] or 'Alert ID unavailable'} · {result['metric']} · {value}")
        st.table([{
            "Method": item["method"], "Source": item["source"],
            "Classification": labels.get(item["classification"], item["classification"]) or "—",
            "Response or catalog guidance": item["response"] or "—",
            "Model confidence": f"{item['confidence']:.0%}" if item["confidence"] is not None else "—",
            "Evidence": item["explanation"], "Rule IDs": ", ".join(item["rule_ids"]) or "—",
        } for item in result["methods"]])
        st.markdown("**Classification agreement**")
        for pair in result["class_comparisons"]:
            st.text(f"{pair['left']} and {pair['right']} · {pair['result']}")
        if not result["class_comparisons"]:
            st.caption("At least two methods need a classification to compare.")
        if result["sera_shortlist"]:
            st.markdown("**SERA-IDS shortlist**")
            st.caption(f"{result['sera_pool_size']} indexed candidates · {len(result['sera_shortlist'])} shortlisted")
            st.table([{"Rule": rule["id"], "Class": labels.get(rule["class"], rule["class"]),
                       "Predicates": "Passed" if rule["retained"] else "Failed",
                       "Conditions and observations": rule["conditions"], "Catalog guidance": rule["guidance"]}
                      for rule in result["sera_shortlist"]])

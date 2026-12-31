"""Display the on-demand Docker defense check in Streamlit."""
import streamlit as st

from src.workload import defense_effectiveness


def render_defense_effectiveness() -> None:
    st.markdown("#### Defense effectiveness")
    st.caption("Live Docker check in a disposable lab. Runs benign HTTP requests before, "
               "during, and after a temporary server filter.")
    if st.button("Run defense verification"):
        st.session_state.pop("defense_effectiveness_result", None)
        with st.spinner("Checking the temporary Docker lab…"):
            try:
                st.session_state["defense_effectiveness_result"] = defense_effectiveness.run_verification()
            except defense_effectiveness.BenchmarkError as exc:
                st.error(str(exc))
    result = st.session_state.get("defense_effectiveness_result")
    if result is None:
        return

    if result["verified"]:
        st.success("Defense effectiveness verified")
    else:
        st.warning("Defense effectiveness unverified. Review the measurements below.")
    st.dataframe([
        {"Phase": row["phase"], "Protected client": row["protected_client"], "Test client": row["test_client"]}
        for row in result["stages"]
    ], hide_index=True)
    st.write(f"Temporary filter packet hits · {result['drop_packets']}")
    st.dataframe([
        {"ESP direction": label, "Packets Δ": delta["packets"] if delta else None,
         "Bytes Δ": delta["bytes"] if delta else None}
        for label, delta in (
            ("Client → Server", result["esp"]["client_to_server"]),
            ("Server → Client", result["esp"]["server_to_client"]),
        )
    ], hide_index=True)

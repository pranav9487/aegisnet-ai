"""Show provider reliability measured in the current Streamlit process."""
import streamlit as st

from src.agents.providers import metrics


def render_provider_status() -> None:
    st.markdown("#### AI provider status")
    st.caption("Calls made by this Streamlit process since startup. Availability reflects the last attempt.")
    st.button("Refresh provider status")
    data = metrics.snapshot()
    selected = {None: "No requests yet", "groq": "Groq", "gemini": "Gemini", "exhausted": "Local fallback"}
    st.write(f"Last route · {selected[data['last_selected']]}")
    for column, title, key in zip(st.columns(3), ("Completed routes", "Gemini failovers", "Provider chains exhausted"),
                                  ("routes", "gemini_failovers", "exhausted")):
        column.metric(title, data[key])
    st.dataframe([{
        "Provider": {"groq": "Groq", "gemini": "Gemini"}[row["provider"]],
        "Model": row["model"],
        "Configured": "Yes" if row["configured"] else "No",
        "Last attempt": (row["last_attempt"] or {}).get("status", "Awaiting request"),
        "Latency (ms)": (row["last_attempt"] or {}).get("latency_ms"),
        "Requests": row["requests"],
        "Reported tokens": row["tokens"],
        "Invalid replies": f"{row['invalid']}/{row['responses']}" if row["responses"] else "—",
    } for row in data["providers"]], hide_index=True)

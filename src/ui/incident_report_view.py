"""Offer the selected incident report through Streamlit's native download control."""
import streamlit as st

from src.ui.incident_reports import FORMATS, ORIGINS, IncidentReport, render_report


@st.cache_data(max_entries=24, show_spinner=False)
def _export(report: IncidentReport, file_format: str) -> tuple[bytes, str, str]:
    return render_report(report, file_format)


def render_report_download(report: IncidentReport) -> None:
    incident = report["incident"]
    # Identical incident evidence keeps the original export time across polling reruns.
    marker = {key: value for key, value in report.items() if key != "generated_at"}
    previous = st.session_state.get("incident_report_export")
    if previous and previous[0] == marker:
        report = previous[1]
    else:
        st.session_state["incident_report_export"] = (marker, report)

    prefix = f"{incident['evidence_source']}_{incident['id']}"
    st.caption(f"{ORIGINS[incident['evidence_source']]} incident report")
    file_format = st.selectbox("Report format", list(FORMATS), format_func=str.upper, key=f"report_format_{prefix}")
    try:
        data, mime, filename = _export(report, file_format)
    except ImportError:
        st.error("PDF export requires ReportLab. Install the project requirements or select JSON or CSV.")
        return
    st.download_button("Download Incident Report", data=data, mime=mime,
                       file_name=filename, key=f"incident_report_{prefix}")

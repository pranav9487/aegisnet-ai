"""Streamlit entry point for the automated research report."""
from pathlib import Path
import time

import streamlit as st

from src.ui.research_report import build_research_report, export_research_report
from src.ui.security_history import WINDOWS


def render_research_report(events: Path, reports: dict[str, Path]) -> None:
    st.subheader("Automated Research Report")
    days = st.selectbox("Incident window", WINDOWS, index=1, format_func=lambda count: f"Last {count} UTC days",
                        key="research_report_days")
    report = build_research_report(events, reports, days, now=time.time())
    incidents = report["incidents"]
    total = incidents["total"]
    incident_summary = f"{total:,} unique sensor alerts" if total is not None else "Live incident data unavailable"
    st.caption(f"{incidents['start_date']} to {incidents['end_date']} (UTC) · {incident_summary}")
    st.table([{"Benchmark": section["name"], "Evidence": section["evidence_source"],
               "Saved runs": section["run_count"],
               "Latest (UTC)": section["latest"]["at"] if section["latest"] else
               ("Unreadable" if section["status"] == "unreadable" else "Unavailable")}
              for section in report["benchmarks"]])
    file_format = st.selectbox("Research report format", ("pdf", "json"), format_func=str.upper)
    try:
        content, mime, filename = export_research_report(report, file_format)
    except ImportError:
        st.warning("PDF export requires ReportLab. Install the project requirements or choose JSON.")
        return
    st.download_button("Download research report", content, file_name=filename, mime=mime)

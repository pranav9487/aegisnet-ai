"""Capture and verify the selected incident's sealed forensic evidence."""
from pathlib import Path
import sqlite3

import streamlit as st

from src.ui.forensic_audit import (
    audit_path, export_json, load_archive, parse_checkpoint, recent_seals, save_seal, verify_archive,
)
from src.ui.incident_reports import IncidentReport


def render_forensic_audit(events: Path, scope: str, ref: str, report: IncidentReport) -> None:
    st.markdown("#### Tamper-Evident Forensic Audit Trail")
    st.caption("Seal a redacted incident snapshot. Keep its checkpoint in a separate trusted location "
               "to verify the archive later.")
    path = audit_path(events)
    selection_key = f"audit_selection_{scope}_{ref}"
    try:
        if st.button("Seal incident evidence", key=f"audit_create_{scope}_{ref}"):
            seal = save_seal(path, scope, ref, report)
            st.session_state[selection_key] = seal["audit_id"]
        seals = {row["audit_id"]: row for row in recent_seals(path, scope, ref)}
        if not seals:
            st.info("This incident has no sealed evidence yet.")
            return
        if st.session_state.get(selection_key) not in seals:
            st.session_state[selection_key] = next(iter(seals))
        selected = st.selectbox("Audit seal", list(seals), key=selection_key,
                                format_func=lambda key: f"{seals[key]['sealed_at']} · {key[:8]}")
        archive = load_archive(path, scope, ref, selected)
    except (OSError, ValueError, sqlite3.Error):
        st.error("The audit archive could not be read or written.")
        return
    if archive is None:
        st.error("The selected audit seal is missing.")
        return

    seal = seals[selected]
    st.caption(f"{seal['incident']} · {seal['origin'].replace('_', ' ').capitalize()} · {seal['record_count']} sealed records")
    bundle, checkpoint_column = st.columns(2)
    bundle.download_button("Download audit bundle", export_json(archive["bundle"]),
                           f"forensic-bundle-{selected}.json", mime="application/json", key=f"audit_bundle_{selected}")
    checkpoint_column.download_button("Download checkpoint", export_json(archive["checkpoint"]),
                                      f"forensic-checkpoint-{selected}.json", mime="application/json",
                                      key=f"audit_checkpoint_{selected}")
    proof = st.file_uploader("Previously saved checkpoint (optional)", type=["json"], key=f"audit_upload_{selected}")
    if st.button("Verify audit trail", key=f"audit_verify_{selected}"):
        try:
            supplied = parse_checkpoint(proof.getvalue()) if proof else None
            result = verify_archive(archive, supplied)
        except ValueError as exc:
            st.error(str(exc))
            return
        basis = "External checkpoint" if supplied else "Stored checkpoint"
        st.write(f"{basis} · {result['checked']} of {result['records']} records checked")
        if result["valid"]:
            st.success(result["message"])
        else:
            at = f" Record {result['failed_at']}." if result["failed_at"] is not None else ""
            st.error(f"Integrity check failed. {result['message']}{at}")
    st.caption("A stored checkpoint is a local consistency check. A separately kept checkpoint provides independent evidence.")

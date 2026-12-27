"""Read-only dashboard comparison of proposed and hypothetical defenses."""
import streamlit as st

from src.memory.defense_impact import simulate_impact
from src.memory.network_graph import get_default_graph


def render_defense_impact(alert: dict | None, preview: dict | None) -> None:
    st.subheader("Defense Impact Simulator", anchor="defense-impact-simulator")
    st.caption("Digital twin · Predictions from the configured topology. No commands, probes or policy changes.")
    with st.container(border=True):
        mode = st.radio("Compare with baseline", ["Defender proposal", "Test MAC isolation", "No change"],
                        horizontal=True, key="twin_mode")
        try:
            topology = get_default_graph()
            if mode == "Test MAC isolation":
                nodes = topology.graph.nodes
                choices = sorted(nodes, key=lambda ip: (not nodes[ip]["can_block_ip"], ip))
                source = st.selectbox(
                    "Hypothetical source", choices, key="twin_source",
                    format_func=lambda ip: f"{nodes[ip]['hostname']} · {ip} · "
                                           + ("Protected" if not nodes[ip]["can_block_ip"] else "Untrusted"),
                )
                proposal = {"status": "Would isolate source MAC", "target_mac": nodes[source]["mac"]}
                st.caption("Independent what-if · Filter this source at server input. The lab stays unchanged.")
            elif mode == "No change":
                proposal = {"status": "No change"}
            else:
                if not alert or not preview:
                    st.info("Select an incident with a defense preview or choose Test MAC isolation to explore the lab.")
                    return
                proposal = preview
                reference = alert.get("incident_id") or alert["raw_payload"].get("alert_id")
                st.caption(f"Selected incident · {reference} · {preview['status']}")
            impact = simulate_impact(topology, proposal)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
            st.warning(f"Impact unavailable · {exc}")
            return

        if impact.verdict == "Blocked":
            st.error(f"Blocked · {impact.reason} The table shows what would happen if the filter took effect.")
        elif impact.verdict == "Review":
            st.warning(f"Review · {impact.reason}")
        else:
            st.success(f"{impact.verdict} · {impact.reason}")

        for effect in impact.effects:
            st.write(effect)
        if mode == "Defender proposal" and alert and alert["attack_class"] == "UDP_FLOOD":
            if not alert["raw_payload"].get("layer4_state", {}).get("src_ip") and impact.sources:
                st.caption("Aggregate alert · The plan covers eligible inventory sources. The sensor did not identify a sender.")

        sources, protected, edges = st.columns(3)
        sources.metric("Inventory sources targeted", len(impact.sources))
        sources.caption(", ".join(impact.sources) or "No named source")
        protected.metric("Protected sources targeted", len(impact.protected))
        protected.caption(", ".join(impact.protected) or "None")
        edges.metric("Links removed", impact.removed_edges)
        edges.caption("Rate caps keep links in place")
        st.table([{"Traffic path": path.name, "Baseline": path.before, "Projected": path.after}
                  for path in impact.paths])
        st.caption("Available means a path exists in the graph. Monitor and enforcement links are excluded. "
                   "Not modeled means the inventory has no matching path.")
        st.caption("Rollback · Choose No change to discard the projection. Live rollback readiness and service health "
                   "require separate verification.")

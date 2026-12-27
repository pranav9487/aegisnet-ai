"""Streamlit controls for a session-scoped Docker tunnel monitor."""

import streamlit as st

from src.workload.tunnel_health import INTERVAL, Monitor


def render_tunnel_health(replay: bool) -> None:
    st.subheader("Tunnel health")
    monitor = st.session_state.setdefault("tunnel_monitor", Monitor())
    if replay:
        monitor.disarm()
        monitor.last_tick = None
        st.session_state["watch_tunnel"] = False
        st.info("Monitoring and recovery are off in replay. Turn off Show replay results to use the live Docker lab.")
        return

    st.caption("Live Docker · victim-client → target-server · TCP/8080 · ESP transport")
    watching = st.toggle("Monitor every 10 seconds", key="watch_tunnel",
                         help="Checks both peers and sends one HTTP GET when the managed entries are complete. "
                              "Keep this dashboard tab connected.")
    if not watching:
        monitor.disarm()
        monitor.last_tick = None

    @st.fragment(run_every=INTERVAL if watching else None)
    def panel() -> None:
        check_now = st.button("Check tunnel now", key="check_tunnel")
        if st.session_state.get("restore_tunnel") and monitor.last and monitor.last.status == "Incomplete":
            with st.spinner("Rechecking both peers and restoring the managed link…"):
                monitor.tick(manual=True)
        elif watching or check_now:
            monitor.tick(force=check_now)

        if monitor.last and monitor.last.status == "Incomplete":
            st.caption("Restore reapplies missing lab IPsec configuration on both peers and verifies the result.")
            st.button("Restore and verify", key="restore_tunnel", type="primary")

        if watching:
            if monitor.armed:
                st.warning("Automatic repair armed for one attempt. " + (
                    "Missing entries detected. Waiting for confirmation." if monitor.missing_since is not None
                    else "Waiting for two checks with missing entries."
                ))
                st.button("Cancel automatic repair", key="cancel_tunnel", on_click=monitor.disarm)
            else:
                st.button("Arm one automatic repair", key="arm_tunnel",
                          on_click=setattr, args=(monitor, "armed", True))
                st.caption("Optional · Reconfigures only the managed lab link after two incomplete checks "
                           "at least 10 s apart. One attempt, then disarms. 60 s automatic cooldown across tabs.")

        if not monitor.last:
            st.info("Monitoring is off. Check once or start monitoring while the lab is running.")
            return
        sample = monitor.last
        st.caption(f"{'Monitoring' if watching else 'Paused · last sample only'} · "
                   f"Checked {monitor.checked:%Y-%m-%d %H:%M:%S UTC} · Repairs this session: {monitor.attempts}")
        if sample.verification:
            st.success(f"{sample.status} · {sample.detail}")
            result = sample.verification
            left, center, right = st.columns(3)
            left.metric("HTTP 200", f"{result.observation.latency_ms:.2f} ms")
            for col, label, delta in zip((center, right), ("Client → Server", "Server → Client"),
                                         result.increments, strict=True):
                col.metric(label, f"+{delta.packets} packets", f"+{delta.bytes} bytes", delta_color="off")
            st.caption("Target-side ESP deltas include all traffic on these associations during the check.")
        elif sample.status == "Incomplete":
            st.warning(f"Missing IPsec entries · {sample.detail}")
        else:
            st.error(f"Protection unverified · {sample.detail}")

        if monitor.last_recovery:
            repair = monitor.last_recovery
            st.markdown(f"**Last {repair.mode} recovery · {repair.outcome}**  "
                        f"\n{repair.finished:%H:%M:%S UTC} · {repair.elapsed_ms / 1000:.2f} s including verification")
            if repair.sample.status != "Protected":
                st.caption(repair.sample.detail)

    panel()

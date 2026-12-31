"""Interactive evidence playback for Streamlit."""
import time

import streamlit as st

from src.ui.incident_playback import playback_json


def render_playback(playback: dict) -> None:
    with st.expander("Security Incident Timeline and Forensic Playback"):
        st.caption("Play advances one evidence step per second. UTC times and offsets come from the saved records.")
        token = (playback["source"], playback["incident"])
        state = st.session_state.get("forensic_playback")
        refresh = st.button("Refresh timeline")
        if not state or state["token"] != token or refresh:
            state = {"token": token, "snapshot": playback, "index": 0, "stage": "All stages", "playing": False}
            st.session_state["forensic_playback"] = state
            st.session_state["forensic_stage"] = "All stages"

        @st.fragment(run_every=0.25 if state["playing"] else None)
        def player() -> None:
            snapshot = state["snapshot"]
            options = ["All stages", *dict.fromkeys(frame["stage"] for frame in snapshot["frames"])]
            stage = st.selectbox("Filter by stage", options, key="forensic_stage")
            if stage != state["stage"]:
                state.update(stage=stage, index=0, playing=False)
            frames = [frame for frame in snapshot["frames"] if stage == "All stages" or stage == frame["stage"]]
            last = len(frames) - 1

            if state["playing"] and time.monotonic() >= state["advance_at"]:
                state["index"] = min(last, state["index"] + 1)
                if state["index"] == last:
                    state["playing"] = False
                    st.rerun()
                state["advance_at"] = time.monotonic() + 1

            controls = st.columns(3)
            if controls[0].button("Pause" if state["playing"] else "Play", disabled=last == 0):
                state["playing"] = not state["playing"]
                if state["playing"]:
                    if state["index"] == last:
                        state["index"] = 0
                    state["advance_at"] = time.monotonic() + 1
                st.rerun()
            if controls[1].button("Previous step", disabled=state["index"] == 0):
                state.update(index=state["index"] - 1, playing=False)
            if controls[2].button("Next step", disabled=state["index"] == last):
                state.update(index=state["index"] + 1, playing=False)

            def seek() -> None:
                state.update(index=st.session_state["forensic_seek"] - 1, playing=False)

            if last:
                st.session_state["forensic_seek"] = state["index"] + 1
                st.slider("Playback position", 1, len(frames), key="forensic_seek", on_change=seek)

            frame = frames[state["index"]]
            st.caption(f"{snapshot['incident']} · {snapshot['source']} · Step {state['index'] + 1} of {len(frames)}")
            st.markdown(f"#### {frame['stage']}")
            when = frame["time"] or "No recorded time"
            elapsed = f" · +{frame['elapsed_ms']:g} ms" if frame["elapsed_ms"] is not None else ""
            st.text(f"{frame['provenance']} · {when}{elapsed}")
            if frame["evidence"]:
                st.table([{"Evidence": item["label"], "Value": item["value"]} for item in frame["evidence"]])
            else:
                st.caption("No additional evidence fields were recorded.")
            if snapshot["nodes"]:
                st.markdown("**Configured lab topology**")
                st.caption("Highlights show the selected step's context.")
                for column, node in zip(st.columns(len(snapshot["nodes"])), snapshot["nodes"]):
                    column.text(node["name"])
                    column.caption(node["ip"])
                    if mark := frame["focus"].get(node["ip"]):
                        column.info(mark)
            st.caption(snapshot["outcome"])
            st.download_button("Download playback evidence", playback_json(snapshot),
                               file_name=f"{snapshot['incident']}-playback.json", mime="application/json",
                               on_click="ignore")

        player()

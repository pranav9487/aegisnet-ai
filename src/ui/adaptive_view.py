"""Read-only comparison of traffic baselines with the lab's fixed limits."""
import json
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st
from jsonschema import Draft7Validator, ValidationError

from src.sensor.adaptive import Baseline, Rate, WARMUP, Window
from src.sensor.packet_engine import MAC_FLOOD_THRESHOLD, UDP_RATE_THRESHOLD

_SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "AdaptiveRates-v1.json"
_LIMITS = {"UDP/9000 packets": ("udp", UDP_RATE_THRESHOLD), "Distinct source MACs": ("mac", MAC_FLOOD_THRESHOLD)}


@lru_cache(maxsize=1)
def _validator() -> Draft7Validator:
    return Draft7Validator(json.loads(_SCHEMA.read_text(encoding="utf-8")))


def _invalid_number(value: str) -> None:
    raise ValueError(f"Invalid number: {value}")


def read_snapshot(path: Path) -> tuple[float, list[Window]]:
    data = json.loads(path.read_text(encoding="utf-8"), parse_constant=_invalid_number)
    _validator().validate(data)
    return data["ended_at"], data["windows"]


def example_windows() -> list[Window]:
    """Run labeled, synthetic counts through the same estimators as the sensor."""
    udp = Baseline(UDP_RATE_THRESHOLD)
    mac = Baseline(MAC_FLOOD_THRESHOLD)
    windows = []
    for second in range(1, 41):
        packets, sources = (0, 1, 1)[second % 3], (1, 2, 2)[second % 3]
        if second == 30:
            packets, sources = UDP_RATE_THRESHOLD + 1, MAC_FLOOD_THRESHOLD + 1
        if second == 40:
            packets, sources = 8, 12
        windows.append(Window(udp=udp.observe(packets), mac=mac.observe(sources)))
    return windows


def comparison(rate: Rate, fixed: int) -> str:
    fixed_hit = rate["count"] > fixed
    if rate["limit"] is None:
        return "Fixed exceeded during warm-up" if fixed_hit else "Learning"
    if rate["count"] > rate["limit"]:
        return "Both limits exceeded" if fixed_hit else "Adaptive only"
    return "Fixed only" if fixed_hit else "Within limits"


def render_adaptive(path: Path, replay_enabled: bool) -> None:
    st.subheader("Adaptive Anomaly Detection", anchor="adaptive-anomaly-detection")
    st.caption("Observation only · Completed one-second windows. These findings never trigger enforcement.")
    with st.container(border=True):
        left, right = st.columns(2)
        if replay_enabled:
            example = True
            left.caption("Replay mode · Live sensor readings are hidden.")
        else:
            example = left.radio("Baseline source", ["Live sensor", "Guided example"],
                                 horizontal=True, key="adaptive_source") == "Guided example"
        label = right.radio("Traffic measurement", list(_LIMITS), horizontal=True, key="adaptive_metric")
        key, fixed = _LIMITS[label]
        stale = False
        if example:
            windows = example_windows()
            st.info("Synthetic counts · Second 30 exceeds both limits. Second 40 crosses only the learned limit. "
                    "This example is independent of selected incidents and generates no network traffic.")
            x = list(range(1, len(windows) + 1))
            axis = "Example second"
        else:
            try:
                ended, windows = read_snapshot(path)
            except FileNotFoundError:
                st.info("Waiting for adaptive samples. Start the updated passive sensor in blue-ai-defender "
                        "or select Guided example.")
                return
            except (OSError, ValueError, ValidationError):
                st.warning("Adaptive snapshot unavailable or invalid. Check the sensor and its shared log directory.")
                return
            age = time.time() - ended
            stale = age > 5 or age < -2
            last = datetime.fromtimestamp(ended, timezone.utc)
            if stale:
                st.warning("Stale sensor data · Historical samples only. Check the sensor process and clock.")
            st.caption(f"Last completed window · {last:%Y-%m-%d %H:%M:%S UTC} · {len(windows)} windows shown")
            x = list(range(1 - len(windows), 1))
            axis = "Seconds relative to last window"

        series = [window[key] for window in windows]
        latest = series[-1]
        state = comparison(latest, fixed)
        current, center, adaptive, static = st.columns(4)
        current.metric("Last count", latest["count"])
        center.metric("Baseline median", "—" if latest["median"] is None else f"{latest['median']:g}")
        adaptive.metric("Learned limit", "—" if latest["limit"] is None else f"{latest['limit']:g}")
        static.metric("Fixed limit", fixed)
        if latest["limit"] is None:
            st.progress(latest["samples"] / WARMUP,
                        text=f"{state} · {latest['samples']} of {WARMUP} prior eligible windows")
        elif stale:
            st.caption(f"Last recorded comparison · {state}")
        elif state == "Within limits":
            st.success(f"Within limits · {latest['samples']} prior eligible windows")
        else:
            st.warning(f"{state} · {latest['samples']} prior eligible windows. Investigate before acting.")

        fig = go.Figure()
        for field, name, color, dash in (
            ("count", "Observed", "#38bdf8", "solid"),
            ("median", "Baseline", "#34d399", "dot"),
            ("limit", "Learned limit", "#f59e0b", "dash"),
        ):
            fig.add_scatter(x=x, y=[item[field] for item in series], name=name,
                            mode="lines+markers" if field == "count" else "lines",
                            line=dict(color=color, dash=dash, width=2))
        if st.toggle("Show fixed limit on chart", value=example, key=f"adaptive_scale_{example}"):
            fig.add_scatter(x=[x[0], x[-1]], y=[fixed, fixed], name="Fixed limit",
                            mode="lines", line=dict(color="#f87171", dash="dash", width=2))
        fig.update_layout(height=280, margin=dict(l=10, r=10, b=10, t=12),
                          legend=dict(orientation="h", y=1.03, yanchor="bottom"),
                          xaxis_title=axis, yaxis_title=f"{label} / s", yaxis_rangemode="tozero",
                          hovermode="x unified")
        st.plotly_chart(fig, key="adaptive_chart", width="stretch", config={"displayModeBar": False})
        findings = [{axis: at, "Count": rate["count"], "Learned limit": rate["limit"],
                     "Fixed limit": fixed, "Comparison": comparison(rate, fixed)}
                    for at, rate in zip(x, series, strict=True)
                    if comparison(rate, fixed) not in ("Within limits", "Learning")]
        if findings:
            st.caption(f"{len(findings)} flagged windows in this chart · newest first, up to 10 shown")
            st.table(findings[-10:][::-1])
        with st.expander("How the baseline learns"):
            st.write("After 20 eligible seconds, the limit is the median plus the larger of 3 counts or "
                     "3 × 1.4826 × median absolute deviation. Each metric learns from up to 120 prior "
                     "eligible windows. Counts above either available limit stay out of that baseline.")
            st.caption("The fixed comparison uses the same one-second buckets as this chart. The original "
                       "detectors use sliding windows, so their alert times can differ.")

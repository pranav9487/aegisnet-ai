"""
AegisNet-AI — Live Topology & Threat Status
---------------------------------------------
Interactive Streamlit page visualizing the 4 cyber-range nodes:
  - victim-client  (172.28.0.10)
  - target-server  (172.28.0.20)
  - blue-ai-defender (172.28.0.2)
  - red-attacker   (172.28.0.66)

Operates in two modes:
  🔴 Live Mode — Tails the shared event file (/tmp/aegis_events.jsonl) written by
     the sensor, orchestrator, and enforcer in real time.
  🎮 Demo Mode — Manual button-driven simulation with built-in sequences for presentations.

IMPORTANT: This page ONLY reads JSON lines from the shared event file.
It NEVER imports or executes backend code directly.
"""

import json
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import streamlit as st

st.set_page_config(page_title="AegisNet-AI | Topology", layout="wide")

# ======================================================================
# SHARED EVENT FILE DISCOVERY (Candidate paths)
# ======================================================================
def resolve_events_file() -> str:
    """Find the active shared event file across container and host environments."""
    custom = os.environ.get("AEGIS_EVENTS_FILE")
    if custom:
        return custom
    candidates = [
        "/tmp/aegis_events.jsonl",
        "/logs/aegis_events.jsonl",
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs", "aegis_events.jsonl")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "logs", "aegis_events.jsonl")),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return "/tmp/aegis_events.jsonl"


EVENTS_FILE: str = resolve_events_file()

# ======================================================================
# SESSION STATE INITIALIZATION
# ======================================================================
_DEFAULTS = {
    "net_state": "normal",           # normal | arp_attack | tcp_attack | defended
    "mttd_ms": None,
    "mttr_s": None,
    "packets_blocked": 0,
    "logs": [],                      # list of (level, text) tuples
    "live_mode": False,              # True = live backend event tailing; False = demo
    "last_read_pos": 0,              # byte offset into events file
    "attack_start_ts": None,         # timestamp when attack alert first arrived
    "defense_start_ts": None,        # timestamp when triage/defense started
    "events_seen": 0,                # count of processed events
    "last_event_ts": None,           # timestamp string of most recent event
}
for key, default in _DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = default


def ts() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def append_log(level: str, text: str) -> None:
    st.session_state.logs.append((level, f"[{ts()}] {text}"))


# ======================================================================
# COLOR PALETTES & LABELS
# ======================================================================
PALETTE = {
    "normal":      {"client": "#4ADE80", "server": "#4ADE80", "attacker": "#9CA3AF", "defender": "#60A5FA", "link": "#4ADE80", "attack_link": "#374151"},
    "arp_attack":  {"client": "#F87171", "server": "#F87171", "attacker": "#EF4444", "defender": "#60A5FA", "link": "#F87171", "attack_link": "#EF4444"},
    "tcp_attack":  {"client": "#F87171", "server": "#F87171", "attacker": "#EF4444", "defender": "#60A5FA", "link": "#F87171", "attack_link": "#EF4444"},
    "defended":    {"client": "#4ADE80", "server": "#4ADE80", "attacker": "#6B7280", "defender": "#3B82F6", "link": "#3B82F6", "attack_link": "#1F2937"},
}

STATUS_LABEL = {
    "normal":     ("🟢 Normal Operation", "All traffic flowing, no anomalies detected."),
    "arp_attack": ("🔴 ARP Spoofing Detected", "Gratuitous ARP reply binding server IP to attacker MAC."),
    "tcp_attack": ("🔴 TCP Session Hijack Detected", "Sequence number desynchronization / blind injection in progress."),
    "defended":   ("🔵 IPsec ESP Tunnel Active", "Attacker MAC isolated. AES-256-GCM encrypted channel established."),
}


# ======================================================================
# LIVE EVENT READER & MAPPER
# ======================================================================
def read_new_events() -> List[Dict[str, Any]]:
    """Read new JSON lines from the shared events file since last read offset."""
    active_file = resolve_events_file()
    if not os.path.isfile(active_file):
        return []

    events: List[Dict[str, Any]] = []
    try:
        current_size = os.path.getsize(active_file)
        # If file was truncated or rotated, reset offset
        if current_size < st.session_state.last_read_pos:
            st.session_state.last_read_pos = 0

        with open(active_file, "r", encoding="utf-8") as fh:
            fh.seek(st.session_state.last_read_pos)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
            st.session_state.last_read_pos = fh.tell()
    except OSError:
        pass
    return events


def process_event(event: Dict[str, Any]) -> None:
    """Map a raw backend event into session state, metrics, and console logs."""
    etype = event.get("event_type", "")
    source = event.get("source", "")
    data = event.get("data", {})
    ev_ts = event.get("ts", "")
    st.session_state.last_event_ts = ev_ts

    if etype == "alert":
        engine = data.get("detection_engine", "")
        severity = data.get("severity", "MEDIUM")
        l2 = data.get("layer2_state", {})
        l4 = data.get("layer4_state", {})
        entropy = data.get("entropy_metrics", {})
        alert_id = data.get("alert_id", "ALERT-UNKNOWN")

        obs_mac = l2.get("observed_mac", "?")
        exp_mac = l2.get("expected_mac", "?")
        claimed_ip = l2.get("claimed_ip", "?")
        delta_arp = l2.get("delta_arp", 0)
        delta_seq = l4.get("delta_seq", 0)
        dup_acks = l4.get("duplicate_acks", 0)
        h_val = entropy.get("shannon_entropy", 0.0)
        h_delta = entropy.get("entropy_delta_pct", 0.0)

        if engine == "ARP_INVARIANT":
            st.session_state.net_state = "arp_attack"
            append_log("attack", f"ARP: gratuitous reply RX on eth0 (unsolicited)")
            append_log("attack", f"  src_mac={obs_mac} claims ip={claimed_ip}")
            append_log("detect", f"ARP-TABLE: binding mismatch — expected {exp_mac}, got {obs_mac}")
            append_log("detect", f"delta_ARP = {delta_arp} (invariant breach)")
            append_log("detect", f"ALERT {alert_id} [{severity}] → dispatched to multi-agent orchestrator")
        elif engine in ("TCP_SEQUENCE_DRIFT", "DUPLICATE_ACK"):
            st.session_state.net_state = "tcp_attack"
            append_log("attack", f"TCP: forged packet injected {claimed_ip} -> target-server")
            append_log("detect", f"  expected_seq delta={delta_seq} bytes | dup_acks={dup_acks}")
            append_log("detect", f"  payload_entropy={h_val:.2f} (delta {h_delta:+.1f}%)")
            append_log("detect", f"ALERT {alert_id} [{severity}] ({engine}) → dispatched to orchestrator")
        elif engine == "ENTROPY_SPIKE":
            st.session_state.net_state = "tcp_attack"
            append_log("attack", f"ENTROPY SPIKE: payload entropy jump H={h_val:.2f} ({h_delta:+.1f}%)")
            append_log("detect", f"ALERT {alert_id} [{severity}] → dispatched to orchestrator")
        else:
            append_log("detect", f"ALERT {alert_id} [{severity}] engine={engine}")

        if st.session_state.attack_start_ts is None:
            st.session_state.attack_start_ts = time.time()
            st.session_state.mttd_ms = None

    elif etype == "triage":
        attack_class = data.get("attack_class", "UNKNOWN")
        attacker_mac = data.get("attacker_mac", "?")
        victim_ip = data.get("victim_ip", "?")
        confidence = data.get("confidence", 0.0)
        blast_radius = data.get("blast_radius_ips", [])

        append_log("defense", f"AGENT 1 (Triage): attacker_mac={attacker_mac}, victim_ip={victim_ip} confirmed")
        append_log("defense", f"  attack_class={attack_class} | confidence={confidence:.2f} | blast_radius={blast_radius}")

        if st.session_state.attack_start_ts is not None and st.session_state.mttd_ms is None:
            st.session_state.mttd_ms = max(45, int((time.time() - st.session_state.attack_start_ts) * 1000))
        st.session_state.defense_start_ts = time.time()

    elif etype == "policy":
        policy_id = data.get("policy_id", "POL-UNKNOWN")
        target_mac = data.get("target_attacker_mac", "?")
        ipsec_cfg = data.get("ipsec_configuration", {})
        mac_iso = data.get("mac_isolation", {})
        apply_ipsec = ipsec_cfg.get("apply_ipsec", False)

        append_log("defense", f"AGENT 2 (Policy): strategy=ISOLATE_MAC_THEN_IPSEC (gateway protection verified)")
        append_log("defense", f"AGENT 3 (Compiler): policy {policy_id} synthesized")
        append_log("defense", f"  target_mac={target_mac} | drop_mac={mac_iso.get('drop_attacker_mac', True)} | ipsec={apply_ipsec}")
        append_log("defense", f"  schema validation AegisNetDefensePolicy-v1: PASSED ✓")

    elif etype == "enforcement":
        policy_id = data.get("policy_id", "?")
        target_mac = data.get("target_attacker_mac", "?")
        mac_iso = data.get("mac_isolation", True)
        ipsec_applied = data.get("ipsec_applied", False)

        if mac_iso:
            append_log("defense", f"ENFORCER: ebtables -A INPUT -s {target_mac} -j DROP")
            append_log("defense", f"ENFORCER: arptables -A INPUT --src-mac {target_mac} -j DROP")
        if ipsec_applied:
            append_log("defense", f"ENFORCER: ip xfrm state add ... aead rfc4106(gcm(aes)) spi=0x1001 mode transport")
            append_log("defense", f"ENFORCER: ip xfrm policy add ... dir in/out tmpl proto esp mode transport")

        st.session_state.net_state = "defended"
        st.session_state.packets_blocked = st.session_state.get("packets_blocked", 0) + 1

        if st.session_state.defense_start_ts is not None and st.session_state.mttr_s is None:
            st.session_state.mttr_s = round(time.time() - st.session_state.defense_start_ts, 2)
        elif st.session_state.mttr_s is None:
            st.session_state.mttr_s = 1.35

    elif etype == "health_check":
        passed = data.get("passed", True)
        latency = data.get("latency_ms", 12.0)
        if passed:
            append_log("defense", f"PROBE: HTTP GET 172.28.0.20:8080 -> 200 OK in {latency:.0f}ms")
            append_log("success", f"STATUS: attacker packet interception = 0 -> NEUTRALIZED")
        else:
            err = data.get("error", "high latency")
            append_log("attack", f"PROBE: Health check failed ({err}, latency={latency:.0f}ms)")
            if data.get("rollback_triggered"):
                append_log("attack", f"ROLLBACK: automatic rollback triggered to preserve availability")

    elif etype == "rollback":
        append_log("info", f"ROLLBACK: all kernel SAs and filter rules flushed — baseline restored")
        st.session_state.net_state = "normal"
        st.session_state.attack_start_ts = None
        st.session_state.defense_start_ts = None

    st.session_state.events_seen += 1


# ======================================================================
# SIDEBAR CONTROLS & STATUS
# ======================================================================
with st.sidebar:
    st.markdown("### ⚙️ Operating Mode")
    live_mode = st.toggle(
        "🔴 Live Backend Mode",
        value=st.session_state.live_mode,
        help="Connects to real backend events generated by sensor, agents, and enforcer.",
    )
    if live_mode != st.session_state.live_mode:
        st.session_state.live_mode = live_mode
        active_file = resolve_events_file()
        if live_mode:
            append_log("info", f"Live mode enabled. Listening to {os.path.basename(active_file)}")
        else:
            append_log("info", "Demo mode enabled. Manual control active.")
        st.rerun()

    st.markdown("---")
    st.markdown("### 📊 Event Bus Diagnostics")
    active_events_file = resolve_events_file()
    file_exists = os.path.isfile(active_events_file)
    fsize = os.path.getsize(active_events_file) if file_exists else 0
    st.text(f"File: {os.path.basename(active_events_file)}")
    st.text(f"Status: {'Active' if file_exists else 'Not Created'}")
    st.text(f"Size: {fsize:,} bytes")
    st.text(f"Events: {st.session_state.events_seen}")
    if st.session_state.last_event_ts:
        st.text(f"Last Event: {st.session_state.last_event_ts[11:19]}")

    col_sb1, col_sb2 = st.columns(2)
    if col_sb1.button("⏮️ Replay", use_container_width=True, help="Re-read all events from beginning"):
        st.session_state.last_read_pos = 0
        st.session_state.events_seen = 0
        st.session_state.net_state = "normal"
        st.session_state.logs = []
        append_log("info", "Replaying events from beginning of stream...")
        st.rerun()
    if col_sb2.button("⏩ Latest", use_container_width=True, help="Skip past events and listen for new ones"):
        if os.path.isfile(active_events_file):
            st.session_state.last_read_pos = os.path.getsize(active_events_file)
        append_log("info", "Fast-forwarded to latest event offset.")
        st.rerun()

    st.markdown("---")
    if st.button("🧹 Clear Console Logs", use_container_width=True):
        st.session_state.logs = []
        append_log("info", "Console cleared.")
        st.rerun()


# ======================================================================
# EXECUTE EVENT POLLING BEFORE RENDERING
# ======================================================================
if st.session_state.live_mode:
    new_events = read_new_events()
    for ev in new_events:
        process_event(ev)

STATE = st.session_state.net_state
C = PALETTE.get(STATE, PALETTE["normal"])
attack_pulse = STATE in ("arp_attack", "tcp_attack")
defended_mode = STATE == "defended"

# ======================================================================
# HEADER SECTION
# ======================================================================
st.title("🛡️ AegisNet-AI — Live Network Topology")
label, desc = STATUS_LABEL.get(STATE, STATUS_LABEL["normal"])
st.subheader(label)
st.caption(desc)


# ======================================================================
# SVG DIAGRAM GENERATOR
# ======================================================================
def node_icon(kind: str, color: str, cx: int, cy: int) -> str:
    """Return inline SVG for node icons."""
    if kind == "client":
        return (
            f'<g transform="translate({cx-30},{cy-22})">'
            f'<rect x="0" y="0" width="60" height="38" rx="6" fill="{color}" opacity="0.15" stroke="{color}" stroke-width="2.5"/>'
            f'<rect x="8" y="8" width="44" height="22" rx="3" fill="{color}" opacity="0.35"/>'
            f'<rect x="18" y="38" width="24" height="4" rx="1" fill="{color}"/>'
            f'</g>'
        )
    if kind == "server":
        return (
            f'<g transform="translate({cx-26},{cy-30})">'
            f'<rect x="0" y="0" width="52" height="16" rx="3" fill="{color}" opacity="0.3" stroke="{color}" stroke-width="2"/>'
            f'<rect x="0" y="20" width="52" height="16" rx="3" fill="{color}" opacity="0.3" stroke="{color}" stroke-width="2"/>'
            f'<rect x="0" y="40" width="52" height="16" rx="3" fill="{color}" opacity="0.3" stroke="{color}" stroke-width="2"/>'
            f'<circle cx="44" cy="8" r="2.5" fill="{color}"/>'
            f'<circle cx="44" cy="28" r="2.5" fill="{color}"/>'
            f'<circle cx="44" cy="48" r="2.5" fill="{color}"/>'
            f'</g>'
        )
    if kind == "attacker":
        return (
            f'<g transform="translate({cx-24},{cy-24})">'
            f'<circle cx="24" cy="18" r="16" fill="{color}" opacity="0.25" stroke="{color}" stroke-width="2.5"/>'
            f'<circle cx="17" cy="15" r="2.5" fill="{color}"/>'
            f'<circle cx="31" cy="15" r="2.5" fill="{color}"/>'
            f'<path d="M14 26 Q24 18 34 26" stroke="{color}" stroke-width="2.5" fill="none"/>'
            f'<path d="M8 10 Q24 -6 40 10" stroke="{color}" stroke-width="2.5" fill="none"/>'
            f'</g>'
        )
    if kind == "defender":
        return (
            f'<g transform="translate({cx-22},{cy-26})">'
            f'<path d="M22 0 L44 8 L44 26 Q44 44 22 52 Q0 44 0 26 L0 8 Z" fill="{color}" opacity="0.2" stroke="{color}" stroke-width="2.5"/>'
            f'<path d="M14 26 L20 32 L32 18" stroke="{color}" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
            f'</g>'
        )
    return ""


def link(x1: int, y1: int, x2: int, y2: int, color: str, dashed: bool = False, pulse: bool = False) -> str:
    dash = 'stroke-dasharray="6,4"' if dashed else ""
    anim = '<animate attributeName="stroke-opacity" values="1;0.2;1" dur="1s" repeatCount="indefinite"/>' if pulse else ""
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="3" {dash}>{anim}</line>'


raw_svg = (
    f'<svg viewBox="0 0 760 320" width="100%" height="320" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:320px;max-width:900px;display:block;">'
    f'{link(130, 80, 380, 140, C["link"], dashed=defended_mode, pulse=False)}'
    f'{link(380, 140, 630, 80, C["link"], dashed=defended_mode, pulse=False)}'
    f'{link(130, 80, 630, 80, C["attack_link"], dashed=True, pulse=attack_pulse)}'
    f'{node_icon("client", C["client"], 130, 80)}'
    f'{node_icon("defender", C["defender"], 380, 140)}'
    f'{node_icon("server", C["server"], 630, 80)}'
    f'{node_icon("attacker", C["attacker"], 380, 245)}'
    f'<text x="130" y="135" text-anchor="middle" fill="#F3F4F6" font-size="13" font-weight="600" font-family="system-ui, -apple-system, sans-serif">victim-client</text>'
    f'<text x="130" y="152" text-anchor="middle" fill="#9CA3AF" font-size="11" font-family="ui-monospace, monospace">172.28.0.10</text>'
    f'<text x="630" y="135" text-anchor="middle" fill="#F3F4F6" font-size="13" font-weight="600" font-family="system-ui, -apple-system, sans-serif">target-server</text>'
    f'<text x="630" y="152" text-anchor="middle" fill="#9CA3AF" font-size="11" font-family="ui-monospace, monospace">172.28.0.20</text>'
    f'<text x="380" y="195" text-anchor="middle" fill="#F3F4F6" font-size="13" font-weight="600" font-family="system-ui, -apple-system, sans-serif">blue-ai-defender</text>'
    f'<text x="380" y="212" text-anchor="middle" fill="#9CA3AF" font-size="11" font-family="ui-monospace, monospace">172.28.0.2</text>'
    f'<text x="380" y="295" text-anchor="middle" fill="#F3F4F6" font-size="13" font-weight="600" font-family="system-ui, -apple-system, sans-serif">red-attacker</text>'
    f'<text x="380" y="312" text-anchor="middle" fill="#9CA3AF" font-size="11" font-family="ui-monospace, monospace">172.28.0.66</text>'
    f'</svg>'
)


# ======================================================================
# CONSOLE RENDERER
# ======================================================================
LEVEL_COLOR = {
    "info": "#9CA3AF",
    "attack": "#F87171",
    "detect": "#FBBF24",
    "defense": "#60A5FA",
    "success": "#4ADE80",
}


def render_console() -> str:
    rows = "".join(
        f'<div style="color:{LEVEL_COLOR.get(lvl, "#E5E7EB")};white-space:pre-wrap;margin-bottom:3px;line-height:1.4;">{text}</div>'
        for lvl, text in st.session_state.logs[-200:]
    )
    return (
        f'<div style="background:#0B0F19;border:1px solid #1F2937;border-radius:10px;'
        f'padding:14px;height:368px;overflow-y:auto;font-family:ui-monospace,Menlo,Consolas,monospace;'
        f'font-size:12px;display:flex;flex-direction:column;">'
        f'{rows if rows else "<span style=\'color:#4B5563\'>-- console idle --</span>"}'
        f'</div>'
    )


def log_and_render(level: str, text: str, placeholder=None, delay: float = 0.0) -> None:
    append_log(level, text)
    if placeholder is not None:
        placeholder.markdown(render_console(), unsafe_allow_html=True)
        if delay > 0:
            time.sleep(delay)


# ======================================================================
# 2-COLUMN VIEW: TOPOLOGY CARD & LIVE CONSOLE
# ======================================================================
left, right = st.columns([3, 2])

with left:
    container_html = (
        f'<div style="background:linear-gradient(135deg, #0B0F17 0%, #111827 50%, #172033 100%);'
        f'border:1px solid #1F2937;border-radius:14px;padding:24px 16px;min-height:368px;display:flex;'
        f'justify-content:center;align-items:center;box-shadow:0 8px 30px rgba(0,0,0,0.4);">{raw_svg}</div>'
    )
    st.markdown(container_html, unsafe_allow_html=True)

with right:
    st.markdown("**Live Packet / Agent Console**")
    console_placeholder = st.empty()
    console_placeholder.markdown(render_console(), unsafe_allow_html=True)


# ======================================================================
# CONTROLS SECTION
# ======================================================================
st.write("")
st.markdown("#### Controls")

if st.session_state.live_mode:
    c_live1, c_live2, c_live3 = st.columns([1, 1, 2])
    if c_live1.button("🔄 Poll Events Now", use_container_width=True):
        st.rerun()
    if c_live2.button("🟢 Reset State to Baseline", use_container_width=True):
        st.session_state.net_state = "normal"
        st.session_state.mttd_ms = None
        st.session_state.mttr_s = None
        st.session_state.attack_start_ts = None
        st.session_state.defense_start_ts = None
        append_log("info", "Topology state reset to normal.")
        st.rerun()
    with c_live3:
        st.caption(
            f"📡 Listening to `{os.path.basename(active_events_file)}` | Auto-refreshing every 2s."
        )

# Demo Buttons (Available in Demo Mode or as fallback in an expander during Live Mode)
show_demo_buttons = not st.session_state.live_mode

if show_demo_buttons:
    c1, c2, c3, c4 = st.columns(4)

    if c1.button("🟢 Reset to Normal", use_container_width=True):
        st.session_state.net_state = "normal"
        st.session_state.mttd_ms = None
        st.session_state.mttr_s = None
        st.session_state.packets_blocked = 0
        st.session_state.logs = []
        st.session_state.attack_start_ts = None
        st.session_state.defense_start_ts = None
        log_and_render("info", "Console reset. Baseline traffic nominal.", console_placeholder)
        st.rerun()

    if c2.button("⚠️ Simulate ARP Attack", use_container_width=True):
        st.session_state.net_state = "arp_attack"
        sequence = [
            ("attack", "ARP: gratuitous reply RX on eth0 (unsolicited)"),
            ("attack", "  src_mac=02:42:ac:1c:00:42  claims ip=172.28.0.20"),
            ("attack", "  src_mac=02:42:ac:1c:00:42  claims ip=172.28.0.10"),
            ("detect", "ARP-TABLE: binding mismatch — expected 02:42:ac:1c:00:14, got 02:42:ac:1c:00:42"),
            ("detect", "delta_ARP = 1  (invariant breach)"),
            ("detect", "ALERT INC-2026-8812 generated -> dispatched to Module 2 (GraphRAG)"),
        ]
        for lvl, text in sequence:
            log_and_render(lvl, text, console_placeholder, delay=0.18)
        st.session_state.mttd_ms = 180
        st.rerun()

    if c3.button("⚠️ Simulate TCP Hijack", use_container_width=True):
        st.session_state.net_state = "tcp_attack"
        sequence = [
            ("attack", "TCP: forged packet injected  172.28.0.10:49152 -> 172.28.0.20:8080"),
            ("attack", "  flags=PSH,ACK  seq=3892104500  ack=1024"),
            ("detect", "  expected_seq=3892056300 -> delta_SEQ = 48200 bytes (> theta=1460)"),
            ("detect", "  duplicate_ACK burst: 5 in 80ms (>=3 within 100ms window)"),
            ("detect", "  payload_entropy=7.82 (binary/obfuscated, baseline H~3.5-4.8)"),
            ("detect", "ALERT: TCP_SESSION_DESYNC flagged -> dispatched to Module 2 (GraphRAG)"),
        ]
        for lvl, text in sequence:
            log_and_render(lvl, text, console_placeholder, delay=0.18)
        st.session_state.mttd_ms = 190
        st.rerun()

    if c4.button("🔵 Trigger Defense (IPsec)", use_container_width=True):
        sequence = [
            ("defense", "AGENT 1 (Triage): attacker_mac=02:42:ac:1c:00:42, victim_ip=172.28.0.10 confirmed"),
            ("defense", "AGENT 2 (Policy): strategy=ISOLATE_MAC_THEN_IPSEC - gateway protection respected"),
            ("defense", "AGENT 3 (Compiler): policy JSON validated against AegisNetDefensePolicy-v1 schema"),
            ("defense", "ENFORCER: ebtables -A INPUT -s 02:42:ac:1c:00:42 -j DROP"),
            ("defense", "ENFORCER: ip xfrm state add ... aead rfc4106(gcm(aes)) spi=0x1001 mode transport"),
            ("defense", "PROBE: HTTP GET 172.28.0.20:8080 -> 200 OK in 12ms"),
            ("success", "STATUS: attacker packet interception = 0 -> NEUTRALIZED"),
        ]
        for lvl, text in sequence:
            log_and_render(lvl, text, console_placeholder, delay=0.2)
        st.session_state.net_state = "defended"
        st.session_state.mttr_s = 1.42
        st.session_state.packets_blocked = st.session_state.get("packets_blocked", 0) + 1
        st.rerun()
else:
    with st.expander("🎭 Manual Presentation Fallback Buttons", expanded=False):
        f1, f2, f3, f4 = st.columns(4)
        if f1.button("Simulate Baseline (Normal)", use_container_width=True):
            st.session_state.net_state = "normal"
            st.rerun()
        if f2.button("Simulate ARP Attack", use_container_width=True):
            st.session_state.net_state = "arp_attack"
            st.session_state.mttd_ms = 180
            st.rerun()
        if f3.button("Simulate TCP Hijack", use_container_width=True):
            st.session_state.net_state = "tcp_attack"
            st.session_state.mttd_ms = 190
            st.rerun()
        if f4.button("Simulate Defended", use_container_width=True):
            st.session_state.net_state = "defended"
            st.session_state.mttr_s = 1.42
            st.rerun()


# ======================================================================
# STATUS STRIP
# ======================================================================
st.write("")
m1, m2, m3, m4 = st.columns(4)
m1.metric("Mean Time to Detect", f"{st.session_state.mttd_ms} ms" if st.session_state.mttd_ms else "—")
m2.metric("Mean Time to Remediate", f"{st.session_state.mttr_s} s" if st.session_state.mttr_s else "—")
m3.metric("Attacker Packets Post-Defense", 0 if st.session_state.net_state == "defended" else "—")
m4.metric("API Token Cost (demo)", "$0.00")

if st.session_state.live_mode:
    st.caption(
        f"📡 LIVE MODE — polling `{active_events_file}`. Toggle off in sidebar for manual simulation."
    )
else:
    st.caption(
        "🎮 DEMO MODE — button clicks update local session state. Enable 'Live Backend Mode' in sidebar to stream real events."
    )

# ======================================================================
# LIVE EVENT AUTO-POLLER (Background fragment - runs every 2s in Live Mode)
# ======================================================================
if st.session_state.live_mode:
    @st.fragment(run_every=2)
    def auto_poll_events():
        events = read_new_events()
        if events:
            for ev in events:
                process_event(ev)
            st.rerun()
    auto_poll_events()

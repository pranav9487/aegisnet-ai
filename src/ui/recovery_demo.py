"""In-memory demonstration of the health verifier, rollback, and follow-up."""

from dataclasses import dataclass
from typing import TypedDict, cast

import streamlit as st

from src.enforcer.verifier import ActiveHealthVerifier, PROBE_TARGET_IP, PROBE_TARGET_PORT

SCENARIOS = {
    "High latency": (2_500.0, False),
    "Packet loss": (55.0, True),
    "Healthy connection": (55.0, False),
}
BASELINE_LATENCY_MS = 42.0
DEMO_POLICY_ID = "DEMO-RECOVERY"


class HealthCheck(TypedDict):
    passed: bool
    latency_ms: float
    icmp_ok: bool
    http_ok: bool
    rollback_triggered: bool


@dataclass
class DemoEnforcer:
    """The only enforcement state used by the demo."""

    policy_active: bool = False

    def rollback(self) -> None:
        self.policy_active = False


@dataclass(frozen=True)
class RecoveryDemo:
    scenario: str
    threshold_ms: float
    baseline: HealthCheck
    post_policy: HealthCheck
    follow_up: HealthCheck | None
    policy_active: bool
    failure_id: str | None
    failure_confidence: float | None


def run_recovery_demo(scenario: str) -> RecoveryDemo:
    """Exercise the production decision logic with synthetic results and no kernel access."""
    latency_ms, packet_loss = SCENARIOS[scenario]
    enforcer = DemoEnforcer()
    verifier = ActiveHealthVerifier(
        target_ip=PROBE_TARGET_IP, target_port=PROBE_TARGET_PORT, enforcement_engine=enforcer,
    )
    checks: list[HealthCheck] = []

    def capture_health_check(_kind: str, _source: str, data: dict) -> None:
        checks.append(cast(HealthCheck, data))

    verifier.verify_and_remediate(simulated_latency_ms=BASELINE_LATENCY_MS, event_sink=capture_health_check)
    baseline = checks[-1]

    enforcer.policy_active = True
    verifier.verify_and_remediate(
        policy={"policy_id": DEMO_POLICY_ID},
        simulated_latency_ms=latency_ms,
        simulated_packet_loss=packet_loss,
        event_sink=capture_health_check,
    )
    post_policy = checks[-1]

    follow_up = None
    if not enforcer.policy_active:
        verifier.verify_and_remediate(simulated_latency_ms=BASELINE_LATENCY_MS, event_sink=capture_health_check)
        follow_up = checks[-1]

    signatures = verifier.failure_signatures
    return RecoveryDemo(
        scenario=scenario,
        threshold_ms=verifier.rollback_threshold_ms,
        baseline=baseline,
        post_policy=post_policy,
        follow_up=follow_up,
        policy_active=enforcer.policy_active,
        failure_id=signatures[0]["rule_id"] if signatures else None,
        failure_confidence=signatures[0]["confidence_rating"] if signatures else None,
    )


def _check_row(stage: str, check: HealthCheck) -> dict[str, str]:
    return {
        "Stage": stage,
        "Outcome": "Passed" if check["passed"] else "Failed",
        "Evidence": (f"{check['latency_ms']:,.0f} ms · "
                     f"ICMP {'passed' if check['icmp_ok'] else 'failed'} · "
                     f"HTTP {'passed' if check['http_ok'] else 'failed'}"),
    }


def render_recovery_demo() -> RecoveryDemo | None:
    """Show a repeatable, isolated recovery walkthrough in Streamlit."""
    st.subheader("Recovery and rollback demo")
    st.caption("Simulation only · uses in-memory policy state and synthetic probes.")
    with st.form("recovery_demo_form"):
        scenario_col, run_col = st.columns([3, 1], vertical_alignment="bottom")
        with scenario_col:
            scenario = st.selectbox("Post-policy probe", list(SCENARIOS), key="recovery_scenario")
        with run_col:
            run = st.form_submit_button("Run recovery demo", type="primary")
    new_run = run_recovery_demo(scenario) if run else None
    if new_run is not None:
        st.session_state["recovery_demo_result"] = new_run
    result = st.session_state.get("recovery_demo_result")
    if result is None:
        return None

    with st.container(border=True):
        st.markdown(f"**{result.scenario}** · automatic rollback above {result.threshold_ms:,.0f} ms or on probe failure")
        if result.policy_active:
            st.success("Demo policy kept. The post-policy health check passed.")
        elif result.follow_up and result.follow_up["passed"]:
            st.success("Demo policy rolled back. Simulated service health restored.")
        else:
            st.warning("Demo policy rolled back. The follow-up did not confirm recovery.")

        rows = [
            _check_row("Baseline health check", result.baseline),
            {"Stage": "Apply demo policy", "Outcome": "Applied in memory", "Evidence": "Demo policy marked active"},
            _check_row("Post-policy health check", result.post_policy),
        ]
        if result.follow_up:
            rows.extend([
                {"Stage": "Automatic rollback", "Outcome": "Finished in memory",
                 "Evidence": "Demo policy cleared"},
                _check_row("Follow-up health check", result.follow_up),
            ])
        st.table(rows)
        if result.failure_confidence is not None:
            st.caption(f"Failure signature captured for this run · {result.failure_id} · confidence {result.failure_confidence:.2f}")
    return new_run

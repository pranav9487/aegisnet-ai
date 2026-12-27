"""Incident-scoped evaluation of recorded decisions and deterministic previews."""
import math
import sqlite3
from collections import Counter
from pathlib import Path

import streamlit as st

from src.agents.orchestrator import TRIAGE_CLASSES
from src.memory.decision_reviews import (
    NOTE_LIMIT, VERDICTS, Decision, Review, export_evidence, load_reviews, save_review,
)
from src.ui.incident_evidence import identifier

_ACTIONS = {
    "SYSCTL_SET": "Disable ICMP redirects",
    "EBTABLES_DROP_UDP_SRC_PORT": "Filter UDP replies",
    "EBTABLES_RATE_LIMIT_NEW_MACS": "Limit frames from unlisted MACs",
    "IPTABLES_HASHLIMIT_UDP": "Limit UDP/9000 by source",
    "EBTABLES_DROP_SRC_MAC": "MAC isolation",
    "STATIC_ARP_BIND": "Static ARP binding",
}
_STATUSES = {"Monitor only", "Isolation denied", "Would isolate source MAC", "No mitigation proposed"}


def _preview_summary(preview: dict) -> str | None:
    status = preview.get("status")
    if status in _STATUSES:
        return status + (" + IPsec ESP" if preview.get("ipsec_proposed") is True else "")
    if status != "Mitigation planned":
        return None
    actions = []
    for item in preview.get("mitigations", []):
        name = _ACTIONS.get(item["action"])
        if not name:
            return None
        params = item["params"]
        if item["action"] == "EBTABLES_DROP_UDP_SRC_PORT" and params.get("port") in (53, 67):
            name += f" on port {params['port']}"
        if type(params.get("rate")) is int:
            name += f" at {params['rate']}/s"
        actions.append(name)
    return " + ".join(dict.fromkeys(actions)) or None


def decisions_for(alert: dict, replay: bool, preview: dict | None, events: list[dict],
                  rules: list[dict]) -> list[Decision]:
    """Only project known fields. Never persist raw telemetry, policy text or dry-run output."""
    raw = alert["raw_payload"]
    ref = identifier(raw.get("alert_id"))
    fixture = alert.get("replay") or raw.get("replay") or raw.get("source") == "fixture"
    if not ref or (fixture and not replay):
        return []
    origin = "Fixture" if fixture else "Docker simulation" if replay else "Live"
    value = alert["metric_value"]
    base = dict(origin=origin, incident_id=identifier(alert.get("incident_id")) or ref, alert_id=ref,
                attack_class=alert["attack_class"], metric=alert["metric_name"],
                value=value if type(value) in (float, int) and math.isfinite(value) else None,
                catalog_rules=tuple(r["Rule"] for r in rules if identifier(r.get("Rule"))))
    result = {}
    for event in reversed(events if not replay else []):
        info = event.get("review")
        if not info or event["alert_ref"] != ref:
            continue
        if event["kind"] == "policy":
            decision = Decision(**base, kind="Policy proposal", recommendation=" + ".join(info["actions"]),
                                policy_id=event["policy_id"], triage_provider=None, triage_confidence=None,
                                triage_rules=())
        elif event["kind"] == "triage" and info["classification"] in TRIAGE_CLASSES:
            decision = Decision(**base, kind="Triage", recommendation=info["classification"],
                                policy_id=None, triage_provider=info["provider"],
                                triage_confidence=info["confidence"], triage_rules=event["rule_ids"])
        else:
            continue
        result[decision.decision_id] = decision
    if preview and (summary := _preview_summary(preview)):
        decision = Decision(**base, kind="Deterministic preview", recommendation=summary,
                            policy_id=None, triage_provider=None, triage_confidence=None, triage_rules=())
        result[decision.decision_id] = decision
    return list(result.values())


def _review_form(path: Path, decision: Decision, saved: Review | None) -> Review | None:
    # Bind all widget state to the actual decision, even when Follow latest advances.
    token = decision.decision_id
    with st.form(f"feedback_{token}"):
        verdict = st.radio("Your assessment", VERDICTS,
                           index=VERDICTS.index(saved.verdict) if saved else None,
                           key=f"verdict_{token}", horizontal=True,
                           help="False positive means the alert was benign. Incorrect response means the proposed action was unsuitable.")
        note = st.text_input("Private note (optional)", value=saved.note if saved else "",
                             key=f"note_{token}", max_chars=NOTE_LIMIT,
                             placeholder="Stored locally and omitted from exports. Keep secrets out.")
        submitted = st.form_submit_button("Save feedback", type="primary")
    if submitted:
        if verdict is None:
            st.warning("Choose a review verdict before saving.")
        else:
            saved = save_review(path, decision, verdict, note)
            st.success(f"Saved locally · {saved.verdict} · {decision.incident_id}")
    return saved


def _panel(path: Path, replay: bool, labels: dict[str, str], choices: list[Decision]) -> None:
    history = load_reviews(path, replay=replay)
    scope = "Replay and simulation" if replay else "Live"
    view = st.radio("Review source", ["Selected incident", "Saved reviews"], horizontal=True,
                    key=f"review_source_{replay}")
    if view == "Saved reviews":
        choices = [r.decision for r in history]
    if choices:
        options = {d.decision_id: d for d in choices}
        def label(key: str) -> str:
            d = options[key]
            return f"{d.incident_id} · {d.kind} · {d.policy_id or d.recommendation}"

        selector = "history" if view == "Saved reviews" else choices[0].incident_id
        key = st.selectbox("Decision to review", list(options), format_func=label,
                           key=f"decision_{replay}_{selector}") if len(choices) > 1 else next(iter(options))
        decision = options[key]
        saved = next(iter(load_reviews(path, replay=replay, decision_id=key)), None)
        st.markdown(f"**{labels[decision.attack_class]}** · {decision.origin} · {decision.incident_id}")
        st.write(f"{decision.kind} · {labels.get(decision.recommendation, decision.recommendation)}")
        if decision.kind == "Triage":
            confidence = f"{decision.triage_confidence:.1%}" if decision.triage_confidence is not None else "Unavailable"
            st.caption(f"Provider · {decision.triage_provider or 'Unrecorded'} · Recorded confidence · {confidence}")
            st.caption("Rules supplied to triage · " + (", ".join(decision.triage_rules) or "None recorded"))
        elif decision.policy_id:
            st.caption(f"Policy · {decision.policy_id} · A proposal alone does not confirm enforcement.")
        elif decision.kind == "Deterministic preview":
            st.caption("Dry run · No model confidence or live execution is implied.")
        st.caption(f"{decision.metric} · {decision.value if decision.value is not None else 'Unavailable'} "
                   f" · Catalog matches · {len(decision.catalog_rules)}")
        previous = Counter(r.verdict for r in history if r.decision.decision_id != key
                           and r.decision.attack_class == decision.attack_class
                           and r.decision.kind == decision.kind and r.decision.origin == decision.origin
                           and r.decision.recommendation == decision.recommendation)
        if previous:
            st.caption("Similar past decisions in recent reviews · " +
                       " · ".join(f"{name} ({count})" for name, count in previous.items()))
        status = st.empty()
        updated = _review_form(path, decision, saved)
        if updated:
            status.caption(f"Saved assessment · {updated.verdict} · {updated.updated_at[:19]} UTC · "
                           "Saving again replaces this assessment.")
        if updated is not saved:
            history = load_reviews(path, replay=replay)
        st.download_button("Export evidence", data=export_evidence(decision, updated),
                           file_name=f"review-{decision.incident_id}.json", mime="application/json",
                           key=f"export_{key}")
    elif view == "Saved reviews":
        st.caption(f"No saved {scope.lower()} reviews yet.")
    else:
        st.caption("Choose an incident with a linked decision or replay a scenario to review its preview.")

    if history:
        counts = Counter(r.verdict for r in history)
        with st.expander(f"{scope} review history ({len(history)})"):
            st.caption("Latest 50 reviewed decisions · Corrections replace the previous assessment.")
            st.write(" · ".join(f"{v} ({counts[v]})" for v in VERDICTS))
            st.table([{"Reviewed (UTC)": r.updated_at[:19], "Incident": r.decision.incident_id,
                       "Class": labels[r.decision.attack_class], "Decision": r.decision.kind,
                       "Assessment": r.verdict} for r in history])


def render_decision_review(path: Path, replay: bool, labels: dict[str, str], alert: dict | None = None,
                           preview: dict | None = None, events: list[dict] | None = None,
                           rules: list[dict] | None = None) -> None:
    st.subheader("AI Decision Review and Feedback", anchor="ai-decision-review")
    st.caption("Analyst feedback stays local. It cannot train the model, change policies or authorize enforcement.")
    with st.container(border=True):
        try:
            choices = decisions_for(alert, replay, preview, events or [], rules or []) if alert else []
            _panel(path, replay, labels, choices)
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            st.error(f"Decision review unavailable · {exc}")

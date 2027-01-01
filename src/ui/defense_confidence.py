"""Score evidence for a dashboard simulation using fixed, reviewable criteria."""
import math
import operator
from typing import TypedDict

from src.sensor import packet_engine as sensor
from src.ui.event_normalizer import NormalizedAlert

AUTOMATIC = 90
APPROVAL = 70
MONITOR = 40

# Compare the measured value against the detector's existing cutoff.
_CHECKS = {
    "ARP_INVARIANT": (operator.eq, 1, "="),
    "TCP_SEQUENCE_DRIFT": (operator.gt, sensor.SEQ_DRIFT_THRESHOLD, ">"),
    "DUPLICATE_ACK": (operator.ge, sensor.DUP_ACK_THRESHOLD, "≥"),
    "ICMP_REDIRECT_INVARIANT": (operator.eq, 1, "="),
    "DNS_INVARIANT": (operator.eq, 1, "="),
    "DHCP_INVARIANT": (operator.eq, 1, "="),
    "MAC_FLOOD_INVARIANT": (operator.gt, sensor.MAC_FLOOD_THRESHOLD, ">"),
    "UDP_FLOOD_INVARIANT": (operator.gt, sensor.UDP_RATE_THRESHOLD, ">"),
}


class Factor(TypedDict):
    label: str
    points: int
    maximum: int
    evidence: str


class Confidence(TypedDict):
    version: int
    score: int
    band: str
    thresholds: dict[str, int]
    factors: list[Factor]


def score_band(score: int) -> str:
    """Return the scoring recommendation before applying workflow safety gates."""
    if score >= AUTOMATIC:
        return "Automatic simulation eligible"
    if score >= APPROVAL:
        return "Operator approval required"
    if score >= MONITOR:
        return "Increase monitoring"
    return "Record and reassess"


def _detector_factor(alert: NormalizedAlert) -> Factor:
    check = _CHECKS.get(alert["raw_payload"].get("detection_engine"))
    value = alert["metric_value"]
    measured = type(value) is int or type(value) is float and math.isfinite(value)
    points = 0
    evidence = "No usable invariant measurement for this score."
    if check and measured:
        compare, cutoff, symbol = check
        passes = compare(value, cutoff)
        points = 35 if passes else 0
        evidence = (f"{alert['metric_name']} {value:g} · detector criterion {symbol} {cutoff:g} · "
                    f"{'met' if passes else 'unmet'}.")
    return Factor(label="Detector evidence", points=points, maximum=35, evidence=evidence)


def assess_confidence(alert: NormalizedAlert, rules: list[dict], *, validated: bool,
                      impact: dict | None) -> Confidence:
    """Build a stable score and explain exactly where each point came from."""
    factors = [
        _detector_factor(alert),
        Factor(label="Symbolic rule match", points=15 if rules else 0, maximum=15,
               evidence=(f"{len(rules)} same-class rule(s) passed the SERA-IDS symbolic predicates."
                         if rules else "No same-class catalog rule passed the symbolic predicates.")),
        Factor(label="Policy validation", points=20 if validated else 0, maximum=20,
               evidence=("Structured dry-run plan passed the existing safety checks."
                         if validated else "No actionable plan passed the existing safety checks.")),
    ]
    impact_points = {"Low impact": 30, "Review": 10}
    factors.append(Factor(
        label="Digital twin impact", points=impact_points.get(impact["verdict"], 0) if impact else 0,
        maximum=30, evidence=impact["reason"] if impact else "No eligible plan to model.",
    ))
    score = sum(factor["points"] for factor in factors)
    return Confidence(version=1, score=score, band=score_band(score), factors=factors,
                      thresholds={"automatic": AUTOMATIC, "approval": APPROVAL, "monitor": MONITOR})

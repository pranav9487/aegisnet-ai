#!/usr/bin/env python3
"""Validate data/raw_rules/*.json for AegisNet-AI SERA-IDS experience rules."""
import glob, itertools, json, operator, os, sys
from collections import Counter

RULE_DIR = os.path.expanduser("~/aegisnet-ai/data/raw_rules")
REQUIRED = {"rule_id", "attack_class", "behavior_summary", "symbolic_conditions",
            "forbidden_actions", "mandated_remediation", "confidence_rating"}
FIELDS = {"delta_arp": (0, 1), "delta_icmp": (0, 1), "delta_seq": (0, 100000),
          "duplicate_acks": (0, 20), "payload_entropy": (0.0, 8.0),
          "rogue_offer_detected": (False, True), "unique_macs_per_second": (199, 200, 201, 300, 500, 1000),
          "udp_pps": (50, 51, 100, 500), "dns_answer_mismatch": (False, True),
          "duplicate_response_ids": (1, 2), "conflicting_offers": (False, True)}
OPS = {"==": operator.eq, "!=": operator.ne, ">": operator.gt,
       ">=": operator.ge, "<": operator.lt, "<=": operator.le}
REMEDIATIONS = {"ISOLATE_MAC_THEN_IPSEC", "MONITOR_ONLY", "RATE_LIMIT"}
CLASS_RANGES = {"ARP_POISON_MITM": (12, 15), "TCP_SESSION_HIJACK": (12, 17),
                "UDP_FLOOD": (8, 10), "BENIGN_SPIKE": (10, 15),
                "ICMP_REDIRECT_POISON": (4, 6), "ROGUE_DHCP_MITM": (4, 7),
                "MAC_FLOOD_CAM_OVERFLOW": (3, 7), "DNS_SPOOF_MITM": (5, 6)}

# Sample grid of possible sensor states (covers the thresholds used in the roadmap)
GRID = [dict(delta_arp=a, delta_seq=s, duplicate_acks=d, payload_entropy=h)
        for a, s, d, h in itertools.product(
            [0, 1], [0, 500, 1460, 2000, 50000], [0, 2, 3, 5], [3.5, 5.0, 7.0, 7.8])]
GRID.extend({"delta_icmp": value} for value in FIELDS["delta_icmp"])
GRID.extend({"rogue_offer_detected": rogue, "conflicting_offers": conflict}
            for rogue, conflict in itertools.product(FIELDS["rogue_offer_detected"], repeat=2))
GRID.extend({"dns_answer_mismatch": mismatch, "duplicate_response_ids": count}
            for mismatch, count in itertools.product(FIELDS["dns_answer_mismatch"], FIELDS["duplicate_response_ids"]))
GRID.extend({"unique_macs_per_second": value} for value in FIELDS["unique_macs_per_second"])
GRID.extend({"udp_pps": rate, "payload_entropy": entropy}
            for rate, entropy in itertools.product(FIELDS["udp_pps"], [0.0, 6.0, 7.5, 7.6, 8.0]))

errors, warnings = [], []

def matches(rule, state):
    for c in rule["symbolic_conditions"]:
        if c["field"] not in state or not OPS[c["op"]](state[c["field"]], c["value"]):
            return False
    return True

rules = {}
for path in sorted(glob.glob(os.path.join(RULE_DIR, "*.json"))):
    name = os.path.basename(path)
    try:
        r = json.load(open(path))
    except json.JSONDecodeError as e:
        errors.append(f"{name}: invalid JSON ({e})"); continue

    missing = REQUIRED - r.keys()
    if missing:
        errors.append(f"{name}: missing keys {sorted(missing)}"); continue

    if r["attack_class"] not in CLASS_RANGES:
        errors.append(f"{name}: unknown attack_class {r['attack_class']}")
    if r["mandated_remediation"] not in REMEDIATIONS:
        errors.append(f"{name}: bad mandated_remediation {r['mandated_remediation']}")
    if not (0.0 <= float(r["confidence_rating"]) <= 1.0):
        errors.append(f"{name}: confidence_rating out of [0,1]")
    if any("victim" in a for a in r["forbidden_actions"]) is False:
        warnings.append(f"{name}: forbidden_actions does not block victim IP drops")

    for c in r["symbolic_conditions"]:
        if c.get("field") not in FIELDS:
            errors.append(f"{name}: unknown field {c.get('field')}")
        if c.get("op") not in OPS:
            errors.append(f"{name}: unknown op {c.get('op')}")
        if c.get("field") == "delta_arp" and c.get("value") not in (0, 1):
            errors.append(f"{name}: delta_arp value must be 0 or 1")

    if r["attack_class"] == "ICMP_REDIRECT_POISON" and r["symbolic_conditions"] != [
        {"field": "delta_icmp", "op": "==", "value": 1}
    ]:
        errors.append(f"{name}: ICMP_REDIRECT_POISON must match delta_icmp == 1")

    if r["attack_class"] == "ROGUE_DHCP_MITM":
        if not any({"field": field, "op": "==", "value": True} in r["symbolic_conditions"]
                   for field in ("rogue_offer_detected", "conflicting_offers")):
            errors.append(f"{name}: ROGUE_DHCP_MITM must require an untrusted or conflicting offer")
        if r["mandated_remediation"] != "MONITOR_ONLY":
            errors.append(f"{name}: ROGUE_DHCP_MITM must use MONITOR_ONLY")

    if r["attack_class"] == "MAC_FLOOD_CAM_OVERFLOW":
        if {"field": "unique_macs_per_second", "op": ">", "value": 200} not in r["symbolic_conditions"]:
            errors.append(f"{name}: MAC_FLOOD_CAM_OVERFLOW must match unique_macs_per_second > 200")
        if r["mandated_remediation"] != "MONITOR_ONLY":
            errors.append(f"{name}: MAC_FLOOD_CAM_OVERFLOW must use MONITOR_ONLY")

    if r["attack_class"] == "DNS_SPOOF_MITM":
        dns_signals = [
            {"field": "dns_answer_mismatch", "op": "==", "value": True},
            {"field": "duplicate_response_ids", "op": ">=", "value": 2},
        ]
        if not any(signal in r["symbolic_conditions"] for signal in dns_signals):
            errors.append(f"{name}: DNS_SPOOF_MITM must require a binding mismatch or conflicting answers")
        if r["mandated_remediation"] != "MONITOR_ONLY":
            errors.append(f"{name}: DNS_SPOOF_MITM must use MONITOR_ONLY")

    if r["attack_class"] == "UDP_FLOOD" and (
        {"field": "udp_pps", "op": ">", "value": 50} not in r["symbolic_conditions"]
    ):
        errors.append(f"{name}: UDP_FLOOD must require udp_pps > 50")

    if r["attack_class"] == "BENIGN_SPIKE" and r["mandated_remediation"] != "MONITOR_ONLY":
        errors.append(f"{name}: BENIGN_SPIKE must use MONITOR_ONLY")
    if any("drop_victim" in a for a in r["mandated_remediation"].lower().split()):
        errors.append(f"{name}: remediation drops victim")

    rules[name] = r

# Counts per class
counts = Counter(r["attack_class"] for r in rules.values())
for cls, (lo, hi) in CLASS_RANGES.items():
    n = counts.get(cls, 0)
    if not lo <= n <= hi:
        errors.append(f"class {cls}: {n} rules, expected {lo}-{hi}")
total = len(rules)
if total < 80:
    errors.append(f"only {total} rules, need >= 80")
if len({rule["rule_id"] for rule in rules.values()}) != total:
    errors.append("rule IDs must be unique")

# Overlap: BENIGN rules must not fire on a state where an attack rule fires
attack_hits = {n for n, r in rules.items() if r["attack_class"] != "BENIGN_SPIKE"
               for s in GRID if matches(r, s)}
for n, r in rules.items():
    if r["attack_class"] != "BENIGN_SPIKE":
        if not any(matches(r, s) for s in GRID):
            warnings.append(f"{n}: attack rule matches no sample state (dead rule?)")
        continue
    for s in GRID:
        if matches(r, s):
            attacks = [m for m, ar in rules.items()
                       if ar["attack_class"] != "BENIGN_SPIKE" and matches(ar, s)]
            if attacks:
                errors.append(f"{n}: BENIGN rule fires on state {s} "
                              f"where attack rules {attacks[:3]} also fire")
                break

print(f"Rules loaded: {total}")
print("Counts:", dict(counts))
for w in warnings: print("WARN ", w)
for e in errors:   print("ERROR", e)
print("PASS" if not errors else f"FAIL: {len(errors)} error(s)")
sys.exit(1 if errors else 0)

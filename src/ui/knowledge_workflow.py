"""Connect saved analyst reviews, the local index, and catalog revisions."""
import json
from pathlib import Path
from typing import Any

from src.memory.decision_reviews import load_reviews
from src.memory.sera_knowledge import CASES, KnowledgeStore, digest, evaluate_revision
from src.ui.decision_comparison import _index_directory, _local_ranker
from src.ui.event_normalizer import METRICS

_METRICS = {label: "udp_pps" if key == "packets_per_second" else key for _, key, label in METRICS.values()}
_METRICS["Duplicate ACKs"] = "duplicate_acks"


def _evidence(review) -> dict:
    decision = review.decision
    return {"id": decision.decision_id, "incident": decision.incident_id, "origin": decision.origin,
            "class": decision.attack_class, "metric": _METRICS.get(decision.metric), "value": decision.value,
            "reviewed_at": review.updated_at}


def _eligible_reviews(path: Path):
    for replay in (False, True):
        for review in load_reviews(path, replay=replay):
            item = _evidence(review)
            if (review.verdict == "False positive" and decision_rules(review)
                    and item["metric"] and type(item["value"]) in (int, float) and -2**53 < item["value"] < 2**53):
                yield review


def decision_rules(review) -> tuple[str, ...]:
    return review.decision.catalog_rules


def knowledge_snapshot(path: Path, reviews: Path) -> dict:
    generation, active, rows = KnowledgeStore(path).snapshot()
    return {
        "generation": generation,
        "reviews": [{**_evidence(review), "rules": decision_rules(review)} for review in _eligible_reviews(reviews)],
        "revisions": [{**row, "active": active.get(row["rule_id"], {}).get("revision") == row["revision"],
                       "evaluation_current": row["evaluated_generation"] == generation} for row in rows],
    }


def _load_cases() -> list[dict]:
    return [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]


def change_knowledge(path: Path, reviews: Path, action: str, data: dict[str, Any]) -> str:
    store = KnowledgeStore(path)
    generation, active, rows = store.snapshot()
    revision = data.get("revision")
    if action == "rollback":
        if not isinstance(revision, str) or data.get("confirm") is not True:
            raise ValueError("Confirm rollback of the active revision.")
        store.rollback(revision)
        return revision

    if action not in ("propose", "evaluate", "approve"):
        raise ValueError("Choose a knowledge base action.")
    if action == "approve" and data.get("confirm") is not True:
        raise ValueError("Confirm approval of the evaluated draft.")
    try:
        ranker = _local_ranker(_index_directory())
    except Exception as exc:
        raise ValueError("Build the local SERA-IDS index and cache MiniLM before editing rules.") from exc

    if action == "propose":
        review = next((review for review in _eligible_reviews(reviews)
                       if review.decision.decision_id == data.get("review_id")), None)
        rule_id = data.get("rule_id")
        if review is None or not isinstance(rule_id, str) or rule_id not in decision_rules(review):
            raise ValueError("Select a saved false-positive review and one of its matching rules.")
        rule = ranker.store.get_rule(rule_id)
        evidence = _evidence(review)
        if not rule or rule["attack_class"] != evidence["class"]:
            raise ValueError("The matching rule is no longer present in the local index.")
        parent = active.get(rule_id)
        if parent and digest(rule) != parent["base_digest"]:
            raise ValueError("Roll back the active revision before editing its changed index rule.")
        condition = {"field": evidence["metric"], "op": "!=", "value": evidence["value"]}
        conditions = [*(parent["conditions"] if parent else []), condition]
        if condition in [*rule["symbolic_conditions"], *conditions[:-1]]:
            raise ValueError("The rule already excludes this value.")
        return store.propose(rule, conditions, evidence, generation, parent["revision"] if parent else None)

    draft = next((row for row in rows if row["revision"] == revision and row["state"] == "Draft"), None)
    if not draft:
        raise ValueError("Select a draft revision.")
    parent = active.get(draft["rule_id"], {}).get("revision")
    if parent != draft["parent"]:
        raise ValueError("The active version of this rule changed. Create a new draft.")
    rule = ranker.store.get_rule(draft["rule_id"])
    if not rule or digest(rule) != draft["base_digest"]:
        raise ValueError("The indexed rule changed. Create a new draft.")
    evidence = draft["evidence"]
    review = next(iter(load_reviews(reviews, replay=evidence["origin"] != "Live", decision_id=evidence["id"])), None)
    if not review or review.verdict != "False positive" or review.updated_at != evidence["reviewed_at"]:
        raise ValueError("The underlying review changed. Create a new draft using current feedback.")
    if action == "approve" and (draft["evaluated_generation"] != generation or not draft["report"]
                                or not draft["report"]["passed"]):
        raise ValueError("Evaluate this draft against the current catalog before approval.")
    report = evaluate_revision(ranker, active, draft, _load_cases())
    if action == "approve":
        store.approve(revision, generation, report)
    else:
        store.save_report(revision, generation, report)
    return revision

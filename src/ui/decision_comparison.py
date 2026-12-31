"""Compare three evidence sources for a single incident without applying a policy."""
from functools import lru_cache
from itertools import combinations
import json
import logging
import math
import os
from pathlib import Path
from typing import TypedDict

from src.agents import orchestrator
from src.agents.orchestrator import TRIAGE_CLASSES, preview_defense
from src.enforcer.defenses import DEFENSE_CLASSES
from src.memory.diverse_ranker import FIELD_PATHS, DiverseRanker, extract_metric_value
from src.memory.experience_store import ExperienceStore, validate_experience_rule
from src.ui.decision_review_view import preview_summary
from src.memory.sera_knowledge import DEFAULT_PATH, KnowledgeStore, observations as _observations, query_text, ranking
from src.ui.incident_evidence import identifier
from src.ui.replay import preview_replay

logger = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[2]
METHODS = ("LLM triage", "Deterministic rules", "SERA-IDS")
GUIDANCE = {
    "MONITOR_ONLY": "Monitor only",
    "ISOLATE_MAC_THEN_IPSEC": "Source MAC isolation then IPsec",
    "RATE_LIMIT": "Rate limit",
}


class DecisionRow(TypedDict):
    method: str
    source: str
    classification: str | None
    response: str | None
    confidence: float | None
    explanation: str
    rule_ids: list[str]


def _llm_row(ref: str | None, scope: str, events: list[dict]) -> DecisionRow:
    row: DecisionRow = {
        "method": METHODS[0], "source": "Unavailable", "classification": None, "response": None,
        "confidence": None, "explanation": "No recorded model triage for this incident.", "rule_ids": [],
    }
    if scope != "live" or not ref:
        return row
    event = next((entry for entry in reversed(events)
                  if entry["kind"] == "triage" and entry["alert_ref"] == ref and entry["provenance"] == "live"), None)
    if event is None:
        return row
    review = event.get("review") or {}
    if review.get("provider") == "deterministic_fallback" or review.get("classification_source") == "deterministic":
        row["explanation"] = "The latest recorded classification came from deterministic rules."
        return row
    provider = {"groq": "Groq", "gemini": "Gemini"}.get(review.get("provider"))
    classification = review.get("classification")
    if provider and classification in TRIAGE_CLASSES:
        row.update(source=f"Recorded triage · {provider}", classification=classification,
                   confidence=review.get("confidence"),
                   explanation="Recorded classification after triage checks. Rule IDs show context supplied to the model.",
                   rule_ids=list(dict.fromkeys(event["rule_ids"])))
    return row


@lru_cache(maxsize=2)
def _local_ranker(directory: Path) -> DiverseRanker:
    return DiverseRanker(ExperienceStore(persist_dir=str(directory), existing_only=True))


def _number(value: object) -> bool:
    if type(value) is int:
        return -2**53 < value < 2**53
    return type(value) is bool or type(value) is float and math.isfinite(value)


def _on_demand_llm(raw: dict, row: DecisionRow) -> DecisionRow:
    """Request only a classification and cited metric names. The output never enters policy generation."""
    observations = _observations(raw)
    directive = (
        "Classify this network observation. Return JSON with attack_class, confidence (a number from 0 to 1), "
        "and signals (a list of observed input field names supporting the classification). "
        "If evidence is insufficient use ABSTAIN. Do not propose actions. Allowed classes: "
        + ", ".join((*TRIAGE_CLASSES, "ABSTAIN"))
    )
    def validate_comparison(text: str) -> None:
        result = orchestrator._extract_json_from_response(text)
        classification, confidence, signals = (result[key] for key in ("attack_class", "confidence", "signals"))
        if (classification not in (*TRIAGE_CLASSES, "ABSTAIN") or type(confidence) not in (float, int)
                or not _number(confidence) or not 0 <= confidence <= 1 or not isinstance(signals, list)
                or any(not isinstance(signal, str) or signal not in observations for signal in signals)):
            raise ValueError("The model output did not match the comparison format.")

    try:
        text, provider = orchestrator._llm_call_with_fallback(json.dumps(observations), directive,
                                                            validate=validate_comparison)
        validate_comparison(text)
        result = orchestrator._extract_json_from_response(text)
        classification, confidence, signals = (result[key] for key in ("attack_class", "confidence", "signals"))
        provider_name = {"groq": "Groq", "gemini": "Gemini"}[provider]
    except Exception as exc:
        logger.warning("On-demand model comparison unavailable (%s)", type(exc).__name__)
        return {**row, "explanation": "No provider returned a valid classification. The deterministic result is shown below."}

    source = f"On-demand triage · {provider_name}"
    if classification == "ABSTAIN":
        return {**row, "source": source, "explanation": "The model abstained on the supplied observations."}
    cited = " · ".join(f"{key} = {observations[key]}" for key in dict.fromkeys(signals))
    return {**row, "source": source, "classification": classification, "confidence": confidence,
            "explanation": f"Model-cited observations · {cited}" if cited else "The model did not cite an input field."}


def _index_directory() -> Path:
    return Path(os.getenv("CHROMA_PERSIST_DIR", ROOT / "data/chromadb")).resolve()


def knowledge_path() -> Path:
    return Path(os.getenv("AEGIS_SERA_KNOWLEDGE_FILE", DEFAULT_PATH))


def _shortlist(raw: dict, directory: Path, revisions: dict | None = None) -> tuple[int, list[dict]]:
    ranker = _local_ranker(directory)
    pool = ranker.query_pool(query_text(raw))
    shortlist, matching = ranking(ranker, raw, pool, revisions or {})
    for rule in shortlist:
        validate_experience_rule(rule)
        if not identifier(rule["rule_id"]):
            raise ValueError("Invalid shortlisted rule ID.")
    retained = {rule["rule_id"] for rule in matching}
    rows = []
    for rule in shortlist:
        conditions = []
        for condition in rule["symbolic_conditions"]:
            observed = extract_metric_value(raw, condition["field"])
            expected = condition["value"]
            if _number(expected):
                actual = observed if _number(observed) else "unavailable"
                conditions.append(f"{condition['field']} {condition['op']} {expected} (observed {actual})")
            else:
                conditions.append(f"{condition['field']} {condition['op']} configured value")
        rows.append({"id": rule["rule_id"], "class": rule["attack_class"], "retained": rule["rule_id"] in retained,
                     "conditions": " · ".join(conditions) or "No conditions configured.",
                     "guidance": GUIDANCE[rule["mandated_remediation"]]})
    return len(pool), rows


def compare_decisions(alert: dict, scope: str, events: list[dict], *, run_llm: bool = False) -> dict:
    """Recompute deterministic and retrieval evidence for the same selected observation."""
    raw = alert["raw_payload"]
    ref = identifier(raw.get("alert_id"))
    llm = _llm_row(ref, scope, events)
    if run_llm:
        request_row = _llm_row(None, scope, [])
        llm = _on_demand_llm(raw, request_row)
    preview = preview_replay(alert) if alert["attack_class"] in DEFENSE_CLASSES else preview_defense(raw)
    deterministic: DecisionRow = {
        "method": METHODS[1], "source": "Detector classification and dry run", "classification": alert["attack_class"],
        "response": preview_summary(preview), "confidence": None, "explanation": preview["reason"], "rule_ids": [],
    }
    sera: DecisionRow = {
        "method": METHODS[2], "source": "Current local experience index", "classification": None,
        "response": None, "confidence": None, "explanation": "", "rule_ids": [],
    }
    count, candidates = 0, []
    try:
        _, active, _ = KnowledgeStore(knowledge_path()).snapshot(include_history=False)
        directory = _index_directory()
        count, candidates = _shortlist(raw, directory, active) if active else _shortlist(raw, directory)
        if active:
            sera["source"] = "Local experience index with approved revisions"
        winner = next((rule for rule in candidates if rule["retained"]), None)
        if winner:
            sera.update(classification=winner["class"], response=winner["guidance"],
                        explanation=f"{winner['id']} was the first rule on the diverse shortlist whose predicates passed.",
                        rule_ids=[winner["id"]])
        else:
            sera["explanation"] = ("SERA-IDS abstained because no shortlisted rule passed its predicates." if count
                                   else "The local experience index is empty.")
    except Exception as exc:
        # Failure to read a local optional model or index must preserve the other two rows.
        logger.warning("SERA-IDS decision comparison unavailable (%s)", type(exc).__name__)
        sera.update(source="Unavailable",
                    explanation="The local experience index or cached MiniLM model could not be read.")
    rows = [llm, deterministic, sera]
    pairwise = [
        {"left": left["method"], "right": right["method"],
         "result": "Agree" if left["classification"] == right["classification"] else "Differ"}
        for left, right in combinations(rows, 2) if left["classification"] and right["classification"]
    ]
    return {"incident_id": identifier(alert.get("incident_id")) or ref, "scope": scope,
            "metric": alert["metric_name"], "value": alert["metric_value"] if _number(alert["metric_value"]) else None,
            "methods": rows,
            "class_comparisons": pairwise, "sera_pool_size": count, "sera_shortlist": candidates}

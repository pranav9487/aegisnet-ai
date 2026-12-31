"""Persistent SERA-IDS predicate revisions and an offline regression gate."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

from src.memory.diverse_ranker import DiverseRanker, FIELD_PATHS, extract_metric_value
from src.memory.experience_store import validate_experience_rule

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PATH = ROOT / "logs" / "sera-knowledge.db"
CASES = ROOT / "tests" / "fixtures" / "sera_ablation.jsonl"
MONITOR = "MONITOR_ONLY"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS revisions (
    revision TEXT PRIMARY KEY, rule_id TEXT NOT NULL, base_digest TEXT NOT NULL,
    conditions TEXT NOT NULL, evidence TEXT NOT NULL, parent TEXT,
    state TEXT NOT NULL, report TEXT, evaluated_generation INTEGER,
    created_at TEXT NOT NULL, approved_at TEXT, rolled_back_at TEXT
);
CREATE TABLE IF NOT EXISTS active_rules (rule_id TEXT PRIMARY KEY, revision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, generation INTEGER NOT NULL);
INSERT OR IGNORE INTO catalog VALUES (1, 0);
"""


def encode(value) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False)


def digest(value: dict) -> str:
    return hashlib.sha256(encode(value).encode()).hexdigest()


def revised_rule(rule: dict, revision: dict) -> dict:
    if digest(rule) != revision["base_digest"]:
        return rule
    return {**rule, "symbolic_conditions": [*rule["symbolic_conditions"], *revision["conditions"]]}


def apply_revisions(pool: list[dict], revisions: dict[str, dict]) -> list[dict]:
    return [revised_rule(rule, revisions[rule["rule_id"]]) if rule["rule_id"] in revisions else rule for rule in pool]


def observations(raw: dict) -> dict:
    protocol = extract_metric_value(raw, "protocol") or raw.get("layer4_state", {}).get("protocol")
    result = {"protocol": protocol} if protocol in ("ARP", "TCP", "UDP", "ICMP") else {}
    for key in FIELD_PATHS:
        value = extract_metric_value(raw, key)
        if type(value) is bool or type(value) in (int, float) and -2**53 < value < 2**53:
            result[key] = value
    return result


def query_text(raw: dict) -> str:
    features = (f"{key.replace('_', ' ')} {value}" if key != "protocol" else value
                for key, value in observations(raw).items())
    return "Network observation: " + ", ".join(features)


def ranking(ranker: DiverseRanker, telemetry: dict, pool: list[dict],
            revisions: dict[str, dict]) -> tuple[list[dict], list[dict]]:
    shortlist = ranker.downsample_diverse(apply_revisions(pool, revisions))
    return shortlist, ranker.filter_by_predicate(telemetry, shortlist)


def evaluate_revision(ranker: DiverseRanker, active: dict, candidate: dict, cases: list[dict]) -> dict:
    updated = {**active, candidate["rule_id"]: candidate}
    report = {"cases": len(cases), "baseline_correct": 0, "candidate_correct": 0,
              "baseline_rule_matches": 0, "candidate_rule_matches": 0, "evaluated_rule_cases": 0,
              "changes": [], "regressions": []}

    def outcome(retained: list[dict]) -> tuple[str, str]:
        return (retained[0]["attack_class"], retained[0]["mandated_remediation"]) if retained else ("ABSTAIN", MONITOR)

    for case in cases:
        raw, expected = case["telemetry"], case["expected_class"]
        pool = ranker.query_pool(query_text(raw))
        if not pool:
            raise ValueError("The SERA-IDS index is empty. Build the experience index before evaluating.")
        shortlist, before = ranking(ranker, raw, pool, active)
        _, after = ranking(ranker, raw, pool, updated)
        target = candidate["rule_id"]
        report["evaluated_rule_cases"] += any(rule["rule_id"] == target for rule in shortlist)
        report["baseline_rule_matches"] += any(rule["rule_id"] == target for rule in before)
        report["candidate_rule_matches"] += any(rule["rule_id"] == target for rule in after)
        prior, proposed = outcome(before), outcome(after)
        report["baseline_correct"] += prior[0] == expected
        report["candidate_correct"] += proposed[0] == expected
        if prior == proposed:
            continue
        report["changes"].append({"case": case["case_id"], "expected": expected,
                                  "before": " · ".join(prior), "after": " · ".join(proposed)})
        if (prior[0] == expected and proposed[0] != expected) or (prior[1] != proposed[1] and proposed[1] != MONITOR):
            report["regressions"].append(case["case_id"])

    report["passed"] = bool(cases and report["evaluated_rule_cases"] and not report["regressions"])
    return report


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class KnowledgeStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.executescript(_SCHEMA)
        except sqlite3.Error:
            db.close()
            raise
        return db

    @staticmethod
    def _unpack(row: sqlite3.Row) -> dict:
        result = dict(row)
        for key in ("conditions", "evidence", "report"):
            if result[key] is not None:
                result[key] = json.loads(result[key])
        return result

    def snapshot(self, *, include_history: bool = True) -> tuple[int, dict, list[dict]]:
        if not self.path.exists():
            return 0, {}, []
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            generation = db.execute("SELECT generation FROM catalog").fetchone()[0]
            active = {row["rule_id"]: self._unpack(row) for row in db.execute(
                "SELECT r.* FROM revisions r JOIN active_rules a ON a.revision = r.revision")}
            rows = [self._unpack(row) for row in db.execute(
                "SELECT * FROM revisions ORDER BY created_at DESC, revision DESC")] if include_history else []
            return generation, active, rows

    def propose(self, rule: dict, conditions: list[dict], evidence: dict, generation: int, parent: str | None) -> str:
        base_digest = digest(rule)
        validate_experience_rule({**rule, "symbolic_conditions": [*rule["symbolic_conditions"], *conditions]})
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._require_generation(db, generation)
            revision = uuid4().hex
            prior = db.execute("""
                SELECT revision FROM revisions WHERE rule_id = ? AND base_digest = ?
                AND evidence = ? AND conditions = ? AND parent IS ? AND state = 'Draft'
                """, (rule["rule_id"], base_digest, encode(evidence), encode(conditions), parent)).fetchone()
            if prior:
                return prior["revision"]
            db.execute("""
                INSERT INTO revisions(revision, rule_id, base_digest, conditions, evidence, parent, state, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'Draft', ?)
                """, (revision, rule["rule_id"], base_digest, encode(conditions), encode(evidence), parent, _now()))
            return revision

    @staticmethod
    def _require_generation(db: sqlite3.Connection, generation: int) -> None:
        if db.execute("SELECT generation FROM catalog").fetchone()[0] != generation:
            raise ValueError("The active catalog changed. Refresh and evaluate the candidate again.")

    def save_report(self, revision: str, generation: int, report: dict) -> None:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._require_generation(db, generation)
            cursor = db.execute("""
                UPDATE revisions SET report = ?, evaluated_generation = ?
                WHERE revision = ? AND state = 'Draft'
                """, (encode(report), generation, revision))
            if cursor.rowcount != 1:
                raise ValueError("Only a draft can be evaluated.")

    def approve(self, revision: str, generation: int, report: dict) -> None:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._require_generation(db, generation)
            row = db.execute("SELECT * FROM revisions WHERE revision = ?", (revision,)).fetchone()
            if (not row or row["state"] != "Draft" or row["evaluated_generation"] != generation
                    or not report["passed"] or row["report"] != encode(report)):
                raise ValueError("Evaluate this draft against the current catalog and resolve any regressions before approval.")
            parent = db.execute("SELECT revision FROM active_rules WHERE rule_id = ?", (row["rule_id"],)).fetchone()
            if (parent[0] if parent else None) != row["parent"]:
                raise ValueError("The rule was revised after this draft was proposed. Create a new draft.")
            db.execute("UPDATE revisions SET state = 'Approved', approved_at = ? WHERE revision = ?", (_now(), revision))
            db.execute("REPLACE INTO active_rules VALUES (?, ?)", (row["rule_id"], revision))
            db.execute("UPDATE catalog SET generation = generation + 1")

    def rollback(self, revision: str) -> None:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT r.* FROM revisions r JOIN active_rules a ON a.revision = r.revision
                WHERE r.revision = ?
                """, (revision,)).fetchone()
            if row is None:
                raise ValueError("Only the active revision can be rolled back.")
            db.execute("UPDATE revisions SET state = 'Rolled back', rolled_back_at = ? WHERE revision = ?", (_now(), revision))
            if row["parent"]:
                db.execute("UPDATE active_rules SET revision = ? WHERE rule_id = ?", (row["parent"], row["rule_id"]))
            else:
                db.execute("DELETE FROM active_rules WHERE rule_id = ?", (row["rule_id"],))
            db.execute("UPDATE catalog SET generation = generation + 1")

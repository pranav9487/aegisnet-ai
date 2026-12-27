"""Local, analyst-supplied evaluations. No policy or rule ingestion reads this store."""
import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

VERDICTS = ("Correct decision", "False positive", "Incorrect response", "Needs review")
NOTE_LIMIT = 400
_SCHEMA = """
CREATE TABLE IF NOT EXISTS decision_reviews (
    decision_id TEXT PRIMARY KEY NOT NULL,
    origin TEXT NOT NULL CHECK(origin IN ('Live', 'Fixture', 'Docker simulation')),
    evidence TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('Correct decision','False positive','Incorrect response','Needs review')),
    note TEXT NOT NULL CHECK(length(note) <= 400),
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reviews_recent ON decision_reviews(updated_at DESC);
"""


@dataclass(frozen=True)
class Decision:
    origin: str
    incident_id: str
    alert_id: str
    attack_class: str
    kind: str
    recommendation: str
    policy_id: str | None
    triage_provider: str | None
    triage_confidence: float | None
    metric: str
    value: int | float | None
    catalog_rules: tuple[str, ...]
    triage_rules: tuple[str, ...]

    @property
    def decision_id(self) -> str:
        # A replay of the same decision remains one example, even after a catalog refresh.
        identity = (self.origin, self.alert_id, self.incident_id, self.attack_class, self.kind,
                    self.policy_id, self.recommendation, self.triage_provider, self.triage_confidence,
                    self.triage_rules, self.metric, self.value)
        return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


@dataclass(frozen=True)
class Review:
    decision: Decision
    verdict: str
    note: str
    updated_at: str


def save_review(path: Path, decision: Decision, verdict: str, note: str = "") -> Review:
    if verdict not in VERDICTS:
        raise ValueError("Choose a review verdict.")
    if not isinstance(note, str) or len(note) > NOTE_LIMIT:
        raise ValueError(f"Notes must be at most {NOTE_LIMIT} characters.")
    review = Review(decision, verdict, note.strip(), datetime.now(timezone.utc).isoformat())
    evidence = json.dumps(asdict(decision), allow_nan=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=1)) as db, db:
        db.executescript(_SCHEMA)
        db.execute("""
            INSERT INTO decision_reviews (decision_id, origin, evidence, verdict, note, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(decision_id) DO UPDATE SET
                evidence=excluded.evidence, verdict=excluded.verdict,
                note=excluded.note, updated_at=excluded.updated_at
        """, (decision.decision_id, decision.origin, evidence, verdict, review.note, review.updated_at))
    return review


def load_reviews(path: Path, *, replay: bool, decision_id: str | None = None) -> list[Review]:
    """Read the latest 50 in the active feed, or one previously rated decision."""
    if not path.exists():
        return []
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=1)) as db:
        rows = db.execute("""
            SELECT evidence, verdict, note, updated_at FROM decision_reviews
            WHERE (origin != 'Live') = ? AND (? IS NULL OR decision_id = ?)
            ORDER BY updated_at DESC LIMIT 50
        """, (replay, decision_id, decision_id))
        reviews = []
        for evidence, verdict, note, updated_at in rows:
            fields = json.loads(evidence)
            for key in ("catalog_rules", "triage_rules"):
                fields[key] = tuple(fields[key])
            reviews.append(Review(Decision(**fields), verdict, note, updated_at))
        return reviews


def export_evidence(decision: Decision, review: Review | None = None) -> str:
    """Deliberately omit free text and any other incident or feedback."""
    if review and review.decision.decision_id != decision.decision_id:
        raise ValueError("The review belongs to a different decision.")
    return json.dumps({
        "version": 1,
        "decision": asdict(decision),
        "verdict": review.verdict if review else None,
        "reviewed_at": review.updated_at if review else None,
    }, allow_nan=False, indent=2)

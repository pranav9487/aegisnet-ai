"""Local history of verifier-confirmed rollbacks from the recovery demo."""

import sqlite3
from contextlib import closing
from dataclasses import astuple, dataclass
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS failures (
    failure_id TEXT PRIMARY KEY NOT NULL,
    scenario TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    latency_ms REAL NOT NULL CHECK (latency_ms >= 0),
    threshold_ms REAL NOT NULL CHECK (threshold_ms > 0),
    icmp_ok INTEGER NOT NULL CHECK (icmp_ok IN (0, 1)),
    http_ok INTEGER NOT NULL CHECK (http_ok IN (0, 1)),
    recovery_passed INTEGER NOT NULL CHECK (recovery_passed IN (0, 1)),
    confidence REAL NOT NULL CHECK (confidence >= 0 AND confidence < 0.5)
);
CREATE INDEX IF NOT EXISTS failures_case
    ON failures (scenario, policy_id, recorded_at DESC);
"""


@dataclass(frozen=True)
class DemoFailure:
    failure_id: str
    scenario: str
    policy_id: str
    recorded_at: str
    latency_ms: float
    threshold_ms: float
    icmp_ok: bool
    http_ok: bool
    recovery_passed: bool
    confidence: float

    @property
    def reason(self) -> str:
        if not (self.icmp_ok and self.http_ok):
            return f"{self.latency_ms:,.0f} ms · ICMP {'passed' if self.icmp_ok else 'failed'} · HTTP {'passed' if self.http_ok else 'failed'}"
        return f"{self.latency_ms:,.0f} ms exceeded the {self.threshold_ms:,.0f} ms limit"


def save_demo_failure(path: Path, failure: DemoFailure) -> None:
    """Insert one sanitized record without duplicating a signature on reruns."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(_SCHEMA)
        db.execute(
            """
            INSERT INTO failures (failure_id, scenario, policy_id, recorded_at, latency_ms,
                                  threshold_ms, icmp_ok, http_ok, recovery_passed, confidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(failure_id) DO NOTHING
            """,
            astuple(failure),
        )


def load_demo_failures(path: Path, *, match: tuple[str, str] | None = None) -> list[DemoFailure]:
    """List recent failures or find the latest for one exact scenario and policy."""
    if not path.exists():
        return []
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        if match is None:
            rows = db.execute("SELECT * FROM failures ORDER BY recorded_at DESC, rowid DESC LIMIT 25")
        else:
            rows = db.execute(
                """
                SELECT * FROM failures WHERE scenario = ? AND policy_id = ?
                ORDER BY recorded_at DESC, rowid DESC LIMIT 1
                """,
                match,
            )
        return [
            DemoFailure(**{**dict(row), "icmp_ok": bool(row["icmp_ok"]), "http_ok": bool(row["http_ok"]),
                           "recovery_passed": bool(row["recovery_passed"])})
            for row in rows
        ]

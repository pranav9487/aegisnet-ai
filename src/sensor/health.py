"""Persist passive capture heartbeats and derive UTC monitoring coverage."""
from contextlib import closing
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import sqlite3
import time
from typing import TypedDict
from uuid import uuid4

HEARTBEAT_SECONDS = 5
MAX_GAP_SECONDS = 8
STALE_SECONDS = 15
DAY_SECONDS = 86400
RETENTION_DAYS = 91
ROOT = Path(__file__).resolve().parents[2]
logger = logging.getLogger(__name__)

_CREATE = """
CREATE TABLE IF NOT EXISTS sensor_coverage (
    session TEXT NOT NULL,
    started REAL NOT NULL,
    ended REAL NOT NULL,
    interface TEXT NOT NULL,
    packets INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    window_errors INTEGER NOT NULL,
    PRIMARY KEY (session, started)
);
CREATE INDEX IF NOT EXISTS sensor_coverage_end ON sensor_coverage(ended);
"""


class Segment(TypedDict):
    session: str
    started: float
    ended: float
    interface: str
    packets: int
    errors: int
    window_errors: int


def coverage_path(events: Path) -> Path:
    """Locate the coverage database next to the shared event log."""
    return events.with_name("sensor_coverage.db")


def live_coverage_path() -> Path:
    return coverage_path(Path(os.environ.get("AEGIS_EVENTS_FILE", ROOT / "logs/aegis_events.jsonl")))


class SensorHeartbeat:
    """Extend a coverage segment only after the same capture loop reports progress."""

    def __init__(self, path: Path, interface: str) -> None:
        self.path = path
        self.interface = interface
        self.session = uuid4().hex
        self.previous: Segment | None = None
        self.previous_tick: float | None = None
        self.last_pruned: int | None = None

    def record(self, packets: int, errors: int, *, stamp: float, tick: float) -> None:
        previous = self.previous
        window_errors = errors - (previous["errors"] if previous else 0)
        start = stamp
        if previous is not None and self.previous_tick is not None:
            wall_gap = stamp - previous["ended"]
            elapsed = tick - self.previous_tick
            if (window_errors == 0 and previous["window_errors"] == 0
                    and 0 < wall_gap <= MAX_GAP_SECONDS and 0 < elapsed <= MAX_GAP_SECONDS
                    and abs(wall_gap - elapsed) <= 1):
                start = previous["started"]
            elif stamp == previous["started"]:
                # A coarse or adjusted wall clock can repeat a timestamp.
                return

        segment = Segment(session=self.session, started=start, ended=stamp, interface=self.interface,
                          packets=packets, errors=errors, window_errors=window_errors)
        day = int(stamp // DAY_SECONDS)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            if previous is None:
                db.executescript(_CREATE)
            db.execute("""
                INSERT INTO sensor_coverage VALUES (:session, :started, :ended, :interface,
                                                    :packets, :errors, :window_errors)
                ON CONFLICT (session, started) DO UPDATE SET ended=excluded.ended, packets=excluded.packets,
                    errors=excluded.errors, window_errors=excluded.window_errors
            """, segment)
            if day != self.last_pruned:
                db.execute("DELETE FROM sensor_coverage WHERE ended < ?", ((day - RETENTION_DAYS) * DAY_SECONDS,))
        self.last_pruned = day
        self.previous = segment
        self.previous_tick = tick

    def publish(self, packets: int, errors: int) -> None:
        """A telemetry write failure must not stop passive detection."""
        try:
            self.record(packets, errors, stamp=time.time(), tick=time.monotonic())
        except (OSError, sqlite3.Error):
            logger.warning("Could not write sensor coverage to %s", self.path, exc_info=True)


def read_segments(path: Path, since: float) -> list[Segment] | None:
    """Return recorded segments, or None when the existing database cannot be read."""
    try:
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                "SELECT * FROM sensor_coverage WHERE ended >= ? ORDER BY ended, rowid", (since,),
            )]
    except sqlite3.Error:
        return None if path.exists() else []


def covered_seconds(segments: list[Segment], start: float, end: float) -> float:
    """Measure the union of heartbeat-confirmed intervals within a window."""
    cursor = start
    seconds = 0.0
    for begin, finish in sorted((row["started"], row["ended"]) for row in segments):
        left, right = max(begin, cursor), min(finish, end)
        if right > left:
            seconds += right - left
            cursor = right
    return seconds


def utc_date(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()


def sensor_health(path: Path, *, now: float) -> dict:
    """Report current capture status, observed counters, and recent UTC coverage."""
    segments = read_segments(path, 0)
    result = {"status": "Unavailable" if segments is None else "Waiting for heartbeat",
              "latest": None, "coverage_24h": None, "days": [], "stale_after_seconds": STALE_SECONDS}
    if not segments:
        return result

    latest = segments[-1]
    age = now - latest["ended"]
    if age < 0:
        result["status"] = "Clock mismatch"
        return result
    result["status"] = ("Heartbeat stale" if age >= STALE_SECONDS else
                        "Degraded" if latest["window_errors"] else "Capturing")
    result["latest"] = {"interface": latest["interface"], "session": latest["session"],
                        "packets": latest["packets"], "errors": latest["errors"],
                        "heartbeat_at": datetime.fromtimestamp(latest["ended"], timezone.utc).isoformat()}
    result["coverage_24h"] = covered_seconds(segments, now - DAY_SECONDS, now) / DAY_SECONDS
    today = int(now // DAY_SECONDS) * DAY_SECONDS
    for offset in range(7):
        start = today - offset * DAY_SECONDS
        end = min(now, start + DAY_SECONDS)
        seconds = covered_seconds(segments, start, end)
        result["days"].append({"date": utc_date(start), "covered_seconds": seconds,
                               "window_seconds": end - start, "partial": offset == 0})
    return result

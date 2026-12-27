"""Live lab tunnel checks and explicitly requested, bounded repairs."""

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from src.workload import viva_ipsec as viva
from src.workload.ipsec_evidence import EvidenceError

INTERVAL = 10
COOLDOWN = 60
RECOVERY_LOG = viva.LOCK_PATH.with_name("tunnel-recovery.jsonl")
Mode = Literal["manual", "automatic"]
_ERRORS = (EvidenceError, OSError, ValueError)


@dataclass(frozen=True)
class Sample:
    status: Literal["Protected", "Incomplete", "Unverified"]
    detail: str
    verification: viva.Verification | None = None


@dataclass(frozen=True)
class Recovery:
    mode: Mode
    finished: datetime
    elapsed_ms: float
    outcome: str
    sample: Sample


def _missing() -> str:
    gaps = []
    for peer in viva.PEERS:
        entries = viva._inspect_peer(peer)
        if not entries.complete:
            gaps.append(f"{peer}: {len(entries.states)}/2 associations, {len(entries.policies)}/2 policies")
    return " · ".join(gaps)


def _protected(result: viva.Verification) -> Sample:
    return Sample("Protected", "HTTP 200 and ESP packet and byte growth in both directions.", result)


def check() -> Sample:
    """Only probe HTTP if both peers have the complete managed configuration."""
    try:
        with viva.setup_lock():
            gaps = _missing()
            if gaps:
                return Sample("Incomplete", gaps)
            return _protected(viva._verify())
    except _ERRORS as exc:
        return Sample("Unverified", str(exc))


def recover(mode: Mode) -> Recovery:
    """Recheck under the CLI lock. Only repair demonstrably missing managed entries."""
    start = time.monotonic()
    started = datetime.now(timezone.utc)
    try:
        with viva.setup_lock():
            gaps = _missing()
            if not gaps:
                sample = _protected(viva._verify())
                outcome = "Already healthy"
            elif (mode == "automatic" and RECOVERY_LOG.exists()
                  and time.time() - RECOVERY_LOG.stat().st_mtime < COOLDOWN):
                sample = Sample("Incomplete", f"{gaps}. Automatic repair paused for 60 s after a repair.")
                outcome = "Cooldown"
            else:
                # Reserve the cooldown before touching either peer, even if setup is interrupted.
                with RECOVERY_LOG.open("a", encoding="utf-8") as log:
                    print(json.dumps({"started": started.isoformat(), "mode": mode}),
                          file=log, flush=True)
                    try:
                        applied, result = viva._prepare_and_verify()
                        sample = _protected(result)
                        outcome = "Restored" if applied else "Already healthy"
                    except _ERRORS as exc:
                        sample = Sample("Unverified", str(exc))
                        outcome = "Failed"
                    print(json.dumps({
                        "finished": datetime.now(timezone.utc).isoformat(), "mode": mode,
                        "outcome": outcome, "elapsed_ms": round((time.monotonic() - start) * 1000, 1),
                    }), file=log, flush=True)
    except _ERRORS as exc:
        sample = Sample("Unverified", str(exc))
        outcome = "Check or log error"
    return Recovery(mode, datetime.now(timezone.utc), (time.monotonic() - start) * 1000, outcome, sample)


@dataclass
class Monitor:
    """Session state. An automatic attempt consumes the user's permission, even on failure."""

    last: Sample | None = None
    checked: datetime | None = None
    last_tick: float | None = None
    armed: bool = False
    missing_since: float | None = None
    last_recovery: Recovery | None = None
    attempts: int = 0

    def disarm(self) -> None:
        self.armed = False
        self.missing_since = None

    def tick(self, *, manual: bool = False, force: bool = False) -> None:
        now = time.monotonic()
        # Allow minor browser timer jitter so a 9.99 s tick does not skip a whole interval.
        if not (manual or force) and self.last_tick is not None and now - self.last_tick < INTERVAL - 0.5:
            return
        self.last_tick = now
        if not manual:
            self.last = check()
            self.checked = datetime.now(timezone.utc)
            if not self.armed or self.last.status != "Incomplete":
                self.missing_since = None
                return
            if self.missing_since is None:
                self.missing_since = now
                return
            if now - self.missing_since < INTERVAL:
                return
        self.disarm()
        self.last_recovery = recover("manual" if manual else "automatic")
        self.last = self.last_recovery.sample
        self.checked = self.last_recovery.finished
        if self.last_recovery.outcome in ("Restored", "Failed"):
            self.attempts += 1

"""src/events.py
--------------
Shared event bus for AegisNet-AI — writes structured JSON lines to a shared
file so the Streamlit UI can tail it without importing any backend module.

Each event is one JSON line in /tmp/aegis_events.jsonl with the schema:
    {
        "ts":         "<ISO 8601 UTC timestamp>",
        "event_type": "<alert|triage|policy|policy_validated|enforcement|health_check|rollback>",
        "source":     "<sensor|orchestrator|enforcer|verifier>",
        "data":       { ... event-specific payload ... }
    }

Design:
  - Thread-safe: lines shorter than PIPE_BUF (4096 on Linux) are atomically
    appended by the kernel, so no locking is needed.
  - No new dependencies beyond the stdlib.
  - Never logs key material — caller must redact before calling.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Set

logger = logging.getLogger("aegisnet.events")

# Default shared event file path
DEFAULT_EVENTS_FILE: str = "/tmp/aegis_events.jsonl"


def _get_target_paths() -> List[str]:
    """Resolve candidate file paths where events should be emitted."""
    paths: List[str] = []
    custom = os.environ.get("AEGIS_EVENTS_FILE")
    if custom:
        paths.append(custom)
    else:
        paths.append(DEFAULT_EVENTS_FILE)
        # If running inside container with /logs mounted
        if os.path.isdir("/logs"):
            paths.append("/logs/aegis_events.jsonl")
        # If running on host, check repository ./logs
        try:
            repo_logs = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs"))
            if os.path.isdir(repo_logs):
                paths.append(os.path.join(repo_logs, "aegis_events.jsonl"))
        except Exception:
            pass
    return paths


def emit_event(
    event_type: str,
    source: str,
    data: Dict[str, Any],
    *,
    target_path: str | os.PathLike[str] | None = None,
) -> None:
    """Append a single JSON-line event to the shared events file.

    Parameters
    ----------
    event_type : str
        One of: alert, triage, policy, policy_validated, enforcement, health_check, rollback.
    source : str
        One of: sensor, orchestrator, enforcer, verifier.
    data : dict
        Event-specific payload. Caller is responsible for redacting
        sensitive fields (e.g. key_material_hex) before passing.
    target_path : path, optional
        Write to one explicit event log for the calling dashboard.
    """
    event = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "source": source,
        "data": data,
    }
    line = json.dumps(event, default=str) + "\n"

    written_realpaths: Set[str] = set()
    targets = [os.fspath(target_path)] if target_path is not None else _get_target_paths()
    for target in targets:
        try:
            target_dir = os.path.dirname(target)
            if target_dir:
                os.makedirs(target_dir, exist_ok=True)
            rpath = os.path.realpath(target)
            if rpath in written_realpaths:
                continue
            written_realpaths.add(rpath)
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError as exc:
            logger.warning("Cannot write event to %s: %s", target, exc)

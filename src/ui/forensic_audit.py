"""Seal incident evidence and verify its SHA-256 record chain."""
import argparse
from contextlib import closing
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import TypedDict
from uuid import uuid4

from src.ui.incident_reports import IncidentReport

VERSION = 1
MAX_RECORDS = 105
MAX_CHECKPOINT_BYTES = 2048
MAX_BUNDLE_BYTES = 2 * 1024 * 1024
_GENESIS = "0" * 64
_ID = re.compile(r"[a-f0-9]{32}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_KINDS = {"manifest", "alert", "triage", "policy", "policy_validated", "enforcement",
          "health_check", "rollback", "catalog", "dry_run", "outcome"}


class Checkpoint(TypedDict):
    version: int
    audit_id: str
    record_count: int
    head: str


class Verification(TypedDict):
    valid: bool
    records: int
    checked: int
    failed_at: int | None
    message: str


class Seal(TypedDict):
    audit_id: str
    incident: str
    origin: str
    sealed_at: str
    record_count: int


class Archive(TypedDict):
    bundle: dict
    checkpoint: Checkpoint


def audit_path(events: Path) -> Path:
    return Path(os.environ.get("AEGIS_FORENSIC_AUDIT_FILE", events.with_name("forensic_audit.db")))


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def export_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys.")
        result[key] = value
    return result


def _digest(audit_id: str, record: dict) -> str:
    return sha256(_canonical({
        "format": "AegisNet-ForensicAudit", "version": VERSION, "audit_id": audit_id, "record": record,
    })).hexdigest()


def parse_checkpoint(content: bytes) -> Checkpoint:
    """Read a small checkpoint file with a single interpretation of each field."""
    if not 0 < len(content) <= MAX_CHECKPOINT_BYTES:
        raise ValueError("Choose a checkpoint JSON file up to 2 KB.")
    try:
        value = json.loads(content, object_pairs_hook=_unique_keys)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("The checkpoint is not valid JSON.") from exc
    return validate_checkpoint(value)


def _matches(value: object, pattern: re.Pattern) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _version(value: object) -> bool:
    return type(value) is int and value == VERSION


def validate_checkpoint(value: object) -> Checkpoint:
    if (not isinstance(value, dict) or set(value) != {"version", "audit_id", "record_count", "head"}
            or not _version(value["version"]) or not _matches(value["audit_id"], _ID)
            or type(value["record_count"]) is not int or not 2 <= value["record_count"] <= MAX_RECORDS
            or not _matches(value["head"], _DIGEST)):
        raise ValueError("The file does not contain a supported audit checkpoint.")
    return Checkpoint(**value)


def build_archive(report: IncidentReport) -> Archive:
    """Chain the allowlisted incident report. The first record binds the manifest."""
    audit_id = uuid4().hex
    incident = report["incident"]
    manifest = {"incident": incident["id"], "origin": incident["evidence_source"], "sealed_at": report["generated_at"]}
    pieces = [("manifest", manifest), ("alert", incident)]
    pieces.extend((row["kind"], row) for row in report["timeline"])
    if report["catalog_rules"]:
        pieces.append(("catalog", {"evidence_source": "catalog", "rules": report["catalog_rules"]}))
    if report["response"]["preview"]:
        pieces.append(("dry_run", report["response"]["preview"]))
    pieces.append(("outcome", {key: value for key, value in report["response"].items() if key != "preview"}))
    records = []
    previous = _GENESIS
    for seq, (kind, evidence) in enumerate(pieces, start=1):
        record = {"seq": seq, "previous": previous, "kind": kind, "evidence": evidence}
        previous = _digest(audit_id, record)
        records.append({**record, "digest": previous})
    return Archive(bundle={"version": VERSION, "audit_id": audit_id, "records": records},
                   checkpoint=Checkpoint(version=VERSION, audit_id=audit_id, record_count=len(records), head=previous))


def verify_bundle(bundle: object, checkpoint: Checkpoint | None = None) -> Verification:
    """Verify sequence, links, payloads, and the expected head and length if supplied."""
    def result(valid: bool, records: int, checked: int, failed_at: int | None, message: str) -> Verification:
        return Verification(valid=valid, records=records, checked=checked, failed_at=failed_at, message=message)

    if (not isinstance(bundle, dict) or set(bundle) != {"version", "audit_id", "records"}
            or not _version(bundle["version"]) or not _matches(bundle["audit_id"], _ID)):
        return result(False, 0, 0, None, "The audit bundle header is invalid.")
    audit_id = bundle["audit_id"]
    records = bundle["records"]
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        return result(False, 0, 0, None, "The audit record collection is invalid.")
    if checkpoint is not None and checkpoint["audit_id"] != audit_id:
        return result(False, len(records), 0, None, "The checkpoint belongs to a different seal.")

    previous = _GENESIS
    for seq, record in enumerate(records, start=1):
        if (not isinstance(record, dict) or set(record) != {"seq", "previous", "kind", "evidence", "digest"}
                or type(record["seq"]) is not int or record["seq"] != seq
                or record["previous"] != previous or not _matches(record["digest"], _DIGEST)
                or not isinstance(record["kind"], str) or record["kind"] not in _KINDS
                or not isinstance(record["evidence"], dict)
                or seq == 1 and record["kind"] != "manifest" or seq == 2 and record["kind"] != "alert"):
            return result(False, len(records), seq - 1, seq, "The record is missing, out of order, or has an invalid link.")
        content = {key: value for key, value in record.items() if key != "digest"}
        try:
            expected = _digest(audit_id, content)
        except (ValueError, RecursionError):
            return result(False, len(records), seq - 1, seq, "The record content is invalid.")
        if not compare_digest(expected, record["digest"]):
            return result(False, len(records), seq - 1, seq, "The record content does not match its saved digest.")
        previous = expected

    if checkpoint is not None:
        if len(records) != checkpoint["record_count"]:
            missing = len(records) + 1 if len(records) < checkpoint["record_count"] else checkpoint["record_count"] + 1
            return result(False, len(records), len(records), missing, "The record count does not match the checkpoint.")
        if not compare_digest(previous, checkpoint["head"]):
            return result(False, len(records), len(records), None, "The chain head does not match the checkpoint.")
        return result(True, len(records), len(records), None, "The record chain matches the checkpoint.")
    if len(records) < 2 or records[-1]["kind"] != "outcome":
        return result(False, len(records), len(records), None, "The required closing outcome record is missing.")
    return result(True, len(records), len(records), None, "The chain is internally consistent.")


def save_seal(path: Path, scope: str, ref: str, report: IncidentReport) -> Seal:
    """Append a new seal without modifying an earlier snapshot."""
    archive = build_archive(report)
    bundle, checkpoint = archive["bundle"], archive["checkpoint"]
    payload = export_json(bundle)
    if len(payload) > MAX_BUNDLE_BYTES or checkpoint["record_count"] > MAX_RECORDS:
        raise ValueError("The incident snapshot exceeds the audit bundle limit.")
    summary = Seal(audit_id=bundle["audit_id"], incident=report["incident"]["id"],
                   origin=report["incident"]["evidence_source"], sealed_at=report["generated_at"],
                   record_count=checkpoint["record_count"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS forensic_seals (
                   id TEXT PRIMARY KEY, scope TEXT NOT NULL, ref TEXT NOT NULL,
                   summary TEXT NOT NULL, bundle TEXT NOT NULL, checkpoint TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS forensic_selection ON forensic_seals(scope, ref)")
        db.execute("INSERT INTO forensic_seals VALUES (?, ?, ?, ?, ?, ?)",
                   (summary["audit_id"], scope, ref, _canonical(summary).decode("ascii"),
                    payload.decode("ascii"), _canonical(checkpoint).decode("ascii")))
    return summary


def recent_seals(path: Path, scope: str, ref: str) -> list[Seal]:
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        return [json.loads(summary) for summary, in db.execute(
            "SELECT summary FROM forensic_seals WHERE scope=? AND ref=? ORDER BY rowid DESC LIMIT 20", (scope, ref),
        )]


def load_archive(path: Path, scope: str, ref: str, audit_id: str) -> Archive | None:
    if not _matches(audit_id, _ID) or not path.is_file():
        return None
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT bundle, checkpoint FROM forensic_seals WHERE id=? AND scope=? AND ref=?",
                         (audit_id, scope, ref)).fetchone()
    if row is None:
        return None
    bundle = json.loads(row[0], object_pairs_hook=_unique_keys)
    if not isinstance(bundle, dict) or bundle.get("audit_id") != audit_id:
        raise ValueError("The archive identity does not match the selected seal.")
    return Archive(bundle=bundle, checkpoint=parse_checkpoint(row[1].encode("utf-8")))


def verify_archive(archive: Archive, checkpoint: Checkpoint | None = None) -> Verification:
    return verify_bundle(archive["bundle"], checkpoint if checkpoint is not None else archive["checkpoint"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--checkpoint", type=Path)
    args = parser.parse_args()
    try:
        with args.bundle.open("rb") as handle:
            content = handle.read(MAX_BUNDLE_BYTES + 1)
        if len(content) > MAX_BUNDLE_BYTES:
            raise ValueError("The audit bundle exceeds 2 MB.")
        bundle = json.loads(content, object_pairs_hook=_unique_keys)
        checkpoint = None
        if args.checkpoint:
            with args.checkpoint.open("rb") as handle:
                checkpoint = parse_checkpoint(handle.read(MAX_CHECKPOINT_BYTES + 1))
        verification = verify_bundle(bundle, checkpoint)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(2, f"{exc}\n")
    print(export_json({"verification": "External checkpoint" if checkpoint else "Chain only",
                       **verification}).decode("ascii"), end="")
    return 0 if verification["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

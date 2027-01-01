"""Cover sealed incident provenance, checkpoint matching, and both read paths."""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest
from jsonschema import validate
from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.ui.forensic_audit import (
    audit_path, build_archive, export_json, load_archive, parse_checkpoint, recent_seals, save_seal,
    verify_archive, verify_bundle,
)
from src.ui.incident_reports import build_report
from src.ui.replay import replay_alert, preview_replay

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/ForensicAudit-v1.json").read_text())
DNS = "DNS_SPOOF_MITM"
API = f"/api/incident-audit/fixture/{DNS}"


@pytest.fixture
def report():
    alert = replay_alert(DNS)
    alert["raw_payload"]["private_field"] = "test-sensitive-value"
    return build_report(alert, "replay", ref=None, rules=[], preview=preview_replay(alert), events=[])


def test_archive_binds_manifest_sequence_and_checkpoint(report):
    archive = build_archive(report)
    bundle, checkpoint = archive["bundle"], archive["checkpoint"]
    validate(bundle, SCHEMA)
    validate(checkpoint, SCHEMA)
    assert [row["kind"] for row in bundle["records"]] == ["manifest", "alert", "dry_run", "outcome"]
    assert bundle["records"][0]["evidence"]["origin"] == "replay"
    assert bundle["records"][2]["evidence"]["evidence_source"] == "dry_run"
    assert b"test-sensitive-value" not in export_json(bundle)
    assert b"key_material_hex" not in export_json(bundle)
    assert b"ebtables -" not in export_json(bundle)
    assert verify_bundle(bundle)["valid"]
    assert verify_bundle(bundle, parse_checkpoint(export_json(checkpoint))) == {
        "valid": True, "records": 4, "checked": 4, "failed_at": None,
        "message": "The record chain matches the checkpoint.",
    }


@pytest.mark.parametrize("change,position", [
    ("content", 2), ("delete", 2), ("reorder", 2), ("tail", 4), ("extra", 5),
])
def test_detection_of_modified_missing_or_reordered_records(report, change, position):
    archive = build_archive(report)
    records = archive["bundle"]["records"]
    if change == "content":
        records[1]["evidence"]["severity"] = "LOW"
    elif change == "delete":
        del records[1]
    elif change == "reorder":
        records[1], records[2] = records[2], records[1]
    elif change == "extra":
        records.append(deepcopy(records[-1]))
    else:
        records.pop()
    result = verify_archive(archive)
    assert not result["valid"] and result["failed_at"] == position


def test_rejects_wrong_external_anchor_and_malformed_checkpoints(report):
    archive = build_archive(report)
    checkpoint = archive["checkpoint"]
    unrelated = build_archive(report)["checkpoint"]
    assert "different seal" in verify_archive(archive, unrelated)["message"]
    wrong_head = {**checkpoint, "head": "f" * 64}
    assert "chain head" in verify_archive(archive, wrong_head)["message"]
    for content in (b'{"head": "a", "head": "b"}', b'{}', b"[" * 2100):
        with pytest.raises(ValueError):
            parse_checkpoint(content)


def test_history_keeps_old_snapshot_and_scopes_separate(tmp_path, report):
    path = tmp_path / "forensic.db"
    assert recent_seals(path, "fixture", DNS) == [] and not path.exists()
    first = save_seal(path, "fixture", DNS, report)
    report["incident"]["severity"] = "MEDIUM"
    later = save_seal(path, "fixture", DNS, report)
    assert recent_seals(path, "fixture", DNS) == [later, first]
    assert load_archive(path, "live", DNS, first["audit_id"]) is None
    stored = load_archive(path, "fixture", DNS, first["audit_id"])
    assert stored["bundle"]["records"][1]["evidence"]["severity"] == "HIGH"
    assert verify_archive(stored)["valid"]


def test_api_seals_downloads_and_verifies_saved_evidence(tmp_path, monkeypatch):
    def disallow_subprocess(*args, **kwargs):
        pytest.fail("The audit feature tried to start a process")

    monkeypatch.setattr(subprocess, "Popen", disallow_subprocess)
    app = create_app()
    events = tmp_path / "events.jsonl"
    app.config["EVENTS"] = events
    client = app.test_client()
    assert client.get(API).json == {"seals": []}
    assert client.post(API, json={}).status_code == 201
    [seal] = client.get(API).json["seals"]
    route = f"{API}/{seal['audit_id']}"
    bundle = client.get(route)
    assert bundle.status_code == 200 and "attachment" in bundle.headers["Content-Disposition"]
    assert bundle.json["audit_id"] == seal["audit_id"]
    checkpoint = client.get(route + "?format=checkpoint").text
    assert client.post(route + "/verify", json={}).json["basis"] == "Stored checkpoint"
    verified = client.post(route + "/verify", json={"checkpoint": checkpoint})
    assert verified.json["valid"] and verified.json["basis"] == "External checkpoint"
    assert client.post(route + "/verify", json={"checkpoint": "x" * 9000}).status_code == 413
    assert client.post(route + "/verify", json={"checkpoint": "{}"}).status_code == 400
    assert client.post(API.replace(DNS, "UNKNOWN"), json={}).status_code == 404
    assert not events.exists()


def test_streamlit_saved_incident_detects_a_modified_archive(tmp_path, monkeypatch):
    events = tmp_path / "events.jsonl"
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(events))
    app = AppTest.from_file(str(ROOT / "src/ui/dashboard.py"), default_timeout=15).run()
    app.selectbox[0].select(DNS)
    app.button[0].click().run()
    app.button(key=f"audit_create_fixture_{DNS}").click().run()
    [seal] = recent_seals(audit_path(events), "fixture", DNS)
    verify_key = f"audit_verify_{seal['audit_id']}"
    app.button(key=verify_key).click().run()
    assert not app.exception
    assert any("matches the checkpoint" in message.value for message in app.success)

    archive = load_archive(audit_path(events), "fixture", DNS, seal["audit_id"])
    archive["bundle"]["records"][1]["evidence"]["severity"] = "LOW"
    with sqlite3.connect(audit_path(events)) as db:
        db.execute("UPDATE forensic_seals SET bundle=? WHERE id=?",
                   (json.dumps(archive["bundle"]), seal["audit_id"]))
    app.button(key=verify_key).click().run()
    assert not app.exception
    assert any("Integrity check failed" in message.value and "Record 2" in message.value for message in app.error)

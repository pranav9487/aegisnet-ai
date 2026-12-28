"""Exercise incident export across sources and dashboard entry points."""
import csv
import io
import json

import pytest

from src.ui.event_normalizer import normalize_alert
from src.ui.incident_evidence import incident_event, related_events
from src.ui.incident_reports import _safe_cell, build_report, render_report
from src.ui.replay import load_fixture, preview_replay, replay_alert


def test_saved_fixture_exports_only_allowlisted_content():
    alert = replay_alert("DNS_SPOOF_MITM")
    rules = [{"Rule": "EXP-021", "Rule guidance": "MONITOR_ONLY",
              "Conditions met": "dns_answer_mismatch == True (observed True) · payload_entropy > sensitive-input (observed 9)"}]
    preview = {**preview_replay(alert), "reason": "private note", "output": "sensitive command"}
    report = build_report(alert, "live", ref=None, rules=rules, preview=preview, events=[])
    assert report["incident"]["id"] == "REPLAY-DNS-01"
    assert report["incident"]["evidence_source"] == "replay"
    assert report["catalog_rules"][0]["predicates"] == ["dns_answer_mismatch == True (observed True)"]
    assert report["response"]["preview"]["evidence_source"] == "dry_run"
    assert "No live enforcement" in report["response"]["outcome"]

    data, mime, filename = render_report(report, "json")
    assert mime == "application/json" and filename == "incident-replay-REPLAY-DNS-01.json"
    assert json.loads(data) == report
    for value in ("private note", "sensitive command", "sensitive-input", "key_material_hex", "raw_payload", "ebtables -"):
        assert value.encode() not in data

    data, mime, filename = render_report(report, "csv")
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    assert mime == "text/csv" and filename.endswith(".csv")
    assert {row["report_source"] for row in rows} == {"Saved replay"}
    assert {"Saved replay", "Dry run"} <= {row["evidence_source"] for row in rows}
    assert _safe_cell(" =SUM(1,2)").startswith("'")

    data, mime, filename = render_report(report, "pdf")
    assert mime == "application/pdf" and filename.endswith(".pdf")
    assert data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF")


def live_fixture():
    saved = load_fixture("DNS_SPOOF_MITM")
    for key in ("replay", "source", "incident_id"):
        del saved[key]
    saved["alert_id"] = "ALERT-LOCAL-REPORT"
    return saved


def test_live_timeline_preserves_synthetic_probe_and_requires_active_recovery():
    alert = live_fixture()
    refs = {"policy_id": "POL-LIVE-1", "alert_ref": alert["alert_id"]}

    def event(kind, source, time, **fields):
        return incident_event({"event_type": kind, "source": source, "ts": f"2026-12-28T07:00:{time:02d}Z",
                               "data": {**refs, **fields}})

    applied = event("enforcement", "enforcer", 10, ipsec_applied=True, key_material_hex="secret")
    validation = event("policy_validated", "orchestrator", 9)
    rollback = event("rollback", "enforcer", 15)
    simulated = event("health_check", "verifier", 17, probe_mode="simulated", passed=True, latency_ms=1)
    unverified = event("health_check", "verifier", 18, passed=True, latency_ms=2)

    def build(events):
        return build_report(normalize_alert(alert), "live", ref=alert["alert_id"], rules=[], preview=None,
                            events=related_events(alert["alert_id"], events))

    report = build([applied, validation, rollback, simulated, unverified])
    assert [item["evidence_source"] for item in report["timeline"]] == ["live", "live", "live", "simulated", "unverified"]
    assert report["response"]["policy_validation"] == "Recorded policy validation"
    assert "Live recovery remains unverified" in report["response"]["outcome"]
    assert "ESP counter verification is unavailable" in report["response"]["ipsec"]
    assert "secret" not in json.dumps(report)

    active = event("health_check", "verifier", 19, probe_mode="active", passed=True, latency_ms=2)
    assert "linked active follow-up probe passed" in build([applied, rollback, simulated, active])["response"]["outcome"]


def test_report_api_fetches_selected_incident_and_negotiates_format(tmp_path):
    pytest.importorskip("flask")
    from src.ui.dashboard_api import create_app

    saved = live_fixture()
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"event_type": "alert", "source": "sensor", "data": saved}) + "\n")
    app = create_app()
    app.config.update(TESTING=True, EVENTS=events)
    client = app.test_client()
    for scope, ref, origin in (("live", saved["alert_id"], "live"), ("fixture", "DNS_SPOOF_MITM", "replay"),
                               ("simulation", "ARP_POISON_MITM", "simulated")):
        route = f"/api/incident-report/{scope}/{ref}"
        response = client.get(route + "?format=json")
        assert response.status_code == 200
        assert response.json["incident"]["evidence_source"] == origin
        assert f"attachment; filename=incident-{origin}-" in response.headers["Content-Disposition"]
    assert client.get("/api/incident-report/fixture/DNS_SPOOF_MITM?format=bad").status_code == 400
    assert client.get("/api/incident-report/live/UNKNOWN").status_code == 404
    response = client.get("/api/incident-report/fixture/DNS_SPOOF_MITM")
    assert response.mimetype == "application/pdf" and response.data.startswith(b"%PDF-")


def test_streamlit_report_control_switches_format():
    from streamlit.testing.v1 import AppTest

    view = AppTest.from_string("""
from src.ui.incident_report_view import render_report_download
from src.ui.incident_reports import build_report
from src.ui.replay import replay_alert
render_report_download(build_report(replay_alert("DNS_SPOOF_MITM"), "replay", ref=None, rules=[], preview=None, events=[]))
""").run()
    assert not view.exception
    assert view.get("download_button")[0].proto.label == "Download Incident Report"
    view.selectbox[0].set_value("csv").run()
    assert not view.exception
    assert view.get("download_button")[0].proto.url.endswith(".csv")
    view.selectbox[0].set_value("json").run()
    assert view.get("download_button")[0].proto.url.endswith(".json")

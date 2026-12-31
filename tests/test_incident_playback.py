"""Verify forensic playback from saved fixtures and recorded incident events."""
import json

from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.ui.incident_playback import playback_json
from src.ui.replay import replay_alert

DNS = "DNS_SPOOF_MITM"
UDP = "UDP_FLOOD"


def test_saved_fixtures_distinguish_recorded_and_derived_steps():
    client = create_app().test_client()
    for attack_class in (DNS, UDP):
        playback = client.get(f"/api/investigation/fixture/{attack_class}").json["playback"]
        frames = playback["frames"]
        assert [(row["kind"], row["provenance"]) for row in frames] == [
            ("alert", "Saved replay"), ("catalog", "Current catalog"), ("dry_run", "Dry run"),
        ]
        assert frames[0]["elapsed_ms"] == 0
        assert frames[0]["time"]
        assert all(row["time"] is None and row["elapsed_ms"] is None for row in frames[1:])
        assert "No live enforcement or recovery verified" in playback["outcome"]
        assert "Enforcement recorded" not in playback_json(playback)
    dns = client.get(f"/api/investigation/fixture/{DNS}").json["playback"]
    assert dns["frames"][0]["focus"]["172.28.0.10"] == "Reported destination IP"
    assert dns["frames"][2]["focus"]["172.28.0.2"] == "Defender context"


def test_saved_event_log_sorts_times_and_only_replays_linked_redacted_evidence(tmp_path):
    saved = replay_alert(DNS)["raw_payload"].copy()
    for field in ("incident_id", "replay", "source"):
        saved.pop(field, None)
    saved.update(alert_id="ALERT-FORENSIC", timestamp_utc="2026-12-08T09:52:54Z")

    def event(kind, source, time, ref=None, policy="POL-FORENSIC", **fields):
        return {"event_type": kind, "source": source, "ts": time,
                "data": {"alert_ref": ref, "policy_id": policy, **fields}}

    records = [
        {"event_type": "alert", "source": "sensor", "data": saved},
        event("enforcement", "enforcer", "2026-12-08T09:52:55Z", mac_isolation=True, key_material_hex="secret-key"),
        event("policy", "orchestrator", "2026-12-08T09:52:54.900Z", saved["alert_id"]),
        event("health_check", "verifier", "2026-12-08T09:52:57Z", probe_mode="simulated", passed=True),
        event("rollback", "enforcer", "2026-12-08T09:52:56Z"),
        event("policy_validated", "orchestrator", "invalid", saved["alert_id"]),
        event("triage", "orchestrator", "2026-12-08T09:52:54.400Z", saved["alert_id"], policy=None, provider="groq"),
        event("policy", "orchestrator", "2026-12-08T09:52:56Z", "OTHER-ALERT", "POL-UNLINKED"),
    ]
    events_path = tmp_path / "incidents.jsonl"
    events_path.write_text("".join(json.dumps(record) + "\n" for record in records))
    app = create_app()
    app.config["EVENTS"] = events_path
    response = app.test_client().get(f"/api/investigation/live/{saved['alert_id']}")
    assert response.status_code == 200
    playback = response.json["playback"]
    frames = playback["frames"][:7]
    assert [frame["kind"] for frame in frames] == [
        "alert", "triage", "policy", "enforcement", "rollback", "health_check", "policy_validated",
    ]
    assert [frame["elapsed_ms"] for frame in frames] == [0, 400, 900, 1000, 2000, 3000, None]
    assert frames[5]["provenance"] == "Simulated"
    assert "Live recovery remains unverified" in playback["outcome"]
    exported = playback_json(playback)
    assert "secret-key" not in exported and "POL-UNLINKED" not in exported


def test_streamlit_playback_advances_seeks_and_filters():
    app = AppTest.from_string("""
from src.ui.incident_reports import build_report
from src.ui.incident_playback import build_playback
from src.ui.incident_playback_view import render_playback
from src.ui.replay import preview_replay, replay_alert
alert = replay_alert("DNS_SPOOF_MITM")
report = build_report(alert, "replay", ref=None, rules=[], preview=preview_replay(alert), events=[])
render_playback(build_playback(report, []))
""").run()
    assert not app.exception
    assert any("Step 1 of 2" in line.value for line in app.caption)
    button = next(item for item in app.button if item.label == "Next step")
    button.click().run()
    assert any("Step 2 of 2" in line.value for line in app.caption)
    app.slider[0].set_value(1).run()
    assert any("Step 1 of 2" in line.value for line in app.caption)
    app.selectbox[0].select("Dry-run response").run()
    assert not app.exception
    assert any("Step 1 of 1" in line.value for line in app.caption)
    assert next(item for item in app.button if item.label == "Play").disabled

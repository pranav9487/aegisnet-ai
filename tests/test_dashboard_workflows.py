"""Verify the React API through its HTTP entry points."""
import json
from datetime import datetime, timezone

import pytest

pytest.importorskip("flask")

from src.ui.dashboard_api import create_app
from src.workload.ipsec_evidence import Association, Counters, Observation
from src.workload import tunnel_health


@pytest.fixture
def client(tmp_path):
    app = create_app()
    app.config.update(
        TESTING=True, EVENTS=tmp_path / "events.jsonl", REVIEWS=tmp_path / "reviews.db",
        FAILURES=tmp_path / "failures.db",
    )
    return app.test_client()


def test_guided_investigation_review_and_impact(client):
    cases = client.get("/api/correlation?source=guided&window=10").json["cases"]
    assert len(cases) == 1 and len(cases[0]["stages"]) == 2
    assert len(cases[0]["classes"]) == 2
    ref = cases[0]["stages"][-1]["selection"]
    investigation = client.get(f"/api/investigation/fixture/{ref}").json
    assert investigation["rules"] and investigation["preview"]["actions"]
    decision = investigation["decisions"][0]
    review = client.post("/api/reviews", json={"scope": "fixture", "ref": ref, "id": decision["id"],
                         "verdict": "Needs review", "note": "private note"}, headers={"Origin": "http://localhost:5173"})
    assert review.status_code == 200
    assert "private note" not in json.dumps(review.json["evidence"])
    assert not client.get("/api/reviews").json["reviews"]
    assert client.get("/api/reviews?feed=replay").json["reviews"][0]["id"] == decision["id"]
    impact = client.get("/api/impact?mode=isolation&source=172.28.0.1").json
    assert impact["verdict"] == "Blocked"


def test_recovery_remembers_only_rollback_and_matches_exact_case(client):
    assert client.post("/api/recovery-demo", json={"scenario": "Healthy connection"}).json["policy_active"]
    assert client.get("/api/failure-history").json["failures"] == []
    rollback = client.post("/api/recovery-demo", json={"scenario": "High latency"}).json
    assert rollback["post_policy"]["rollback_triggered"] and rollback["follow_up"]["passed"]
    match = client.post("/api/repeat-case", json={"scenario": "High latency"}).json
    assert match["recommendation"] == "MONITOR_ONLY"
    assert match["match"]["failure_id"] == rollback["failure_id"]
    assert client.post("/api/repeat-case", json={"scenario": "Packet loss"}).json["recommendation"] is None


def test_tunnel_requires_origin_confirmation_and_two_incomplete_checks(client, monkeypatch):
    requests = []
    monkeypatch.setattr(tunnel_health.time, "monotonic", lambda: 0)
    incomplete = tunnel_health.Sample("Incomplete", "Missing managed entries")
    healthy = tunnel_health.Sample("Protected", "Verified")
    monkeypatch.setattr(tunnel_health, "check", lambda: incomplete)

    def recover(mode):
        requests.append(mode)
        return tunnel_health.Recovery(mode, datetime.now(timezone.utc), 100, "Restored", healthy)

    monkeypatch.setattr(tunnel_health, "recover", recover)
    assert client.post("/api/tunnel", json={"action": "repair", "confirm": True}).status_code == 409
    assert client.post("/api/tunnel", json={"action": "check"},
                       headers={"Origin": "http://example.invalid"}).status_code == 403
    token = client.post("/api/tunnel", json={"action": "check"}).json["token"]
    assert client.post("/api/tunnel", json={"action": "repair", "token": token}).status_code == 409
    assert client.post("/api/tunnel", json={"action": "arm", "token": token, "confirm": True}).json["armed"]
    ttl_clock = tunnel_health.time
    monkeypatch.setattr(ttl_clock, "monotonic", lambda: 11)
    first = client.post("/api/tunnel", json={"action": "poll", "token": token}).json
    assert first["confirming"] and requests == []
    monkeypatch.setattr(ttl_clock, "monotonic", lambda: 21)
    second = client.post("/api/tunnel", json={"action": "poll", "token": token}).json
    assert second["status"] == "Protected" and not second["armed"]
    assert requests == ["automatic"]


def test_ipsec_projection_reports_stable_deltas(client, monkeypatch):
    from src.workload import ipsec_evidence

    pair = [
        Association("172.28.0.10", "172.28.0.20", 1, 1, "transport", ""),
        Association("172.28.0.20", "172.28.0.10", 2, 2, "transport", ""),
    ]
    observation = Observation(200, 1.7, datetime.now(timezone.utc),
                              dict.fromkeys(pair, Counters(100, 3)),
                              dict.fromkeys(pair, Counters(224, 5)))
    monkeypatch.setattr(ipsec_evidence, "collect_evidence", lambda: observation)
    response = client.post("/api/ipsec-evidence", json={}).json
    assert response["http_status"] == 200 and response["advancing"] == 2
    assert response["rows"][0]["delta"] == {"bytes": 124, "packets": 2}

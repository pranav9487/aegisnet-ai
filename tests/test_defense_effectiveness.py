from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.workload import defense_effectiveness as verification
from src.workload import ipsec_evidence


@pytest.mark.parametrize(
    ("filtered_test", "hits", "protected_ok", "esp_ok", "verified"),
    [
        (verification.Probe(0, 28), 1, True, True, True),
        (verification.Probe(0, 28), 0, True, True, False),
        (verification.Probe(503, 0), 1, True, True, False),
        (None, 0, False, True, False),
        (verification.Probe(0, 28), 1, True, False, False),
    ],
)
def test_measure_requires_block_evidence_and_protected_service(
    monkeypatch, filtered_test, hits, protected_ok, esp_ok, verified,
):
    lab = Mock()
    ok = verification.Probe(200, 0)
    protected = ok if protected_ok else verification.Probe(0, 28)
    replies = [ok, ok, protected, *([filtered_test] if protected_ok else []), ok, ok]
    request = Mock(side_effect=replies)
    counts = Mock(side_effect=[0, hits])
    esp = Mock(side_effect=[ipsec_evidence.Counters(5, 200), ipsec_evidence.Counters(5, 300) if esp_ok else None])
    monkeypatch.setattr(verification, "probe", request)
    monkeypatch.setattr(verification, "drop_packets", counts)
    monkeypatch.setattr(verification, "esp_increase", esp)

    result = verification.measure(lab)

    assert result["verified"] is verified
    assert result["stages"][-1]["test_client"] == "HTTP 200"
    assert request.call_count == len(replies)
    assert [call.args[1][3] for call in lab.execute.call_args_list] == ["-I", "-D"]


def test_probe_failure_removes_temporary_rule(monkeypatch):
    lab = Mock()
    ok = verification.Probe(200, 0)
    monkeypatch.setattr(verification, "probe", Mock(side_effect=[ok, ok, verification.BenchmarkError("probe failed")]))
    monkeypatch.setattr(verification, "drop_packets", lambda _: 0)

    with pytest.raises(verification.BenchmarkError, match="probe failed"):
        verification.measure(lab)

    assert lab.execute.call_args.args[1] == ["iptables", "-w", "1", "-D", "INPUT", *verification.RULE]


def test_dashboard_action_and_streamlit_render(monkeypatch):
    result = {
        "verified": True,
        "stages": [{"phase": "Filter active", "protected_client": "HTTP 200", "test_client": "Timed out"}],
        "drop_packets": 1,
        "esp": {"client_to_server": {"packets": 5, "bytes": 200}, "server_to_client": {"packets": 5, "bytes": 300}},
    }
    run = Mock(return_value=result)
    monkeypatch.setattr(verification, "run_verification", run)
    client = create_app().test_client()
    assert client.post("/api/defense-effectiveness", json={}, headers={"Origin": "https://example.com"}).status_code == 403
    run.assert_not_called()
    response = client.post("/api/defense-effectiveness", json={})
    assert response.status_code == 200
    assert response.json == result

    dashboard = AppTest.from_string("""
from src.ui.defense_effectiveness_view import render_defense_effectiveness
render_defense_effectiveness()
""").run()
    dashboard.button[0].click().run()
    assert dashboard.success[0].value == "Defense effectiveness verified"
    assert dashboard.dataframe[0].value.iloc[0]["Test client"] == "Timed out"
    dashboard.run()
    assert run.call_count == 2

"""Verify failover, safe diagnostics, and the dashboard status views."""
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.agents import orchestrator, providers
from src.ui.dashboard_api import create_app
from src.ui.replay import replay_alert

DNS = "DNS_SPOOF_MITM"


@pytest.fixture
def metrics(monkeypatch):
    value = providers.ProviderMetrics()
    monkeypatch.setattr(providers, "metrics", value)
    monkeypatch.setattr("src.ui.dashboard_workflows.provider_metrics", value)
    monkeypatch.setattr("src.ui.provider_status_view.metrics", value)
    return value


class RateLimited(Exception):
    status_code = 429


@pytest.mark.parametrize(("primary", "status"), [
    (Mock(side_effect=RateLimited("secret details")), "Rate limited"),
    (Mock(side_effect=TimeoutError("secret details")), "Timed out"),
    (Mock(return_value=providers.Reply("invalid json", 20)), "Invalid response"),
    (Mock(return_value='{"attack_class":"unknown"}'), "Invalid response"),
    (Mock(return_value='["not an object"]'), "Invalid response"),
    (Mock(side_effect=providers.MissingCredential), "Not configured"),
])
def test_triage_routes_to_gemini(monkeypatch, metrics, primary, status):
    monkeypatch.setattr(orchestrator, "_call_groq", primary)
    monkeypatch.setattr(orchestrator, "_call_gemini", Mock(return_value=providers.Reply(
        '{"attack_class":"DNS_SPOOF_MITM","confidence":0.9}', 25,
    )))
    monkeypatch.setattr("src.events.emit_event", Mock())
    state = orchestrator.node_threat_triage({"telemetry": replay_alert(DNS)["raw_payload"]})

    assert state["provider_used"] == "gemini"
    assert state["triage_diagnostic"]["attack_class"] == DNS
    data = metrics.snapshot()
    assert data["gemini_failovers"] == 1 and data["last_selected"] == "gemini"
    assert data["providers"][0]["last_attempt"]["status"] == status
    assert data["providers"][1]["tokens"] == 25
    assert "secret details" not in str(data)


def test_invalid_comparison_evidence_fails_over_and_status_is_visible(monkeypatch, metrics):
    monkeypatch.setattr("src.ui.decision_comparison._shortlist", lambda *_: (0, []))
    monkeypatch.setattr(orchestrator, "_call_groq", Mock(return_value=
        '{"attack_class":"DNS_SPOOF_MITM","confidence":0.8,"signals":["private model text"]}'))
    gemini = Mock(return_value='{"attack_class":"DNS_SPOOF_MITM","confidence":0.8,"signals":["dns_answer_mismatch"]}')
    monkeypatch.setattr(orchestrator, "_call_gemini", gemini)
    client = create_app().test_client()
    assert client.get("/api/provider-status").json["routes"] == 0
    gemini.assert_not_called()

    response = client.post(f"/api/decision-comparison/fixture/{DNS}", json={"run_llm": True})
    assert response.json["methods"][0]["source"] == "On-demand triage · Gemini"
    assert "private model text" not in response.get_data(as_text=True)
    payload = client.get("/api/provider-status").json
    assert payload["providers"][0]["invalid"] == 1
    assert payload["providers"][0]["responses"] == 1
    assert "private model text" not in str(payload)

    app = AppTest.from_string("""
from src.ui.provider_status_view import render_provider_status
render_provider_status()
""").run()
    assert not app.exception
    assert app.dataframe[0].value["Last attempt"].tolist() == ["Invalid response", "Accepted"]
    assert [item.value for item in app.metric] == ["1", "1", "0"]


def test_exhausted_providers_leave_deterministic_triage_available(monkeypatch, metrics):
    monkeypatch.setattr(orchestrator, "_call_groq", Mock(side_effect=RateLimited))
    monkeypatch.setattr(orchestrator, "_call_gemini", Mock(return_value=""))
    monkeypatch.setattr("src.events.emit_event", Mock())

    state = orchestrator.node_threat_triage({"telemetry": replay_alert(DNS)["raw_payload"]})

    assert state["provider_used"] == "deterministic_fallback"
    assert state["triage_diagnostic"]["attack_class"] == DNS
    assert metrics.snapshot()["exhausted"] == 1


def test_gemini_adapter_uses_new_sdk_and_reports_usage(monkeypatch):
    from google import genai

    monkeypatch.setenv("GEMINI_API_KEY", "test-credential")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    make_client = Mock()
    client = make_client.return_value
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.models.generate_content.return_value = Mock(text="{}", usage_metadata=Mock(total_token_count=21))
    monkeypatch.setattr(genai, "Client", make_client)

    assert providers.call_gemini("observation", "instruction") == providers.Reply("{}", 21)
    assert make_client.call_args.kwargs["http_options"].timeout == providers.TIMEOUT_SECONDS * 1000
    args = client.models.generate_content.call_args.kwargs
    assert args["model"] == "test-model"
    assert args["config"].system_instruction == "instruction"
    assert args["config"].response_mime_type == "application/json"

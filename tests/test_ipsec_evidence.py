import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.workload import ipsec_evidence as evidence

DASHBOARD = Path(__file__).resolve().parents[1] / "src/ui/dashboard.py"


def esp(source, destination, spi, byte_count, packet_count, *, installed="2026-01-01 12:00:00"):
    return (
        f"src {source} dst {destination}\n"
        f"\tproto esp spi {spi} reqid 0(0x00000000) mode transport\n"
        "\taead rfc4106(gcm(aes)) <<Keys hidden>> 128\n"
        "\tlifetime current:\n"
        f"\t  {byte_count}(bytes), {packet_count}(packets)\n"
        f"\t  add {installed} use -\n"
    )


def test_parser_filters_nonlab_associations_and_keeps_only_counter_fields():
    raw = esp(evidence.CLIENT_IP, evidence.SERVER_IP, "0x00001001(4097)", 256, 8)
    raw += esp(evidence.SERVER_IP, "172.28.0.66", "0x00001003", 1024, 48)
    parsed = evidence.parse_esp_counters(raw)
    association, = parsed
    assert (association.source, association.destination, association.spi, association.mode) == (
        evidence.CLIENT_IP, evidence.SERVER_IP, 4097, "transport",
    )
    assert parsed[association] == evidence.Counters(256, 8)
    assert "aead" not in repr(parsed)
    assert "Keys hidden" not in repr(parsed)
    with pytest.raises(evidence.EvidenceError, match="lifetime counters were unavailable"):
        evidence.parse_esp_counters(raw.split("\tlifetime current:")[0])


def test_collector_uses_read_only_snapshots_and_one_direct_request(monkeypatch):
    source, destination = evidence.CLIENT_IP, evidence.SERVER_IP
    before = esp(source, destination, "0x00001001(4097)", 10, 1)
    after = esp(source, destination, "0x00001001(4097)", 110, 4)
    execute = Mock(side_effect=[before, f"200 {source} {destination} 0.001500", after])
    monkeypatch.setattr(evidence, "_docker_exec", execute)

    result = evidence.collect_evidence()

    assert result.http_status == 200 and result.latency_ms == pytest.approx(1.5)
    assert [call.args[0] for call in execute.call_args_list] == ["target-server", "victim-client", "target-server"]
    for call in (execute.call_args_list[0], execute.call_args_list[2]):
        assert call.args[1][-5:] == ["state", "list", "proto", "esp", "nokeys"]
    request = execute.call_args_list[1].args[1]
    assert request[request.index("--interface") + 1] == source
    assert request[-1] == evidence.REQUEST_URL
    association, = result.before
    assert result.after[association].increase_from(result.before[association]) == evidence.Counters(100, 3)


def test_dashboard_distinguishes_counter_growth_reset_absence_and_check_error(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("AEGIS_FAILURE_HISTORY_FILE", str(tmp_path / "failures.db"))
    monkeypatch.setenv("AEGIS_SERA_ABLATION_FILE", str(tmp_path / "ablation.json"))
    source, destination = evidence.CLIENT_IP, evidence.SERVER_IP
    before = esp(source, destination, "0x00001001(4097)", 100, 5)
    before += esp(destination, source, "0x00001002(4098)", 100, 5)
    after = esp(source, destination, "0x00001001(4097)", 210, 8)
    after += esp(destination, source, "0x00001002(4098)", 250, 9)
    reset = esp(source, destination, "0x00001001(4097)", 1, 1)
    response = f"200 {source} {destination} 0.001500"
    execute = Mock(side_effect=[
        before, response, after,
        before, response, reset,
        "", response, "",
        evidence.EvidenceError("Docker unavailable"),
    ])
    monkeypatch.setattr(evidence, "_docker_exec", execute)
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=AssertionError("No Docker in unit tests")))
    app = AppTest.from_file(str(DASHBOARD)).run()

    def check():
        app.button(key="check_ipsec_evidence").click().run()
        assert not app.exception

    def counter_table():
        return next(frame.value.set_index("Direction") for frame in app.dataframe if "SPI" in frame.value)

    check()
    assert any("HTTP 200" in item.value for item in app.success)
    table = counter_table()
    assert table.loc["Client → Server", "Packets Δ"] == 3
    assert table.loc["Server → Client", "Bytes Δ"] == 150
    assert any("increased in both directions" in item.value for item in app.info)

    check()
    table = counter_table()
    assert table["Packets Δ"].isna().all()
    assert table.loc["Client → Server", "Association"] == "Counters reset"
    assert table.loc["Server → Client", "Association"] == "Removed"

    check()
    assert any("HTTP 200" in item.value for item in app.success)
    assert any("No ESP security associations" in item.value for item in app.info)
    assert all("SPI" not in frame.value for frame in app.dataframe)

    check()
    assert any("Docker unavailable" in item.value for item in app.error)
    assert not any("HTTP 200" in item.value for item in app.success)

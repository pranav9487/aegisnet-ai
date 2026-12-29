"""Check tunnel recovery requires measured ESP traffic and that both UIs read it."""
from unittest.mock import MagicMock

import pytest
from streamlit.testing.v1 import AppTest

from src.ui.dashboard_api import create_app
from src.workload import ipsec_evidence as evidence, tunnel_recovery_benchmark as benchmark, viva_ipsec as viva


def test_restart_samples_failed_probes_and_targets_only_server(monkeypatch):
    lab = MagicMock()
    lab.request.return_value = None
    future = MagicMock()
    executor = MagicMock()
    submit = executor.__enter__.return_value.submit
    submit.return_value = future

    def result(**_):
        if lab.request.call_count < 2:
            raise TimeoutError
        return submit.call_args.args[0]()

    future.result.side_effect = result
    monkeypatch.setattr(benchmark, "ThreadPoolExecutor", lambda **_: executor)
    moments = iter((10, 10.2, 10.7, 11))
    monkeypatch.setattr(benchmark, "perf_counter", lambda: next(moments))

    assert benchmark._restart_and_sample(lab) == (10, 11, 10.2, 2)
    lab.lifecycle.assert_called_once_with(["restart", "--timeout", "1", viva.SERVER], timeout=45)
    assert lab.request.call_count == 2


@pytest.mark.parametrize("post_restart_esp", [True, False])
def test_http_200_alone_does_not_confirm_recovery(monkeypatch, post_restart_esp):
    lab = MagicMock()
    lab.request.return_value = 0.1

    def state(*, growth=False, both=True):
        return {
            evidence.Association(flow.source, flow.destination, flow.spi, viva.REQID, "transport", "start"):
            evidence.Counters(50, 2) if growth and (index == 0 or both) else evidence.Counters(0, 0)
            for index, flow in enumerate(benchmark.FLOWS)
        }

    lab.counters.side_effect = [
        state(), state(growth=True),
        *([state(), state(growth=True, both=post_restart_esp)] * benchmark.VERIFY_ATTEMPTS),
    ]
    monkeypatch.setattr(benchmark, "_restart_and_sample", lambda _: (10, 11, 10.5, 2))
    restore = MagicMock(return_value=True)
    monkeypatch.setattr(benchmark, "_restore_managed_ipsec", restore)
    monkeypatch.setattr(benchmark, "perf_counter", lambda: 12)
    monkeypatch.setattr(benchmark, "sleep", lambda _: None)

    trial = benchmark.measure_trial(lab)

    assert trial["restart_ms"] == 1000 and trial["failed_probes"] == 2 and trial["reapplied"]
    restore.assert_called_once_with(lab)
    if post_restart_esp:
        assert trial["downtime_ms"] == 1500
        assert trial["recovery_ms"] == 1000 and trial["restart_to_verified_ms"] == 2000
        assert trial["esp"] == {name: {"packets": 2, "bytes": 50} for name in benchmark.DIRECTIONS}
    else:
        assert all(trial[key] is None for key in ("esp", "downtime_ms", "recovery_ms", "restart_to_verified_ms"))


def test_restore_reapplies_only_when_managed_entries_are_missing(monkeypatch):
    lab = MagicMock()
    flows = frozenset(benchmark.FLOWS)
    full = viva.PeerEntries(flows, flows)
    empty = viva.PeerEntries(frozenset(), frozenset())
    inspect = MagicMock(side_effect=[full, full, full, empty])
    monkeypatch.setattr(viva, "_inspect_peer", inspect)

    assert benchmark._restore_managed_ipsec(lab) is False
    lab.enable.assert_not_called()
    lab._apply.assert_not_called()
    assert benchmark._restore_managed_ipsec(lab) is True
    lab.enable.assert_called_once_with()
    assert len(lab._apply.call_args_list) == 2
    assert all(not call.args[0][viva.SERVER] for call in lab._apply.call_args_list)


def test_downtime_omits_unsampled_and_unconfirmed_trials(tmp_path):
    esp = {name: {"packets": 5, "bytes": 250} for name in benchmark.DIRECTIONS}
    verified = {"restart_ms": 1000, "recovery_ms": 500, "restart_to_verified_ms": 1500,
                "downtime_ms": 1000, "failed_probes": 1, "reapplied": True, "esp": esp}
    no_failed_probe = {**verified, "downtime_ms": None, "failed_probes": 0}
    unconfirmed = {**verified, "recovery_ms": None, "restart_to_verified_ms": None, "downtime_ms": None, "esp": None}
    report = {"schema_version": 1, "completed_at": "2026-12-29T12:00:00Z",
              "peer": viva.SERVER, "requested_trials": 5, "trials": [verified, no_failed_probe, unconfirmed]}
    path = tmp_path / "tunnel-recovery.json"
    app = create_app()
    app.config["TUNNEL_RECOVERY_BENCHMARK"] = path
    client = app.test_client()
    assert client.get("/api/analytics?source=tunnel-recovery").json["tables"] == []
    benchmark.write_report(path, report)
    response = client.get("/api/analytics?source=tunnel-recovery")
    assert response.status_code == 200
    data = response.json
    assert data["metrics"][0]["basis"] == "2/3 attempted trials recovered"
    assert data["tables"][0]["rows"][1] == ["Observed downtime", 1, 1000, 1000, 1000]
    assert data["tables"][1]["rows"][2][1] == "Unconfirmed"
    assert data["tables"][1]["rows"][0][-2:] == ["+5 packets, +250 bytes"] * 2

    st = AppTest.from_string(f"""
from pathlib import Path
from src.ui.analytics_view import render_analytics
p = Path({str(path)!r})
render_analytics(events=p, detectors=p, ablation=p, workflows=p, failures=p, class_labels={{}}, tunnel_recovery=p)
""").run()
    st.radio[0].set_value("Tunnel recovery benchmark").run()
    assert not st.exception
    assert st.dataframe[0].value["Timed samples"].tolist() == [3, 1, 2, 2]

    original = path.read_bytes()
    unconfirmed["downtime_ms"] = 1000
    with pytest.raises(ValueError, match="Unconfirmed recovery"):
        benchmark.write_report(path, report)
    assert path.read_bytes() == original

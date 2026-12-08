import json
import random

import pytest

from src.sensor.observation_replay import SCENARIOS, replay
from src.ui.event_normalizer import (
    METRICS, UnknownDetectionEngineError, normalize_alert, observation_node, tail_and_normalize,
)


@pytest.mark.parametrize("attack", SCENARIOS)
def test_real_sensor_evidence(attack):
    engine, _ = SCENARIOS[attack]
    raw = next(x for x in replay(engine, True, random.Random(42)) if x["detection_engine"] == engine)
    alert = normalize_alert(raw)
    assert alert["raw_payload"] is raw
    assert alert["attack_class"] == attack
    assert alert["timestamp"] > 0
    assert alert["mitre_technique"].startswith("T")
    assert alert["metric_name"] == METRICS[attack][2]
    assert alert["metric_value"] > 0
    if attack in {"UDP_FLOOD", "MAC_FLOOD_CAM_OVERFLOW"}:
        assert alert["src_mac"] is None and alert["src_ip"] is None
        nodes = [{"id": "sensor", "role": "DEFENDER"}, {"id": "host", "role": "UNTRUSTED"}]
        assert observation_node(nodes, alert) == "sensor"


def test_unknown_engine_raises():
    with pytest.raises(UnknownDetectionEngineError):
        normalize_alert({"detection_engine": "NEW_ENGINE"})


def test_incremental_tail(tmp_path, caplog):
    path = tmp_path / "events.jsonl"
    data = json.dumps({"event_type": "alert", "data": {"detection_engine": "DHCP_INVARIANT"}}).encode()
    path.write_bytes(b'{"event_type":"triage"}\n' + data + b"\n" + data[:8])
    alerts, pos = tail_and_normalize(path, 0)
    assert len(alerts) == 1
    assert tail_and_normalize(path, pos) == ([], pos)
    with path.open("ab") as stream:
        stream.write(data[8:] + b'\n{"detection_engine":"NEW_ENGINE"}\n')
    alerts, pos = tail_and_normalize(path, pos)
    assert len(alerts) == 1
    assert "Unknown detection engine" in caplog.text
    path.write_bytes(b'{"detection_engine":"ARP_INVARIANT"}\n')
    assert tail_and_normalize(path, pos)[0][0]["attack_class"] == "ARP_POISON_MITM"

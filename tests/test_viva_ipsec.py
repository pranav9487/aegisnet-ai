import subprocess
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from src.workload import ipsec_evidence as evidence, viva_ipsec as viva


def test_overlapping_unmanaged_policy_is_preserved(monkeypatch):
    existing = (
        "src 172.28.0.0/24 dst 172.28.0.20/32 proto tcp dport 8080 \n"
        "\tdir out priority 100 ptype main \n"
        "\ttmpl src 172.28.0.10 dst 172.28.0.20\n"
        "\t\tproto esp spi 0x00001234 reqid 0 mode transport\n"
    )
    docker = Mock(side_effect=["", existing])
    monkeypatch.setattr(evidence, "_docker_exec", docker)

    with pytest.raises(evidence.EvidenceError, match="overlapping XFRM policy"):
        viva._prepare_and_verify()

    assert docker.call_count == 2
    assert all("stdin" not in call.kwargs for call in docker.call_args_list)


def test_unrelated_policy_and_owned_policy_are_distinguished(monkeypatch):
    flow = viva.FLOWS[0]
    owned = (
        f"{flow.selector('/32')} \n"
        f"\tdir out priority {viva.PRIORITY} ptype main \n"
        f"\ttmpl {flow.endpoints()}\n"
        f"\t\t{flow.esp()} reqid {viva.REQID} mode transport\n"
    )
    unrelated = (
        "src 172.28.0.10/32 dst 172.28.0.20/32 proto udp dport 9000 \n"
        "\tdir out priority 50 ptype main\n"
        "\ttmpl src 172.28.0.10 dst 172.28.0.20\n"
        "\t\tproto esp spi 0x00001234 reqid 0 mode transport\n"
    )
    monkeypatch.setattr(evidence, "_docker_exec", Mock(side_effect=["", unrelated + owned]))
    snapshot = viva._inspect_peer(viva.CLIENT)
    assert snapshot.policies == frozenset({flow})


def test_existing_viva_configuration_is_verified_without_replacing_it(monkeypatch):
    complete = viva.PeerEntries(viva.ALL_FLOWS, viva.ALL_FLOWS)
    inspect = Mock(return_value=complete)
    install = Mock()
    remove = Mock()
    verification = Mock()
    monkeypatch.setattr(viva, "_inspect_peer", inspect)
    monkeypatch.setattr(viva, "_install", install)
    monkeypatch.setattr(viva, "_remove_entries", remove)
    monkeypatch.setattr(viva, "_verify", Mock(return_value=verification))

    assert viva._prepare_and_verify() == (False, verification)
    install.assert_not_called()
    remove.assert_not_called()


def test_one_recreated_peer_reapplies_then_cleans_up_if_verification_fails(monkeypatch):
    empty = viva.PeerEntries(frozenset(), frozenset())
    complete = viva.PeerEntries(viva.ALL_FLOWS, viva.ALL_FLOWS)
    broken = viva.PeerEntries(frozenset({viva.FLOWS[0]}), frozenset())
    inspect = Mock(side_effect=[empty, complete, complete, complete, broken, complete])
    remove = Mock()
    install = Mock()
    verify = Mock(side_effect=evidence.EvidenceError("Counters did not increase"))
    monkeypatch.setattr(viva, "_inspect_peer", inspect)
    monkeypatch.setattr(viva, "_remove_entries", remove)
    monkeypatch.setattr(viva, "_install", install)
    monkeypatch.setattr(viva, "_verify", verify)

    with pytest.raises(evidence.EvidenceError, match="Removed the managed viva entries"):
        viva._prepare_and_verify()

    install.assert_called_once()
    assert remove.call_args_list[0].args[0] == {viva.CLIENT: empty, viva.SERVER: complete}
    assert remove.call_args_list[1].args[0] == {viva.CLIENT: broken, viva.SERVER: complete}


def test_verification_requires_counter_growth_in_both_directions(monkeypatch):
    client, server = [
        evidence.Association(flow.source, flow.destination, flow.spi, viva.REQID, "transport", "-")
        for flow in viva.FLOWS
    ]
    before = {client: evidence.Counters(100, 5), server: evidence.Counters(100, 5)}
    after = {client: evidence.Counters(200, 10), server: evidence.Counters(100, 5)}
    observation = evidence.Observation(200, 1.0, datetime.now(timezone.utc), before, after)
    monkeypatch.setattr(evidence, "collect_evidence", Mock(return_value=observation))
    with pytest.raises(evidence.EvidenceError, match="ESP counters did not rise"):
        viva._verify()


def test_xfrm_batch_input_is_not_exposed_in_arguments_or_the_issue_message(monkeypatch):
    placeholder = "private-batch-input"
    def reject(args, **kwargs):
        raise subprocess.CalledProcessError(1, args, stderr=kwargs["input"])

    docker = Mock(side_effect=reject)
    monkeypatch.setattr(evidence.subprocess, "run", docker)
    with pytest.raises(evidence.EvidenceError) as error:
        viva._batch(viva.CLIENT, [placeholder], force=False)
    assert placeholder not in str(error.value)
    assert placeholder not in docker.call_args.args[0]
    assert docker.call_args.kwargs["input"] == placeholder + "\n"

"""Unit tests for the lab's baseline DNS service."""

import dns.flags
import dns.message
import dns.rcode
import pytest

from src.workload.server_app import build_dns_response


def test_internal_hostname_resolves_to_target_server() -> None:
    query = dns.message.make_query("Internal.AegisNet.Local.", "A")
    payload = build_dns_response(query.to_wire())

    assert payload is not None
    response = dns.message.from_wire(payload)
    assert query.is_response(response)
    assert response.rcode() == dns.rcode.NOERROR
    assert response.flags & dns.flags.AA
    assert not response.flags & dns.flags.RA
    answer, = response.answer
    assert answer.name == query.question[0].name
    record, = answer
    assert record.address == "172.28.0.20"


@pytest.mark.parametrize(
    ("name", "record_type", "expected_rcode"),
    [
        ("unknown.aegisnet.local.", "A", dns.rcode.REFUSED),
        ("internal.aegisnet.local.", "AAAA", dns.rcode.NOERROR),
    ],
)
def test_dns_returns_no_address_for_other_queries(
    name: str, record_type: str, expected_rcode: dns.rcode.Rcode
) -> None:
    query = dns.message.make_query(name, record_type)
    payload = build_dns_response(query.to_wire())

    assert payload is not None
    response = dns.message.from_wire(payload)
    assert response.rcode() == expected_rcode
    assert not response.answer


def test_dns_ignores_invalid_datagrams_and_responses() -> None:
    query = dns.message.make_query("internal.aegisnet.local.", "A")
    assert build_dns_response(b"invalid") is None
    assert build_dns_response(dns.message.make_response(query).to_wire()) is None

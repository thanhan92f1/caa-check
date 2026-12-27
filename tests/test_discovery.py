from __future__ import annotations

import pytest

from caa_check.discovery import discover, parse_target
from caa_check.resolver import DNSLookupError, StaticResolver, normalize_name
from tests.helpers import rrset


def test_parse_target() -> None:
    assert parse_target("WWW.Example.COM.").name == "www.example.com"
    wild = parse_target("*.example.com")
    assert wild.name == "example.com"
    assert wild.wildcard
    assert wild.display == "*.example.com"
    assert parse_target("example.com", wildcard=True).display == "*.example.com"


@pytest.mark.parametrize("name", ["", ".", "a.*.example.com", "**.example.com", "a..b"])
def test_parse_target_rejects(name: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        parse_target(name)


def test_normalize_idn_and_limits() -> None:
    assert normalize_name("b\u00fccher.example") == "xn--bcher-kva.example"
    with pytest.raises(ValueError, match="63"):
        normalize_name("a" * 64 + ".example")
    with pytest.raises(ValueError, match="253"):
        normalize_name(".".join(["a" * 60] * 5))


def test_record_at_the_name_itself() -> None:
    resolver = StaticResolver(caa={"www.example.com": rrset('0 issue "pki.goog"')})
    found = discover(parse_target("www.example.com"), resolver)
    assert found.relevant is not None
    assert found.relevant.qname == "www.example.com"
    assert not found.inherited
    assert resolver.queries == ["www.example.com"]


def test_climbs_to_the_first_non_empty_ancestor() -> None:
    resolver = StaticResolver(
        caa={
            "example.com": rrset('0 issue "letsencrypt.org"'),
            "com": rrset('0 issue "ca.example"'),
        },
        names=["a.b.example.com"],
    )
    found = discover(parse_target("a.b.example.com"), resolver)
    assert resolver.queries == ["a.b.example.com", "b.example.com", "example.com"]
    assert found.relevant is not None
    assert found.relevant.qname == "example.com"
    assert found.inherited
    assert [s.rcode for s in found.steps] == ["NOERROR", "NOERROR", "NOERROR"]
    assert found.records == tuple(rrset('0 issue "letsencrypt.org"'))


def test_nxdomain_names_still_climb() -> None:
    resolver = StaticResolver(caa={"example.com": rrset('0 issue ";"')})
    found = discover(parse_target("nope.example.com"), resolver)
    assert [s.rcode for s in found.steps] == ["NXDOMAIN", "NOERROR"]
    assert found.relevant is not None


def test_no_records_anywhere_queries_up_to_tld_not_root() -> None:
    resolver = StaticResolver()
    found = discover(parse_target("www.example.com"), resolver)
    assert resolver.queries == ["www.example.com", "example.com", "com"]
    assert found.relevant is None
    assert found.records == ()


def test_cname_target_records_are_used() -> None:
    resolver = StaticResolver(
        caa={
            "cdn.example.net": rrset('0 issue "pki.goog"'),
            "example.com": rrset('0 issue "letsencrypt.org"'),
        },
        cnames={"www.example.com": "cdn.example.net"},
    )
    found = discover(parse_target("www.example.com"), resolver)
    assert found.relevant is not None
    assert found.relevant.qname == "www.example.com"
    assert found.relevant.owner == "cdn.example.net"
    assert found.relevant.cname_chain == ("cdn.example.net",)
    assert found.records == tuple(rrset('0 issue "pki.goog"'))


def test_rfc8659_does_not_climb_above_the_cname_target() -> None:
    # RFC 6844 would have looked at example.net (the target's parent) next;
    # RFC 8659 continues with example.com (the parent of the original name).
    resolver = StaticResolver(
        caa={
            "example.net": rrset('0 issue "ca.example"'),
            "example.com": rrset('0 issue "letsencrypt.org"'),
        },
        cnames={"www.example.com": "cdn.example.net"},
        names=["cdn.example.net"],
    )
    found = discover(parse_target("www.example.com"), resolver)
    assert resolver.queries == ["www.example.com", "example.com"]
    assert found.steps[0].cname_chain == ("cdn.example.net",)
    assert found.relevant is not None
    assert found.relevant.qname == "example.com"
    assert found.records == tuple(rrset('0 issue "letsencrypt.org"'))


def test_cname_chain_is_followed() -> None:
    resolver = StaticResolver(
        caa={"c.example.org": rrset('0 issue "pki.goog"')},
        cnames={"a.example.com": "b.example.net", "b.example.net": "c.example.org"},
    )
    answer = resolver.query_caa("a.example.com")
    assert answer.cname_chain == ("b.example.net", "c.example.org")
    assert answer.records


def test_cname_loop_is_a_lookup_error() -> None:
    loop = {"a.example.com": "b.example.com", "b.example.com": "a.example.com"}
    resolver = StaticResolver(cnames=loop)
    found = discover(parse_target("a.example.com"), resolver)
    assert found.error is not None
    assert "loop" in found.error
    assert not found.authenticated


def test_lookup_failure_stops_the_climb() -> None:
    resolver = StaticResolver(
        caa={"example.com": rrset('0 issue "letsencrypt.org"')},
        failures={"www.example.com": "SERVFAIL"},
    )
    found = discover(parse_target("www.example.com"), resolver)
    assert found.error is not None
    assert "SERVFAIL" in found.error
    assert found.relevant is None
    with pytest.raises(DNSLookupError):
        resolver.query_caa("www.example.com")


def test_authenticated_requires_every_step() -> None:
    resolver = StaticResolver(caa={"example.com": rrset('0 issue ";"')}, authenticated=True)
    assert discover(parse_target("www.example.com"), resolver).authenticated
    unsigned = StaticResolver(caa={"example.com": rrset('0 issue ";"')})
    assert not discover(parse_target("www.example.com"), unsigned).authenticated

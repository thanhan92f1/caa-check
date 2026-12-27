from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.resolver
import pytest

from caa_check.records import CAARecord
from caa_check.resolver import DNSLookupError, DnsPythonResolver, answer_from_response

HEADER = "id 1234\nopcode QUERY\nrcode {rcode}\nflags QR RD RA{ad}\n"


def message(
    answer: str, rcode: str = "NOERROR", ad: bool = False, qname: str = "www.example.com."
) -> Any:
    text = (
        HEADER.format(rcode=rcode, ad=" AD" if ad else "")
        + f";QUESTION\n{qname} IN CAA\n;ANSWER\n{answer}\n;AUTHORITY\n;ADDITIONAL\n"
    )
    return dns.message.from_text(text)


def test_plain_answer() -> None:
    msg = message(
        'www.example.com. 300 IN CAA 0 issue "letsencrypt.org"\n'
        'www.example.com. 300 IN CAA 128 iodef "mailto:security@example.com"',
        ad=True,
    )
    answer = answer_from_response("www.example.com", msg)
    assert answer.records == (
        CAARecord(0, "issue", "letsencrypt.org"),
        CAARecord(128, "iodef", "mailto:security@example.com"),
    )
    assert answer.authenticated
    assert answer.rcode == "NOERROR"
    assert answer.cname_chain == ()


def test_cname_chain_in_answer() -> None:
    msg = message(
        "www.example.com. 300 IN CNAME a.example.net.\n"
        "a.example.net. 300 IN CNAME b.example.org.\n"
        'b.example.org. 300 IN CAA 0 issue "pki.goog"\n'
        'unrelated.example. 300 IN CAA 0 issue "ca.example"'
    )
    answer = answer_from_response("WWW.example.com.", msg)
    assert answer.cname_chain == ("a.example.net", "b.example.org")
    assert answer.owner == "b.example.org"
    assert answer.records == (CAARecord(0, "issue", "pki.goog"),)
    assert not answer.authenticated


def test_nodata_answer() -> None:
    answer = answer_from_response("www.example.com", message(""))
    assert answer.records == ()
    assert answer.rcode == "NOERROR"


def test_no_response() -> None:
    answer = answer_from_response("www.example.com", None, "NXDOMAIN")
    assert answer.rcode == "NXDOMAIN"
    assert answer.records == ()


def make_resolver(monkeypatch: pytest.MonkeyPatch, behaviour: Any) -> DnsPythonResolver:
    resolver = DnsPythonResolver(nameservers=["192.0.2.53"], timeout=1.0)
    monkeypatch.setattr(resolver._res, "resolve", behaviour)
    return resolver


def test_resolver_configuration() -> None:
    resolver = DnsPythonResolver(nameservers=["192.0.2.53", "2001:db8::53"], timeout=2.0)
    assert resolver._res.flags is not None
    assert resolver._res.flags & dns.flags.AD
    assert resolver._res.ednsflags & dns.flags.DO
    assert resolver._res.lifetime == 2.0
    plain = DnsPythonResolver(nameservers=["192.0.2.53"], request_dnssec=False)
    assert not (plain._res.flags or 0) & dns.flags.AD


def test_query_success(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, ...]] = []

    def resolve(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        assert kwargs == {"raise_on_no_answer": False, "search": False}
        return SimpleNamespace(response=message('www.example.com. 1 IN CAA 0 issue ";"', ad=True))

    answer = make_resolver(monkeypatch, resolve).query_caa("www.example.com.")
    assert calls == [("www.example.com", "CAA")]
    assert answer.records == (CAARecord(0, "issue", ";"),)
    assert answer.authenticated


def test_query_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    msg = message("", rcode="NXDOMAIN", ad=True)

    def resolve(*args: Any, **kwargs: Any) -> Any:
        qname = dns.name.from_text("www.example.com.")
        raise dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: msg})

    answer = make_resolver(monkeypatch, resolve).query_caa("www.example.com")
    assert answer.rcode == "NXDOMAIN"
    assert answer.authenticated


@pytest.mark.parametrize(
    ("exc", "fragment"),
    [
        (dns.exception.Timeout(), "timed out"),
        (dns.resolver.NoNameservers(), "failed"),
    ],
)
def test_query_failures(
    monkeypatch: pytest.MonkeyPatch, exc: Exception, fragment: str
) -> None:
    def resolve(*args: Any, **kwargs: Any) -> Any:
        raise exc

    with pytest.raises(DNSLookupError, match=fragment):
        make_resolver(monkeypatch, resolve).query_caa("www.example.com")

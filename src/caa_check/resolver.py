"""DNS access: the resolver interface, an in-memory resolver and a dnspython one."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver

from caa_check.records import CAARecord

#: Longest CNAME chain followed before giving up.
MAX_CNAME_CHAIN = 16


class DNSLookupError(Exception):
    """A CAA lookup could not be completed (SERVFAIL, timeout, CNAME loop...)."""


def normalize_name(name: str) -> str:
    """Lower-case, strip the trailing dot and convert IDNs to A-labels.

    Raises :class:`ValueError` for names that are not valid DNS names.
    """
    text = name.strip().rstrip(".")
    if not text:
        raise ValueError("empty domain name")
    try:
        text.encode("ascii")
    except UnicodeEncodeError:
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"cannot convert {name!r} to an A-label: {exc}") from exc
    text = text.lower()
    if len(text) > 253:
        raise ValueError(f"domain name {name!r} is longer than 253 octets")
    for label in text.split("."):
        if not label:
            raise ValueError(f"domain name {name!r} has an empty label")
        if len(label) > 63:
            raise ValueError(f"label {label!r} is longer than 63 octets")
    return text


@dataclass(frozen=True)
class CAAAnswer:
    """The outcome of one CAA query, after the resolver followed any CNAMEs.

    ``cname_chain`` lists the names the query was redirected to, in order;
    the CAA records (if any) belong to the last one.
    """

    qname: str
    records: tuple[CAARecord, ...] = ()
    cname_chain: tuple[str, ...] = ()
    rcode: str = "NOERROR"
    authenticated: bool = False

    @property
    def owner(self) -> str:
        """The name that actually holds :attr:`records`."""
        return self.cname_chain[-1] if self.cname_chain else self.qname


class Resolver(Protocol):
    """Anything that can answer "what is the CAA RRset of this name?"."""

    def query_caa(self, name: str) -> CAAAnswer:
        """Return the CAA RRset of ``name``; raise :class:`DNSLookupError` on failure."""
        ...


@dataclass
class StaticResolver:
    """An in-memory resolver built from fixed data (zone snippets, tests).

    It follows CNAMEs the way a recursive resolver would and answers NXDOMAIN
    for names that neither own data nor have descendants that do. Names in
    ``failures`` raise :class:`DNSLookupError` with the given message.
    """

    caa: Mapping[str, Iterable[CAARecord]] = field(default_factory=dict)
    cnames: Mapping[str, str] = field(default_factory=dict)
    authenticated: bool = False
    failures: Mapping[str, str] = field(default_factory=dict)
    names: Iterable[str] = ()
    queries: list[str] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self._caa = {normalize_name(k): tuple(v) for k, v in self.caa.items()}
        self._cnames = {normalize_name(k): normalize_name(v) for k, v in self.cnames.items()}
        self._failures = {normalize_name(k): v for k, v in self.failures.items()}
        existing: set[str] = set()
        for name in [*self._caa, *self._cnames, *(normalize_name(n) for n in self.names)]:
            labels = name.split(".")
            existing.update(".".join(labels[i:]) for i in range(len(labels)))
        self._existing = existing

    def query_caa(self, name: str) -> CAAAnswer:
        qname = normalize_name(name)
        self.queries.append(qname)
        current = qname
        chain: list[str] = []
        while True:
            if current in self._failures:
                raise DNSLookupError(f"CAA lookup for {current} failed: {self._failures[current]}")
            target = self._cnames.get(current)
            if target is None:
                break
            if target in chain or target == qname or len(chain) >= MAX_CNAME_CHAIN:
                raise DNSLookupError(f"CNAME loop or overlong chain at {current}")
            chain.append(target)
            current = target
        rcode = "NOERROR" if current in self._existing else "NXDOMAIN"
        return CAAAnswer(
            qname=qname,
            records=self._caa.get(current, ()),
            cname_chain=tuple(chain),
            rcode=rcode,
            authenticated=self.authenticated,
        )


def _name_text(name: Any) -> str:
    return str(name.to_text(omit_final_dot=True)).lower()


def answer_from_response(qname: str, response: Any, rcode: str | None = None) -> CAAAnswer:
    """Build a :class:`CAAAnswer` from a dnspython ``Message``.

    The CNAME chain is followed inside the answer section starting at
    ``qname``; only CAA records owned by the end of the chain are kept.
    """
    qname = normalize_name(qname)
    if response is None:
        return CAAAnswer(qname, rcode=rcode or "NOERROR")
    current = dns.name.from_text(qname)
    chain: list[str] = []
    for _ in range(MAX_CNAME_CHAIN):
        nxt = None
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME and rrset.name == current:
                nxt = rrset[0].target
                break
        if nxt is None:
            break
        current = nxt
        chain.append(_name_text(current))
    records: list[CAARecord] = []
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.CAA and rrset.name == current:
            for rdata in rrset:
                records.append(
                    CAARecord(
                        int(rdata.flags),
                        bytes(rdata.tag).decode("latin-1"),
                        bytes(rdata.value).decode("latin-1"),
                    )
                )
    return CAAAnswer(
        qname=qname,
        records=tuple(records),
        cname_chain=tuple(chain),
        rcode=rcode or str(dns.rcode.to_text(response.rcode())),
        authenticated=bool(response.flags & dns.flags.AD),
    )


class DnsPythonResolver:
    """Live lookups through dnspython.

    By default the system resolver configuration is used. The query sets the
    AD bit and EDNS DO so that a validating resolver reports whether the
    answer was DNSSEC-authenticated. caa-check does not validate DNSSEC
    itself: it trusts the AD flag of the (ideally local) resolver.
    """

    def __init__(
        self,
        nameservers: Sequence[str] = (),
        timeout: float = 5.0,
        request_dnssec: bool = True,
    ) -> None:
        try:
            res = dns.resolver.Resolver(configure=not nameservers)
        except dns.exception.DNSException as exc:
            raise DNSLookupError(f"cannot read the system resolver configuration: {exc}") from exc
        if nameservers:
            res.nameservers = list(nameservers)
        res.lifetime = timeout
        res.timeout = timeout
        if request_dnssec:
            res.use_edns(0, int(dns.flags.DO), 1232)
            res.flags = int(dns.flags.RD | dns.flags.AD)
        self._res = res

    def query_caa(self, name: str) -> CAAAnswer:
        qname = normalize_name(name)
        try:
            answer = self._res.resolve(qname, "CAA", raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN as exc:
            responses = list(exc.responses().values())
            return answer_from_response(qname, responses[-1] if responses else None, "NXDOMAIN")
        except dns.exception.Timeout as exc:
            raise DNSLookupError(f"CAA lookup for {qname} timed out") from exc
        except dns.exception.DNSException as exc:
            raise DNSLookupError(f"CAA lookup for {qname} failed: {exc}") from exc
        return answer_from_response(qname, answer.response)

"""Finding the relevant CAA RRset (RFC 8659 section 3).

The algorithm implemented here is the one in RFC 8659 (which replaced
RFC 6844 and its erratum 5065)::

    RelevantCAASet(domain):
        while domain is not ".":
            if CAA(domain) is not Empty:
                return CAA(domain)
            domain := Parent(domain)
        return Empty

``CAA(domain)`` is an ordinary DNS query: if ``domain`` is an alias, the
resolver follows the CNAME (or DNAME) chain and returns the CAA RRset of the
final target. If that target has no CAA records, the search continues with
the parent of the *original* name. The RFC 6844 behaviour of climbing the
tree above the CNAME *target* is not implemented, matching RFC 8659 and the
CA/Browser Forum Baseline Requirements in force since 2019.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from caa_check.records import CAARecord
from caa_check.resolver import CAAAnswer, DNSLookupError, Resolver, normalize_name


@dataclass(frozen=True)
class Target:
    """The name a certificate is requested for.

    ``name`` is the FQDN whose relevant RRset is looked up: for a wildcard
    request ``*.example.com`` that is ``example.com`` (RFC 8659 section 3).
    """

    name: str
    wildcard: bool = False

    @property
    def display(self) -> str:
        return f"*.{self.name}" if self.wildcard else self.name


def parse_target(name: str, wildcard: bool = False) -> Target:
    """Parse ``name`` (possibly ``*.example.com``) into a :class:`Target`."""
    text = name.strip()
    if text.startswith("*."):
        text = text[2:]
        wildcard = True
    if "*" in text:
        raise ValueError(f"{name!r}: only a single leading '*.' label is allowed")
    return Target(normalize_name(text), wildcard)


@dataclass
class Discovery:
    """The result of the tree climb: every query made and the relevant RRset."""

    target: Target
    steps: list[CAAAnswer] = field(default_factory=list)
    relevant: CAAAnswer | None = None
    error: str | None = None

    @property
    def records(self) -> tuple[CAARecord, ...]:
        return self.relevant.records if self.relevant else ()

    @property
    def authenticated(self) -> bool:
        """True if every answer used in the climb carried the AD flag."""
        return bool(self.steps) and self.error is None and all(s.authenticated for s in self.steps)

    @property
    def inherited(self) -> bool:
        """True if the relevant RRset was found above the requested name."""
        return self.relevant is not None and self.relevant.qname != self.target.name


def discover(target: Target, resolver: Resolver) -> Discovery:
    """Climb from ``target.name`` towards the root and stop at the first
    non-empty CAA RRset. The root itself is never queried."""
    result = Discovery(target)
    labels = target.name.split(".")
    for i in range(len(labels)):
        domain = ".".join(labels[i:])
        try:
            answer = resolver.query_caa(domain)
        except DNSLookupError as exc:
            result.error = str(exc)
            return result
        result.steps.append(answer)
        if answer.records:
            result.relevant = answer
            return result
    return result

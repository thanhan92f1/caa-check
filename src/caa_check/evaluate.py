"""Deciding whether a CA may issue, given the relevant CAA RRset."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum

from caa_check.records import (
    DEFAULT_KNOWN_TAGS,
    PARAM_ACCOUNTURI,
    PARAM_VALIDATIONMETHODS,
    RFC8657_PARAMETERS,
    TAG_ISSUE,
    TAG_ISSUEWILD,
    CAARecord,
    IssueValue,
    Parameter,
    parse_issue_value,
    parse_validation_methods,
)


class Verdict(str, Enum):
    ALLOWED = "allowed"
    FORBIDDEN = "forbidden"
    CONDITIONAL = "conditional"
    ERROR = "error"


@dataclass(frozen=True)
class Request:
    """What is being asked: may a CA with these CAA identifiers issue?

    ``account_uri`` and ``method`` may be left out; properties restricted by
    RFC 8657 parameters then yield :attr:`Verdict.CONDITIONAL`.
    """

    ca_domains: frozenset[str]
    wildcard: bool = False
    account_uri: str | None = None
    method: str | None = None
    known_tags: frozenset[str] = DEFAULT_KNOWN_TAGS


@dataclass
class Decision:
    verdict: Verdict
    trace: list[str] = field(default_factory=list)
    authorized_by: list[CAARecord] = field(default_factory=list)
    conditions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Grant:
    """An issuer named by an applicable property, with its parameters."""

    issuer: str
    parameters: tuple[Parameter, ...]

    def describe(self) -> str:
        if not self.parameters:
            return self.issuer
        params = "; ".join(f"{p.tag}={p.value}" for p in self.parameters)
        return f"{self.issuer} ({params})"


@dataclass
class Summary:
    """Who may issue, independent of a particular CA."""

    property_tag: str
    any_ca: bool
    blocked_by: CAARecord | None = None
    grants: list[Grant] = field(default_factory=list)


def critical_blocker(
    records: Sequence[CAARecord], known_tags: frozenset[str]
) -> CAARecord | None:
    """The first critical property with a tag outside ``known_tags``, if any."""
    for record in records:
        if record.critical and record.tag_key not in known_tags:
            return record
    return None


def applicable_properties(
    records: Sequence[CAARecord], wildcard: bool
) -> tuple[str, list[CAARecord]]:
    """Return the tag that governs the request and the properties with that tag.

    For a wildcard request, ``issuewild`` properties take over when at least
    one exists; otherwise ``issue`` applies (RFC 8659 section 4.3).
    """
    wild = [r for r in records if r.tag_key == TAG_ISSUEWILD]
    if wildcard and wild:
        return TAG_ISSUEWILD, wild
    return TAG_ISSUE, [r for r in records if r.tag_key == TAG_ISSUE]


def summarize(
    records: Sequence[CAARecord],
    wildcard: bool,
    known_tags: frozenset[str] = DEFAULT_KNOWN_TAGS,
) -> Summary:
    tag, props = applicable_properties(records, wildcard)
    blocker = critical_blocker(records, known_tags)
    if blocker is not None:
        return Summary(tag, any_ca=False, blocked_by=blocker)
    if not props:
        return Summary(tag, any_ca=True)
    grants: list[Grant] = []
    for record in props:
        value = parse_issue_value(record.value)
        if not value.malformed and value.issuer is not None:
            grant = Grant(value.issuer, value.parameters)
            if grant not in grants:
                grants.append(grant)
    return Summary(tag, any_ca=False, grants=grants)


def _check_parameters(value: IssueValue, req: Request) -> tuple[Verdict, list[str]]:
    notes: list[str] = []
    verdict = Verdict.ALLOWED
    for key in sorted(RFC8657_PARAMETERS):
        if len(value.values(key)) > 1:
            return Verdict.FORBIDDEN, [
                f"parameter {key} appears more than once, so the property is unusable"
            ]
    accounts = value.values(PARAM_ACCOUNTURI)
    if accounts:
        wanted = accounts[0]
        if req.account_uri is None:
            verdict = Verdict.CONDITIONAL
            notes.append(f"allowed only for ACME account {wanted} (no account URI given)")
        elif req.account_uri == wanted:
            notes.append(f"accounturi matches {wanted}")
        else:
            return Verdict.FORBIDDEN, [f"accounturi {wanted} does not match {req.account_uri}"]
    methods_raw = value.values(PARAM_VALIDATIONMETHODS)
    if methods_raw:
        methods = parse_validation_methods(methods_raw[0])
        if methods is None:
            return Verdict.FORBIDDEN, [
                f"validationmethods value {methods_raw[0]!r} is malformed, "
                "so the property is unusable"
            ]
        listed = ",".join(methods)
        if req.method is None:
            verdict = Verdict.CONDITIONAL
            notes.append(f"allowed only with validation method(s) {listed} (no method given)")
        elif req.method.lower() in methods:
            notes.append(f"validation method {req.method.lower()} is listed ({listed})")
        else:
            return Verdict.FORBIDDEN, [
                f"validation method {req.method.lower()} is not in {listed}"
            ]
    others = sorted({p.tag for p in value.parameters if p.key not in RFC8657_PARAMETERS})
    if others:
        notes.append(
            "CA-specific parameter(s) not evaluated: " + ", ".join(others)
        )
    return verdict, notes


def evaluate(records: Sequence[CAARecord], req: Request) -> Decision:
    """Apply RFC 8659 sections 4.1-4.3 and RFC 8657 to the relevant RRset."""
    decision = Decision(Verdict.FORBIDDEN)
    trace = decision.trace
    if not records:
        trace.append("the relevant RRset is empty: CAA does not restrict issuance")
        decision.verdict = Verdict.ALLOWED
        return decision
    blocker = critical_blocker(records, req.known_tags)
    if blocker is not None:
        trace.append(
            f"{blocker.to_text()}: the critical flag is set on tag {blocker.tag!r}, "
            "which the CA is not known to understand, so it must not issue "
            "(RFC 8659 section 4.1)"
        )
        return decision
    tag, props = applicable_properties(records, req.wildcard)
    has_wild = any(r.tag_key == TAG_ISSUEWILD for r in records)
    if req.wildcard and tag == TAG_ISSUEWILD:
        trace.append("wildcard request: issuewild properties present, issue properties ignored")
    elif req.wildcard:
        trace.append("wildcard request: no issuewild properties, issue properties apply")
    elif has_wild:
        trace.append("non-wildcard request: issuewild properties ignored")
    if not props:
        trace.append(f"no {tag} properties: the RRset does not restrict which CA may issue")
        decision.verdict = Verdict.ALLOWED
        return decision
    conditional: list[CAARecord] = []
    for record in props:
        label = record.to_text()
        value = parse_issue_value(record.value)
        if value.malformed:
            trace.append(f"{label}: malformed value ({value.error}); authorizes no CA")
            continue
        if value.issuer is None:
            trace.append(f"{label}: names no issuer; authorizes no CA")
            continue
        if value.issuer not in req.ca_domains:
            trace.append(f"{label}: issuer {value.issuer} is not the requested CA")
            continue
        outcome, notes = _check_parameters(value, req)
        detail = "; ".join(notes) if notes else "no parameters"
        if outcome is Verdict.ALLOWED:
            trace.append(f"{label}: issuer {value.issuer} matches; {detail}")
            decision.authorized_by.append(record)
        elif outcome is Verdict.CONDITIONAL:
            trace.append(f"{label}: issuer {value.issuer} matches, but {detail}")
            conditional.append(record)
            for note in notes:
                if note not in decision.conditions:
                    decision.conditions.append(note)
        else:
            trace.append(f"{label}: issuer {value.issuer} matches, but {detail}")
    if decision.authorized_by:
        decision.verdict = Verdict.ALLOWED
        decision.conditions = []
    elif conditional:
        decision.verdict = Verdict.CONDITIONAL
        decision.authorized_by = conditional
    else:
        trace.append(f"no {tag} property authorizes the CA")
    return decision

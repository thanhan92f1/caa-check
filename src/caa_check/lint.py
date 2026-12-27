"""Lint checks for a CAA configuration."""

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass
from enum import Enum

from caa_check.cas import all_ca_domains, ca_names_for, edit_distance, suggest_ca_domain
from caa_check.discovery import Discovery
from caa_check.records import (
    DEFAULT_KNOWN_TAGS,
    KNOWN_VALIDATION_METHODS,
    PARAM_ACCOUNTURI,
    PARAM_VALIDATIONMETHODS,
    REGISTERED_TAGS,
    RFC8657_PARAMETERS,
    TAG_IODEF,
    TAG_ISSUE,
    TAG_ISSUEWILD,
    CAARecord,
    IssueValue,
    iodef_scheme,
    parse_issue_value,
    parse_validation_methods,
)


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


SEVERITY_ORDER = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}

_CORE_TAGS = (TAG_ISSUE, TAG_ISSUEWILD, TAG_IODEF)


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str
    record: str | None = None


def _check_tag(record: CAARecord, known_tags: frozenset[str]) -> list[Finding]:
    out: list[Finding] = []
    text = record.to_text()
    if not record.tag_is_valid:
        out.append(
            Finding(
                Severity.ERROR,
                "invalid-tag",
                f"tag {record.tag!r} is not 1-15 ASCII letters and digits (RFC 8659 section 4.1)",
                text,
            )
        )
    if record.reserved_flags:
        out.append(
            Finding(
                Severity.WARNING,
                "reserved-flags",
                f"flags {record.flags} set reserved bits (only 128, the critical flag, "
                "is defined); use 0 or 128",
                text,
            )
        )
    key = record.tag_key
    if record.tag_is_valid and record.tag != key:
        out.append(
            Finding(
                Severity.INFO,
                "tag-case",
                f"tag {record.tag!r} is not lower case; tags are case-insensitive but "
                "lower case is conventional",
                text,
            )
        )
    if key in known_tags:
        return out
    typo = next((t for t in _CORE_TAGS if edit_distance(key, t) <= 2), None)
    if record.critical:
        severity = Severity.WARNING if key in REGISTERED_TAGS else Severity.ERROR
        hint = f" (did you mean {typo!r}?)" if typo and key not in REGISTERED_TAGS else ""
        out.append(
            Finding(
                severity,
                "critical-unknown-tag",
                f"critical tag {record.tag!r}{hint} is not understood by every CA; "
                "a CA that does not understand it must refuse to issue for this name",
                text,
            )
        )
    elif key not in REGISTERED_TAGS:
        if typo:
            out.append(
                Finding(
                    Severity.WARNING,
                    "tag-typo",
                    f"unknown tag {record.tag!r}: did you mean {typo!r}? "
                    "CAs ignore it as written",
                    text,
                )
            )
        else:
            out.append(
                Finding(
                    Severity.WARNING,
                    "unknown-tag",
                    f"unknown tag {record.tag!r} without the critical flag is ignored by CAs",
                    text,
                )
            )
    return out


def _check_parameters(value: IssueValue, text: str) -> list[Finding]:
    out: list[Finding] = []
    seen: dict[str, int] = {}
    for param in value.parameters:
        seen[param.key] = seen.get(param.key, 0) + 1
        if param.key in RFC8657_PARAMETERS and param.tag != param.key:
            out.append(
                Finding(
                    Severity.WARNING,
                    "parameter-case",
                    f"parameter {param.tag!r} should be written {param.key!r}; "
                    "a CA may not recognize it, which would remove the restriction",
                    text,
                )
            )
        elif param.key not in RFC8657_PARAMETERS:
            out.append(
                Finding(
                    Severity.INFO,
                    "unknown-parameter",
                    f"parameter {param.tag!r} is CA-specific; caa-check does not evaluate it",
                    text,
                )
            )
    for key in sorted(RFC8657_PARAMETERS):
        if seen.get(key, 0) > 1:
            out.append(
                Finding(
                    Severity.ERROR,
                    "duplicate-parameter",
                    f"parameter {key} appears {seen[key]} times; the property is unusable",
                    text,
                )
            )
    for account in value.values(PARAM_ACCOUNTURI):
        if not account.lower().startswith("https://"):
            out.append(
                Finding(
                    Severity.WARNING,
                    "accounturi-format",
                    f"accounturi {account!r} is not an https:// ACME account URL",
                    text,
                )
            )
    for raw in value.values(PARAM_VALIDATIONMETHODS):
        methods = parse_validation_methods(raw)
        if methods is None:
            out.append(
                Finding(
                    Severity.ERROR,
                    "invalid-validationmethods",
                    f"validationmethods {raw!r} is not a comma-separated list of labels; "
                    "the property is unusable",
                    text,
                )
            )
            continue
        for method in methods:
            if method not in KNOWN_VALIDATION_METHODS and not method.startswith("ca-"):
                out.append(
                    Finding(
                        Severity.WARNING,
                        "unknown-validation-method",
                        f"validation method {method!r} is neither an ACME challenge type "
                        "nor a 'ca-' prefixed CA-specific method",
                        text,
                    )
                )
    return out


def _check_issuer(record: CAARecord, value: IssueValue) -> list[Finding]:
    text = record.to_text()
    out: list[Finding] = []
    if value.malformed:
        out.append(
            Finding(
                Severity.ERROR,
                "malformed-value",
                f"{record.tag_key} value is malformed ({value.error}); "
                "it authorizes no CA",
                text,
            )
        )
        return out
    if value.issuer is not None and value.issuer not in all_ca_domains():
        suggestion = suggest_ca_domain(value.issuer)
        if suggestion:
            owners = ", ".join(ca_names_for(suggestion))
            out.append(
                Finding(
                    Severity.WARNING,
                    "issuer-typo",
                    f"issuer {value.issuer!r} is not a known CA identifier; "
                    f"did you mean {suggestion!r} ({owners})?",
                    text,
                )
            )
        else:
            out.append(
                Finding(
                    Severity.INFO,
                    "unknown-issuer",
                    f"issuer {value.issuer!r} is not in the built-in list of CA "
                    "identifiers (the list may be stale)",
                    text,
                )
            )
    out.extend(_check_parameters(value, text))
    return out


def _check_iodef(record: CAARecord) -> list[Finding]:
    text = record.to_text()
    scheme = iodef_scheme(record.value)
    if scheme is None:
        return [Finding(Severity.ERROR, "iodef-invalid", "iodef value is not a URL", text)]
    if scheme == "mailto":
        if "@" not in record.value:
            return [
                Finding(Severity.WARNING, "iodef-invalid", "mailto: URL has no address", text)
            ]
        return []
    if scheme == "https":
        return []
    reason = (
        "http is unencrypted; use https"
        if scheme == "http"
        else "CAs are only expected to support mailto: and https:"
    )
    return [
        Finding(Severity.WARNING, "iodef-scheme", f"iodef uses scheme {scheme!r}: {reason}", text)
    ]


def _identity(record: CAARecord, value: IssueValue | None) -> Hashable:
    if value is not None and not value.malformed:
        params = tuple(sorted((p.key, p.value) for p in value.parameters))
        return (record.tag_key, record.critical, value.issuer, params)
    return (record.tag_key, record.critical, record.value.strip(" \t"))


def _check_set(
    records: tuple[CAARecord, ...], parsed: dict[int, IssueValue], wildcard_needed: bool
) -> list[Finding]:
    out: list[Finding] = []
    seen: set[Hashable] = set()
    for index, record in enumerate(records):
        ident = _identity(record, parsed.get(index))
        if ident in seen:
            out.append(
                Finding(Severity.WARNING, "duplicate-record", "duplicate entry", record.to_text())
            )
        seen.add(ident)

    def kind(tag: str) -> tuple[bool, bool, bool]:
        """(present, names-a-CA, has-an-empty-entry) for ``tag``."""
        values = [parsed[i] for i, r in enumerate(records) if r.tag_key == tag]
        names = any(not v.malformed and v.issuer for v in values)
        empty = any(not v.malformed and v.issuer is None for v in values)
        return bool(values), names, empty

    issue_present, issue_names, issue_empty = kind(TAG_ISSUE)
    wild_present, wild_names, wild_empty = kind(TAG_ISSUEWILD)
    for tag, names, empty in ((TAG_ISSUE, issue_names, issue_empty),
                              (TAG_ISSUEWILD, wild_names, wild_empty)):
        if names and empty:
            out.append(
                Finding(
                    Severity.WARNING,
                    "contradicting-records",
                    f'{tag} ";" (no CA) is combined with {tag} entries that name CAs; '
                    "the empty entry has no effect",
                )
            )
    if not any(r.tag_key == TAG_IODEF for r in records):
        out.append(
            Finding(
                Severity.INFO,
                "missing-iodef",
                "no iodef property: CAs have no way to report refused requests to you",
            )
        )
    if wild_present and not issue_present:
        out.append(
            Finding(
                Severity.WARNING,
                "issuewild-without-issue",
                "issuewild is present but issue is not: any CA may issue "
                "non-wildcard certificates",
            )
        )
    if issue_present and not issue_names:
        out.append(
            Finding(
                Severity.INFO,
                "issuance-forbidden",
                "no issue property names a CA: no CA may issue non-wildcard certificates",
            )
        )
    if wildcard_needed:
        if (wild_present and not wild_names) or (
            not wild_present and issue_present and not issue_names
        ):
            out.append(
                Finding(
                    Severity.ERROR,
                    "wildcard-forbidden",
                    "a wildcard certificate is needed but no CA may issue one",
                )
            )
        elif not wild_present and issue_present:
            out.append(
                Finding(
                    Severity.INFO,
                    "issuewild-absent",
                    "no issuewild property: wildcard issuance follows the issue properties",
                )
            )
    elif issue_present and not wild_present and issue_names:
        out.append(
            Finding(
                Severity.INFO,
                "issuewild-absent",
                'no issuewild property: the CAs in issue may also issue wildcard '
                'certificates; add issuewild ";" if you do not use wildcards',
            )
        )
    return out


def lint(
    discovery: Discovery,
    wildcard_needed: bool = False,
    known_tags: frozenset[str] = DEFAULT_KNOWN_TAGS,
) -> list[Finding]:
    """Run every check and return findings, most severe first."""
    findings: list[Finding] = []
    if discovery.error is not None:
        findings.append(Finding(Severity.ERROR, "lookup-failed", discovery.error))
        return findings
    if discovery.steps and not discovery.authenticated:
        findings.append(
            Finding(
                Severity.INFO,
                "dnssec-unauthenticated",
                "the CAA lookup was not DNSSEC-authenticated (AD flag clear); "
                "CAs may treat some lookup failures as permission to issue",
            )
        )
    relevant = discovery.relevant
    if relevant is None:
        findings.append(
            Finding(
                Severity.INFO,
                "no-caa",
                "no CAA records up to the top-level domain: any CA may issue",
            )
        )
        return findings
    if discovery.inherited:
        findings.append(
            Finding(
                Severity.INFO,
                "inherited",
                f"the relevant RRset comes from the ancestor {relevant.qname}",
            )
        )
    if relevant.cname_chain:
        findings.append(
            Finding(
                Severity.INFO,
                "via-cname",
                f"the relevant RRset was reached through CNAME(s): "
                f"{' -> '.join((relevant.qname, *relevant.cname_chain))}; "
                "its content is controlled by the owner of the target",
            )
        )
    records = relevant.records
    parsed: dict[int, IssueValue] = {}
    for index, record in enumerate(records):
        findings.extend(_check_tag(record, known_tags))
        if record.tag_key in (TAG_ISSUE, TAG_ISSUEWILD):
            value = parse_issue_value(record.value)
            parsed[index] = value
            findings.extend(_check_issuer(record, value))
        elif record.tag_key == TAG_IODEF:
            findings.extend(_check_iodef(record))
    findings.extend(_check_set(records, parsed, discovery.target.wildcard or wildcard_needed))
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return findings

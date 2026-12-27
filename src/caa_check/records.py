"""CAA resource records and property value parsers (RFC 8659, RFC 8657)."""

from __future__ import annotations

import re
from dataclasses import dataclass

CRITICAL_FLAG = 0x80
RESERVED_FLAGS_MASK = 0x7F

TAG_ISSUE = "issue"
TAG_ISSUEWILD = "issuewild"
TAG_IODEF = "iodef"

#: Tags defined by RFC 8659. These are the tags every conforming CA understands,
#: so a critical flag on any other tag blocks issuance unless the CA is known to
#: implement it (see ``--known-tag``).
DEFAULT_KNOWN_TAGS: frozenset[str] = frozenset({TAG_ISSUE, TAG_ISSUEWILD, TAG_IODEF})

#: Tags present in the IANA "Certification Authority Restriction Properties"
#: registry (including reserved ones) and the CA/Browser Forum contact tags.
#: They are not typos, but not every CA understands them.
REGISTERED_TAGS: frozenset[str] = frozenset(
    {
        TAG_ISSUE,
        TAG_ISSUEWILD,
        TAG_IODEF,
        "contactemail",
        "contactphone",
        "issuemail",
        "issuevmc",
        "auth",
        "path",
        "policy",
    }
)

PARAM_ACCOUNTURI = "accounturi"
PARAM_VALIDATIONMETHODS = "validationmethods"
RFC8657_PARAMETERS: frozenset[str] = frozenset({PARAM_ACCOUNTURI, PARAM_VALIDATIONMETHODS})

#: ACME challenge types (IANA "ACME Validation Methods" registry) usable in
#: ``validationmethods``. CA-specific methods use the ``ca-`` prefix.
KNOWN_VALIDATION_METHODS: frozenset[str] = frozenset(
    {"dns-01", "http-01", "tls-alpn-01", "dns-account-01", "email-reply-00", "tkauth-01"}
)

_LABEL = r"[A-Za-z0-9](?:-*[A-Za-z0-9])*"
_DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\Z")
_LABEL_RE = re.compile(rf"{_LABEL}\Z")
_PARAM_VALUE_RE = re.compile(r"[\x21-\x3a\x3c-\x7e]*\Z")
_TAG_RE = re.compile(r"[A-Za-z0-9]{1,15}\Z")
_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*):")
_WSP = " \t"


def _quote(value: str) -> str:
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\{code:03d}")
        else:
            out.extend(f"\\{b:03d}" for b in ch.encode("utf-8"))
    return "".join(out)


@dataclass(frozen=True)
class CAARecord:
    """One CAA resource record: flags, property tag and property value.

    ``tag`` keeps its original spelling; comparisons use :attr:`tag_key`
    because property tags are case-insensitive. ``value`` holds the raw
    octets decoded as Latin-1, so every byte maps to exactly one character.
    """

    flags: int
    tag: str
    value: str

    def __post_init__(self) -> None:
        if not 0 <= self.flags <= 255:
            raise ValueError(f"CAA flags must be 0..255, got {self.flags}")

    @property
    def critical(self) -> bool:
        return bool(self.flags & CRITICAL_FLAG)

    @property
    def reserved_flags(self) -> int:
        return self.flags & RESERVED_FLAGS_MASK

    @property
    def tag_key(self) -> str:
        return self.tag.lower()

    @property
    def tag_is_valid(self) -> bool:
        """True if the tag is 1-15 ASCII letters or digits (RFC 8659 section 4.1)."""
        return bool(_TAG_RE.match(self.tag))

    def to_text(self) -> str:
        """Presentation format, always ASCII: ``0 issue "letsencrypt.org"``."""
        return f'{self.flags} {_quote(self.tag)} "{_quote(self.value)}"'


@dataclass(frozen=True)
class Parameter:
    tag: str
    value: str

    @property
    def key(self) -> str:
        return self.tag.lower()


@dataclass(frozen=True)
class IssueValue:
    """Parsed value of an ``issue`` or ``issuewild`` property.

    ``issuer`` is ``None`` when the value names no issuer (for example
    ``";"``), which authorizes no CA. ``error`` is set when the value does not
    match the RFC 8659 section 4.2 grammar; such a property authorizes no CA
    either. ``issuer`` may still be filled in for a malformed value when the
    intended issuer is obvious (a trailing dot), so linters can say so.
    """

    issuer: str | None
    parameters: tuple[Parameter, ...] = ()
    error: str | None = None

    @property
    def malformed(self) -> bool:
        return self.error is not None

    def values(self, key: str) -> list[str]:
        """All values of parameter ``key`` (compared case-insensitively)."""
        key = key.lower()
        return [p.value for p in self.parameters if p.key == key]


def is_issuer_domain_name(text: str) -> bool:
    """True if ``text`` matches the ``issuer-domain-name`` production."""
    return bool(_DOMAIN_RE.match(text))


def parse_issue_value(raw: str) -> IssueValue:
    """Parse an ``issue``/``issuewild`` value following RFC 8659 section 4.2::

        issue-value = *WSP [issuer-domain-name *WSP]
                      [";" *WSP [parameters *WSP]]
        parameters  = (parameter *WSP ";" *WSP parameters) / parameter
        parameter   = tag *WSP "=" *WSP value
        value       = *(%x21-3A / %x3C-7E)
    """
    domain_part, sep, param_part = raw.partition(";")
    domain = domain_part.strip(_WSP)
    issuer: str | None = None
    if domain:
        if is_issuer_domain_name(domain):
            issuer = domain.lower()
        elif domain.endswith(".") and is_issuer_domain_name(domain[:-1]):
            return IssueValue(
                domain[:-1].lower(),
                error=f"issuer domain name {domain!r} has a trailing dot, "
                "which the RFC 8659 grammar does not allow",
            )
        else:
            return IssueValue(None, error=f"invalid issuer domain name {domain!r}")
    params: list[Parameter] = []
    rest = param_part.strip(_WSP) if sep else ""
    if rest:
        for piece in rest.split(";"):
            piece = piece.strip(_WSP)
            if not piece:
                return IssueValue(issuer, error="empty parameter (stray ';')")
            key, eq, value = piece.partition("=")
            key = key.strip(_WSP)
            value = value.strip(_WSP)
            if not eq:
                return IssueValue(issuer, error=f"parameter {piece!r} has no '='")
            if not _LABEL_RE.match(key):
                return IssueValue(issuer, error=f"invalid parameter tag {key!r}")
            if not _PARAM_VALUE_RE.match(value):
                return IssueValue(
                    issuer,
                    error=f"invalid value for parameter {key!r}: "
                    "only printable ASCII without spaces or ';' is allowed",
                )
            params.append(Parameter(key, value))
    return IssueValue(issuer, tuple(params))


def parse_validation_methods(value: str) -> tuple[str, ...] | None:
    """Parse a RFC 8657 ``validationmethods`` value (comma-separated labels).

    Returns the lower-cased method labels, or ``None`` if the value is empty
    or malformed.
    """
    if not value:
        return None
    methods = value.split(",")
    if not all(_LABEL_RE.match(m) for m in methods):
        return None
    return tuple(m.lower() for m in methods)


def iodef_scheme(value: str) -> str | None:
    """Lower-cased URL scheme of an ``iodef`` value, or ``None`` if there is none."""
    m = _SCHEME_RE.match(value.strip(_WSP))
    return m.group(1).lower() if m else None

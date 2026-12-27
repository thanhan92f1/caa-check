"""Offline input: CAA records from a zone-file snippet or bare RDATA lines.

Supported syntax (a pragmatic subset of RFC 1035 master files):

* ``$ORIGIN`` and ``$TTL`` directives (``$INCLUDE`` is rejected);
* ``;`` comments, quoted strings with ``\\"``, ``\\\\`` and ``\\DDD`` escapes,
  and parentheses spanning several lines;
* records ``owner [ttl] [class] TYPE rdata``, ``@`` for the origin, relative
  names and a blank owner field meaning "same owner as the previous record";
* ``CAA``/``TYPE257`` records (also in RFC 3597 ``\\# len hex`` form) and
  ``CNAME`` records; other record types are accepted and ignored;
* bare CAA RDATA such as ``0 issue "letsencrypt.org"`` (optionally prefixed
  with ``CAA``), which is attached to a default owner name.

DNS wildcard records (``*.example.com``) are stored but not synthesized.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from caa_check.records import CAARecord
from caa_check.resolver import StaticResolver, normalize_name

_CLASSES = frozenset({"IN", "CH", "HS", "CS", "ANY"})
_TTL_RE = re.compile(r"[0-9]+[smhdwSMHDW]?(?:[0-9]+[smhdwSMHDW])*\Z")
_DIGITS_RE = re.compile(r"[0-9]+\Z")
_TYPE_RE = re.compile(r"TYPE[0-9]+\Z", re.IGNORECASE)
_COMMON_TYPES = frozenset(
    {
        "A", "AAAA", "CAA", "CNAME", "DNAME", "DNSKEY", "DS", "HINFO", "HTTPS", "MX",
        "NAPTR", "NS", "NSEC", "NSEC3", "NSEC3PARAM", "PTR", "RRSIG", "SOA", "SPF",
        "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI",
    }
)


class ZoneParseError(ValueError):
    def __init__(self, line: int, message: str) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line


@dataclass(frozen=True)
class Token:
    text: str
    quoted: bool
    data: bytes


@dataclass(frozen=True)
class _Line:
    number: int
    blank_owner: bool
    tokens: list[Token]


def _unescape(text: str, line: int) -> bytes:
    out = bytearray()
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            if i + 1 >= len(text):
                raise ZoneParseError(line, "dangling backslash")
            digits = text[i + 1 : i + 4]
            if len(digits) == 3 and _DIGITS_RE.match(digits):
                code = int(digits)
                if code > 255:
                    raise ZoneParseError(line, f"escape \\{digits} is out of range")
                out.append(code)
                i += 4
                continue
            out.extend(text[i + 1].encode("utf-8"))
            i += 2
            continue
        out.extend(ch.encode("utf-8"))
        i += 1
    return bytes(out)


def _logical_lines(text: str) -> list[_Line]:
    lines: list[_Line] = []
    tokens: list[Token] = []
    buf: list[str] | None = None
    depth = 0
    line_no = 1
    start = 1
    blank_owner = False
    at_start = True
    i = 0
    n = len(text)

    def end_token() -> None:
        nonlocal buf
        if buf is not None:
            raw = "".join(buf)
            tokens.append(Token(raw, False, _unescape(raw, line_no)))
            buf = None

    while i < n:
        ch = text[i]
        if at_start:
            at_start = False
            start = line_no
            blank_owner = ch in " \t"
        if ch == '"':
            if buf is not None:
                raise ZoneParseError(line_no, "quote in the middle of a token")
            j = i + 1
            chars: list[str] = []
            while True:
                if j >= n or text[j] == "\n":
                    raise ZoneParseError(line_no, "unterminated quoted string")
                if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n":
                    chars.append(text[j : j + 2])
                    j += 2
                    continue
                if text[j] == '"':
                    break
                chars.append(text[j])
                j += 1
            raw = "".join(chars)
            tokens.append(Token(raw, True, _unescape(raw, line_no)))
            i = j + 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
            if buf is None:
                buf = []
            buf.append(text[i : i + 2])
            i += 2
            continue
        if ch == ";":
            end_token()
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in "()":
            end_token()
            if ch == "(":
                depth += 1
            elif depth == 0:
                raise ZoneParseError(line_no, "unbalanced ')'")
            else:
                depth -= 1
            i += 1
            continue
        if ch == "\n":
            end_token()
            line_no += 1
            i += 1
            if depth == 0:
                if tokens:
                    lines.append(_Line(start, blank_owner, tokens))
                    tokens = []
                at_start = True
            continue
        if ch in " \t\r":
            end_token()
            i += 1
            continue
        if buf is None:
            buf = []
        buf.append(ch)
        i += 1
    end_token()
    if depth:
        raise ZoneParseError(line_no, "unbalanced '('")
    if tokens:
        lines.append(_Line(start, blank_owner, tokens))
    return lines


def parse_caa_rdata(tokens: list[Token], line: int = 1) -> CAARecord:
    """Parse CAA RDATA tokens: ``flags tag value`` or ``\\# length hex...``."""
    if tokens and not tokens[0].quoted and tokens[0].text == "\\#":
        if len(tokens) < 2 or not _DIGITS_RE.match(tokens[1].text):
            raise ZoneParseError(line, "generic RDATA needs '\\# <length> <hex>'")
        length = int(tokens[1].text)
        try:
            data = bytes.fromhex("".join(t.text for t in tokens[2:]))
        except ValueError as exc:
            raise ZoneParseError(line, "generic RDATA contains invalid hex") from exc
        if len(data) != length:
            raise ZoneParseError(line, f"generic RDATA length {length} != {len(data)} octets")
        if length < 2 or data[1] == 0 or 2 + data[1] > length:
            raise ZoneParseError(line, "generic RDATA is not a valid CAA record")
        tag_end = 2 + data[1]
        tag = data[2:tag_end].decode("latin-1")
        return CAARecord(data[0], tag, data[tag_end:].decode("latin-1"))
    if len(tokens) != 3:
        raise ZoneParseError(line, "a CAA record needs exactly <flags> <tag> <value>")
    flags_tok, tag_tok, value_tok = tokens
    if flags_tok.quoted or not _DIGITS_RE.match(flags_tok.text) or int(flags_tok.text) > 255:
        raise ZoneParseError(line, f"CAA flags must be 0..255, got {flags_tok.text!r}")
    tag = tag_tok.data.decode("latin-1")
    if not tag:
        raise ZoneParseError(line, "empty CAA tag")
    return CAARecord(int(flags_tok.text), tag, value_tok.data.decode("latin-1"))


def parse_rdata(text: str) -> CAARecord:
    """Parse one bare CAA RDATA string such as ``0 issue "letsencrypt.org"``."""
    lines = _logical_lines(text)
    if len(lines) != 1:
        raise ZoneParseError(1, "expected exactly one record")
    return parse_caa_rdata(lines[0].tokens, lines[0].number)


@dataclass
class ZoneData:
    """CAA and CNAME data read from a snippet."""

    origin: str | None = None
    caa: dict[str, list[CAARecord]] = field(default_factory=dict)
    cnames: dict[str, str] = field(default_factory=dict)
    owners: list[str] = field(default_factory=list)

    def _touch(self, owner: str) -> None:
        if owner not in self.owners:
            self.owners.append(owner)

    def resolver(self, authenticated: bool = False) -> StaticResolver:
        return StaticResolver(
            caa=self.caa, cnames=self.cnames, authenticated=authenticated, names=self.owners
        )


def _is_bare(tokens: list[Token]) -> bool:
    first = tokens[0]
    if first.quoted:
        return False
    if first.text.upper() == "CAA":
        return len(tokens) >= 2 and _DIGITS_RE.match(tokens[1].text) is not None
    if not _DIGITS_RE.match(first.text) or len(tokens) != 3:
        return False
    second = tokens[1]
    if second.quoted:
        return True
    word = second.text.upper()
    return not (
        word in _CLASSES or word in _COMMON_TYPES or _TYPE_RE.match(word) or _TTL_RE.match(word)
    )


def _name(text: str, origin: str | None, line: int) -> str:
    try:
        if text == "@":
            if origin is None:
                raise ZoneParseError(line, "'@' used but no origin is known (use --origin)")
            return origin
        if text.endswith(".") or origin is None:
            return normalize_name(text)
        return normalize_name(f"{text}.{origin}")
    except ValueError as exc:
        if isinstance(exc, ZoneParseError):
            raise
        raise ZoneParseError(line, str(exc)) from exc


def parse_zone(
    text: str, origin: str | None = None, default_owner: str | None = None
) -> ZoneData:
    """Parse a zone snippet. Relative names without an origin are taken as absolute."""
    data = ZoneData(origin=normalize_name(origin) if origin else None)
    current_origin = data.origin
    last_owner: str | None = None
    for line in _logical_lines(text):
        tokens = line.tokens
        first = tokens[0]
        if not first.quoted and first.text.startswith("$") and not line.blank_owner:
            directive = first.text.upper()
            if directive == "$ORIGIN":
                if len(tokens) != 2:
                    raise ZoneParseError(line.number, "$ORIGIN needs one domain name")
                current_origin = _name(tokens[1].text, current_origin, line.number)
                if data.origin is None:
                    data.origin = current_origin
            elif directive != "$TTL":
                raise ZoneParseError(line.number, f"unsupported directive {first.text}")
            continue
        if _is_bare(tokens):
            owner_text = default_owner or current_origin
            if owner_text is None:
                raise ZoneParseError(line.number, "bare CAA record but no owner name is known")
            owner = normalize_name(owner_text)
            rdata = tokens[1:] if first.text.upper() == "CAA" else tokens
            data.caa.setdefault(owner, []).append(parse_caa_rdata(rdata, line.number))
            data._touch(owner)
            continue
        if line.blank_owner:
            if last_owner is None:
                raise ZoneParseError(line.number, "record with a blank owner but no previous owner")
            owner, rest = last_owner, tokens
        else:
            owner, rest = _name(first.text, current_origin, line.number), tokens[1:]
        last_owner = owner
        idx = 0
        while (
            idx < len(rest)
            and idx < 2
            and not rest[idx].quoted
            and (_TTL_RE.match(rest[idx].text) or rest[idx].text.upper() in _CLASSES)
        ):
            idx += 1
        if idx >= len(rest):
            raise ZoneParseError(line.number, "missing record type")
        rtype = rest[idx].text.upper()
        rdata = rest[idx + 1 :]
        data._touch(owner)
        if rtype in ("CAA", "TYPE257"):
            data.caa.setdefault(owner, []).append(parse_caa_rdata(rdata, line.number))
        elif rtype == "CNAME":
            if len(rdata) != 1:
                raise ZoneParseError(line.number, "a CNAME record needs one target name")
            target = _name(rdata[0].text, current_origin, line.number)
            if data.cnames.get(owner, target) != target:
                raise ZoneParseError(line.number, f"{owner} has more than one CNAME")
            data.cnames[owner] = target
    for owner in data.cnames:
        if owner in data.caa:
            raise ZoneParseError(1, f"{owner} has both a CNAME and CAA records")
    return data


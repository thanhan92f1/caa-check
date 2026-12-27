from __future__ import annotations

import pytest

from caa_check.presentation import ZoneParseError, parse_rdata, parse_zone
from caa_check.records import CAARecord


def test_bare_rdata() -> None:
    assert parse_rdata('0 issue "letsencrypt.org"') == CAARecord(0, "issue", "letsencrypt.org")


def test_unquoted_value_and_uppercase_tag() -> None:
    assert parse_rdata("128 ISSUE letsencrypt.org") == CAARecord(128, "ISSUE", "letsencrypt.org")


def test_escapes_in_quoted_value() -> None:
    record = parse_rdata(r'0 iodef "mailto:a\"b\\c\064example.com"')
    assert record.value == 'mailto:a"b\\c@example.com'


def test_empty_value() -> None:
    assert parse_rdata('0 issue ";"').value == ";"
    assert parse_rdata('0 issue ""').value == ""


def test_generic_rdata() -> None:
    # 0 issue "ca.example"
    record = parse_rdata(r"\# 17 00 05 6973737565 63612e6578616d706c65")
    assert record == CAARecord(0, "issue", "ca.example")


@pytest.mark.parametrize(
    "text",
    [
        "0 issue",
        '0 issue "a" "b"',
        '256 issue "a"',
        'x issue "a"',
        '"0" issue "a"',
        '0 "" "a"',
        r"\# 3 00 05",
        r"\# 2 zz",
        r"\# x 00",
        r"\# 4 00 05 69 73",
        '0 issue "unterminated',
        '0 issue "a\\999"',
        "0 issue (a",
        "0 issue a)",
        '0 issue a"b"',
        "0 issue a\\",
    ],
)
def test_bad_rdata(text: str) -> None:
    with pytest.raises(ZoneParseError):
        parse_rdata(text)


def test_parse_rdata_requires_one_record() -> None:
    with pytest.raises(ZoneParseError, match="exactly one"):
        parse_rdata('0 issue "a"\n0 issue "b"\n')


ZONE = """\
$ORIGIN example.com.
$TTL 3600
@        IN  CAA  0 issue "letsencrypt.org"   ; main CA
         IN  CAA  0 iodef "mailto:security@example.com"
www      300 CNAME cdn.example.net.
mail     IN 300 A 192.0.2.10
shop     CAA ( 128
               issue "pki.goog" )
legacy.example.com. TYPE257 \\# 17 00 05 6973737565 63612e6578616d706c65
"""


def test_zone_snippet() -> None:
    zone = parse_zone(ZONE)
    assert zone.origin == "example.com"
    assert zone.caa["example.com"] == [
        CAARecord(0, "issue", "letsencrypt.org"),
        CAARecord(0, "iodef", "mailto:security@example.com"),
    ]
    assert zone.cnames == {"www.example.com": "cdn.example.net"}
    assert zone.caa["shop.example.com"] == [CAARecord(128, "issue", "pki.goog")]
    assert zone.caa["legacy.example.com"] == [CAARecord(0, "issue", "ca.example")]
    assert zone.owners[:3] == ["example.com", "www.example.com", "mail.example.com"]


def test_origin_argument_and_relative_names() -> None:
    zone = parse_zone('sub CAA 0 issue "ca.example"\n', origin="example.org")
    assert "sub.example.org" in zone.caa


def test_relative_names_without_origin_are_absolute() -> None:
    zone = parse_zone('example.net CAA 0 issue ";"\n')
    assert "example.net" in zone.caa


def test_bare_records_use_default_owner() -> None:
    text = '0 issue "ca.example"\nCAA 0 iodef "mailto:x@example.com"\n'
    zone = parse_zone(text, None, "Example.COM.")
    assert len(zone.caa["example.com"]) == 2


def test_bare_records_need_an_owner() -> None:
    with pytest.raises(ZoneParseError, match="no owner"):
        parse_zone('0 issue "ca.example"\n')


def test_numeric_owner_is_not_mistaken_for_bare_rdata() -> None:
    text = "1 IN PTR host.example.\n2 PTR host.example.\n"
    zone = parse_zone(text, origin="2.0.192.in-addr.arpa")
    assert zone.caa == {}
    assert zone.owners == ["1.2.0.192.in-addr.arpa", "2.2.0.192.in-addr.arpa"]


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("$INCLUDE other.zone\n", "unsupported directive"),
        ("$ORIGIN\n", "$ORIGIN"),
        ('  IN CAA 0 issue "x"\n', "no previous owner"),
        ("@ CAA 0 issue x\n", "no origin"),
        ("www.example.com.\n", "missing record type"),
        ("www.example.com. CNAME a.example. b.example.\n", "one target"),
        (
            "www.example.com. CNAME a.example.\nwww.example.com. CNAME b.example.\n",
            "more than one",
        ),
        ('www.example.com. CNAME a.example.\nwww.example.com. CAA 0 issue "x"\n', "both"),
        ("bad..name. CAA 0 issue x\n", "empty label"),
        ('x.example. CAA 0 issue "a\nb"\n', "unterminated"),
    ],
)
def test_zone_errors(text: str, fragment: str) -> None:
    with pytest.raises(ZoneParseError, match=fragment.replace("$", r"\$")):
        parse_zone(text)


def test_error_carries_line_number() -> None:
    with pytest.raises(ZoneParseError) as info:
        parse_zone('a.example. CAA 0 issue "x"\n\nb.example. CAA 999 issue "x"\n')
    assert info.value.line == 3

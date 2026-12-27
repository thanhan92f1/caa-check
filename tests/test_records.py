from __future__ import annotations

import pytest

from caa_check.records import (
    CAARecord,
    Parameter,
    iodef_scheme,
    is_issuer_domain_name,
    parse_issue_value,
    parse_validation_methods,
)


def test_simple_issuer() -> None:
    value = parse_issue_value("letsencrypt.org")
    assert value.issuer == "letsencrypt.org"
    assert value.parameters == ()
    assert not value.malformed


def test_issuer_is_lower_cased_and_whitespace_trimmed() -> None:
    assert parse_issue_value(" \tLetsEncrypt.ORG  ").issuer == "letsencrypt.org"


@pytest.mark.parametrize("raw", ["", ";", "  ;  ", "; accounturi=https://example.com/acct/1"])
def test_empty_issuer_authorizes_nobody(raw: str) -> None:
    value = parse_issue_value(raw)
    assert value.issuer is None
    assert not value.malformed


def test_parameters_are_parsed() -> None:
    value = parse_issue_value(
        "letsencrypt.org; accounturi=https://acme-v02.example.org/acct/42 ;"
        " validationmethods=dns-01,http-01"
    )
    assert value.issuer == "letsencrypt.org"
    assert value.parameters == (
        Parameter("accounturi", "https://acme-v02.example.org/acct/42"),
        Parameter("validationmethods", "dns-01,http-01"),
    )
    assert value.values("ACCOUNTURI") == ["https://acme-v02.example.org/acct/42"]


def test_whitespace_around_equals_is_allowed() -> None:
    value = parse_issue_value("ca.example.net; policy = ev")
    assert value.parameters == (Parameter("policy", "ev"),)


def test_trailing_semicolon_without_parameters_is_valid() -> None:
    value = parse_issue_value("ca.example.net;")
    assert value.issuer == "ca.example.net"
    assert not value.malformed


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("ca.example.net; a=1;", "stray"),
        ("ca.example.net; a=1;; b=2", "stray"),
        ("ca.example.net; novalue", "no '='"),
        ("ca.example.net; =x", "invalid parameter tag"),
        ("ca.example.net; bad_tag=x", "invalid parameter tag"),
        ("ca.example.net; a=two words", "invalid value"),
        ("ca.example.net; a=caf\xe9", "invalid value"),
        ("ca example.net", "invalid issuer"),
        ("-ca.example.net", "invalid issuer"),
        ("ca..example.net", "invalid issuer"),
        ("ca_1.example.net", "invalid issuer"),
        ("http://ca.example.net", "invalid issuer"),
    ],
)
def test_malformed_values(raw: str, fragment: str) -> None:
    value = parse_issue_value(raw)
    assert value.malformed
    assert value.error is not None
    assert fragment in value.error


def test_trailing_dot_is_malformed_but_issuer_is_reported() -> None:
    value = parse_issue_value("letsencrypt.org.")
    assert value.malformed
    assert value.issuer == "letsencrypt.org"
    assert value.error is not None
    assert "trailing dot" in value.error


def test_empty_parameter_value_is_allowed() -> None:
    value = parse_issue_value("ca.example.net; flag=")
    assert value.parameters == (Parameter("flag", ""),)


def test_issuer_domain_name_grammar() -> None:
    assert is_issuer_domain_name("a--b.example")
    assert is_issuer_domain_name("pki.goog")
    assert not is_issuer_domain_name("a-.example")
    assert not is_issuer_domain_name("")


def test_validation_methods() -> None:
    assert parse_validation_methods("dns-01,HTTP-01") == ("dns-01", "http-01")
    assert parse_validation_methods("ca-example-method") == ("ca-example-method",)
    assert parse_validation_methods("") is None
    assert parse_validation_methods("dns-01, http-01") is None
    assert parse_validation_methods("dns-01,") is None


def test_iodef_scheme() -> None:
    assert iodef_scheme("mailto:security@example.com") == "mailto"
    assert iodef_scheme(" HTTPS://example.com/caa") == "https"
    assert iodef_scheme("security@example.com") is None


def test_record_properties() -> None:
    record = CAARecord(128, "ISSUE", "letsencrypt.org")
    assert record.critical
    assert record.tag_key == "issue"
    assert record.reserved_flags == 0
    assert record.tag_is_valid
    assert not CAARecord(0, "tbs", "x").critical
    assert CAARecord(1, "issue", "x").reserved_flags == 1
    assert not CAARecord(0, "is-sue", "x").tag_is_valid
    assert not CAARecord(0, "a" * 16, "x").tag_is_valid


def test_record_flags_range() -> None:
    with pytest.raises(ValueError, match=r"0\.\.255"):
        CAARecord(256, "issue", "x")


def test_to_text_escapes() -> None:
    record = CAARecord(0, "iodef", 'a"b\\c\x01\xe9')
    assert record.to_text() == '0 iodef "a\\"b\\\\c\\001\\233"'
    assert CAARecord(0, "issue", "\u20ac").to_text() == '0 issue "\\226\\130\\172"'

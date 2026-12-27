from __future__ import annotations

import pytest

from caa_check.cas import (
    KNOWN_CAS,
    all_ca_domains,
    ca_names_for,
    edit_distance,
    resolve_ca,
    suggest_ca_domain,
)
from caa_check.records import is_issuer_domain_name


def test_builtin_identifiers_are_valid_issuer_names() -> None:
    for domains in KNOWN_CAS.values():
        assert domains
        for domain in domains:
            assert is_issuer_domain_name(domain), domain
            assert domain == domain.lower()


def test_well_known_identifiers_present() -> None:
    known = all_ca_domains()
    for domain in ("letsencrypt.org", "sectigo.com", "digicert.com", "pki.goog"):
        assert domain in known


def test_resolve_ca() -> None:
    assert resolve_ca("letsencrypt") == ("letsencrypt.org",)
    assert resolve_ca("LE") == ("letsencrypt.org",)
    assert resolve_ca("zerossl") == KNOWN_CAS["sectigo"]
    assert resolve_ca("Ca.Example.NET.") == ("ca.example.net",)
    with pytest.raises(ValueError, match="neither"):
        resolve_ca("not a domain")


def test_ca_names_for() -> None:
    assert ca_names_for("comodoca.com") == ["sectigo"]
    assert ca_names_for("ca.example.net") == []


@pytest.mark.parametrize(
    ("a", "b", "dist"),
    [
        ("", "", 0),
        ("abc", "", 3),
        ("kitten", "sitting", 3),
        ("letsencrpyt", "letsencrypt", 1),
        ("issue", "isseu", 1),
        # optimal string alignment: no edits inside a transposed pair
        ("ca", "abc", 3),
    ],
)
def test_edit_distance(a: str, b: str, dist: int) -> None:
    assert edit_distance(a, b) == dist
    assert edit_distance(b, a) == dist


@pytest.mark.parametrize(
    ("typo", "expected"),
    [
        ("letsencrpyt.org", "letsencrypt.org"),
        ("lets-encrypt.org", "letsencrypt.org"),
        ("letsencrypt.com", "letsencrypt.org"),
        ("letsencypt.org", "letsencrypt.org"),
        ("pki.google.com", "pki.goog"),
        ("digicert.co", "digicert.com"),
        ("sectigo.co", "sectigo.com"),
        ("globalsing.com", "globalsign.com"),
    ],
)
def test_suggestions(typo: str, expected: str) -> None:
    assert suggest_ca_domain(typo) == expected


@pytest.mark.parametrize("domain", ["letsencrypt.org", "ca.example.net", "example.com", "x.test"])
def test_no_suggestion(domain: str) -> None:
    assert suggest_ca_domain(domain) is None

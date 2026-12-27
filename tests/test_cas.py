from __future__ import annotations

import pytest

from caa_check.cas import (
    ALIASES,
    CA_ALIASES,
    COMMON_MISTAKES,
    all_ca_domains,
    ca_names_for,
    edit_distance,
    known_cas,
    load_data,
    resolve_ca,
    suggest_ca_domain,
)


def test_aliases_point_at_ccadb_organizations() -> None:
    organizations = load_data().organizations
    for name, members in CA_ALIASES.items():
        assert members, name
        for org in members:
            assert org in organizations, f"{name}: {org!r} not in the CCADB data"
        assert known_cas()[name], name
    for alias, target in ALIASES.items():
        assert target in CA_ALIASES, alias


def test_common_mistakes_point_at_real_identifiers() -> None:
    known = all_ca_domains()
    for typo, target in COMMON_MISTAKES.items():
        assert target in known, target
        assert typo not in known, typo


@pytest.mark.parametrize(
    ("name", "domain"),
    [
        ("letsencrypt", "letsencrypt.org"),
        ("google", "pki.goog"),
        ("sectigo", "sectigo.com"),
        ("digicert", "digicert.com"),
        ("globalsign", "globalsign.com"),
        ("amazon", "amazontrust.com"),
        ("zerossl", "sectigo.com"),
    ],
)
def test_well_known_identifiers(name: str, domain: str) -> None:
    assert domain in known_cas()[name]
    assert domain in resolve_ca(name)


def test_resolve_ca() -> None:
    assert resolve_ca("letsencrypt") == ("letsencrypt.org",)
    assert resolve_ca("LE") == ("letsencrypt.org",)
    assert resolve_ca("Internet Security Research Group") == ("letsencrypt.org",)
    assert resolve_ca("Ca.Example.NET.") == ("ca.example.net",)
    with pytest.raises(ValueError, match="neither"):
        resolve_ca("not a domain")


def test_ca_names_for() -> None:
    assert "sectigo" in ca_names_for("comodoca.com")
    assert ca_names_for("letsencrypt.org") == ["letsencrypt"]
    assert ca_names_for("ca.example.net") == []
    unaliased = next(
        d for d in sorted(all_ca_domains()) if not any(d in v for v in known_cas().values())
    )
    names = ca_names_for(unaliased)
    assert 1 <= len(names) <= 3
    assert all(n in load_data().organizations for n in names)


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

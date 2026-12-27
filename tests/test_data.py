"""Consistency checks for the bundled CCADB snapshot."""

from __future__ import annotations

import datetime as dt
import json
from importlib import resources

from caa_check.cas import DATA_RESOURCE, load_data
from caa_check.ccadb import SOURCE_URL, Table, render
from caa_check.records import is_issuer_domain_name


def raw_text() -> str:
    return resources.files("caa_check").joinpath(DATA_RESOURCE).read_text(encoding="utf-8")


def test_metadata() -> None:
    data = load_data()
    assert data.source == SOURCE_URL
    retrieved = dt.date.fromisoformat(data.retrieved)
    assert dt.date(2026, 1, 1) <= retrieved <= dt.date.today() + dt.timedelta(days=1)


def test_organizations_are_well_formed() -> None:
    organizations = load_data().organizations
    assert len(organizations) > 100
    assert list(organizations) == sorted(organizations)
    for org, domains in organizations.items():
        assert org == org.strip()
        assert org
        assert domains, org
        assert list(domains) == sorted(set(domains)), org
        for domain in domains:
            assert domain == domain.lower(), domain
            assert is_issuer_domain_name(domain), domain


def test_rejected_tokens_are_not_identifiers() -> None:
    for token in load_data().rejected:
        assert not is_issuer_domain_name(token.lower().rstrip("."))


def test_file_is_in_generator_format() -> None:
    raw = json.loads(raw_text())
    assert set(raw) == {"source", "retrieved", "organizations", "rejected"}
    table = Table(organizations=raw["organizations"], rejected=raw["rejected"])
    assert render(table, raw["retrieved"]) == raw_text()

from __future__ import annotations

import json
from pathlib import Path

import pytest

from caa_check.ccadb import (
    SOURCE_URL,
    main,
    organization_of,
    parse_report,
    subject_attributes,
    update,
)

HEADER = (
    '"Subject","Subject Key Identifier (Hex)","Intermediate Certificate",'
    '"Recognized CAA Domains",\n'
)
REPORT = (
    "\ufeff"
    + HEADER
    + '"CN=Example R1; O=Example CA Ltd; C=XX","AA","Example R1","ca.example, CA.Example.net"\n'
    + '"CN=Example R2; O=Example CA Ltd; C=XX","BB","Example R2","ca.example,ca2.example ,"\n'
    + '"OU=Public CA - G2; O=; C=XX","CC","Public CA - G2","N/A"\n'
    + '"OU=Public CA - G3; C=XX","DD","Public CA - G3","pki.example.org."\n'
    + '"C=XX","EE","Bare Name","bare.example"\n'
    + '"CN=Empty; O=Empty Org","FF","Empty",""\n'
)


def test_subject_parsing() -> None:
    attrs = subject_attributes("CN=Example R1; O=Example CA Ltd; O=Second; C=XX")
    assert attrs == {"CN": "Example R1", "O": "Example CA Ltd", "C": "XX"}
    assert organization_of("CN=a; O=Org") == "Org"
    assert organization_of("OU=Unit; CN=a") == "Unit"
    assert organization_of("CN=a") == "a"
    assert organization_of("C=XX", " Fallback ") == "Fallback"
    assert organization_of("") == ""


def test_parse_report() -> None:
    table = parse_report(REPORT)
    assert table.organizations == {
        "Bare Name": ["bare.example"],
        "Example CA Ltd": ["ca.example", "ca.example.net", "ca2.example"],
        "Public CA - G3": ["pki.example.org"],
    }
    assert table.rejected == ["N/A"]


def test_missing_column() -> None:
    with pytest.raises(ValueError, match="Recognized CAA Domains"):
        parse_report('"Subject","Other"\n"CN=a","b"\n')


def test_update_writes_and_keeps_date(tmp_path: Path) -> None:
    report = tmp_path / "report.csv"
    report.write_text(REPORT, encoding="utf-8")
    out = tmp_path / "data" / "ids.json"
    assert update(report, out, today="2026-01-02")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["source"] == SOURCE_URL
    assert data["retrieved"] == "2026-01-02"
    assert not update(report, out, today="2026-02-03")
    assert json.loads(out.read_text(encoding="utf-8"))["retrieved"] == "2026-01-02"
    report.write_text(REPORT + '"CN=New; O=New Org","GG","New","new.example"\n', encoding="utf-8")
    assert update(report, out, today="2026-03-04")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["retrieved"] == "2026-03-04"
    assert data["organizations"]["New Org"] == ["new.example"]


def test_update_rejects_empty_report(tmp_path: Path) -> None:
    report = tmp_path / "report.csv"
    report.write_text(HEADER, encoding="utf-8")
    with pytest.raises(ValueError, match="no CAA identifiers"):
        update(report, tmp_path / "out.json")


def test_main(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = tmp_path / "report.csv"
    report.write_text(REPORT, encoding="utf-8")
    out = tmp_path / "ids.json"
    assert main([str(report), str(out)]) == 0
    assert "updated" in capsys.readouterr().out
    assert main([str(report), str(out)]) == 0
    assert "unchanged" in capsys.readouterr().out
    assert main([]) == 2

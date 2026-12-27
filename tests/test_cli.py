from __future__ import annotations

import io
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from caa_check import __version__
from caa_check.cli import (
    EXIT_CONDITIONAL,
    EXIT_DNS_ERROR,
    EXIT_FORBIDDEN,
    EXIT_OK,
    EXIT_USAGE,
    main,
)
from caa_check.resolver import DNSLookupError, Resolver, StaticResolver
from tests.helpers import rrset

ACCOUNT = "https://acme-v02.api.letsencrypt.org/acme/acct/42"

RESOLVER = StaticResolver(
    caa={
        "example.com": rrset(
            '0 issue "letsencrypt.org"',
            f'0 issue "pki.goog; accounturi={ACCOUNT}"',
            '0 issuewild ";"',
            '0 iodef "mailto:security@example.com"',
        ),
        "cdn.example.net": rrset('0 issue "sectigo.com"'),
    },
    cnames={"shop.example.com": "cdn.example.net"},
    authenticated=True,
    failures={"broken.example.com": "SERVFAIL"},
)


def factory(nameservers: Sequence[str], timeout: float) -> Resolver:
    assert timeout > 0
    return RESOLVER


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv, resolver_factory=factory)
    out, err = capsys.readouterr()
    return code, out, err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(["--version"])
    assert info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_check_allowed_text(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "www.example.com", "--ca", "letsencrypt.org"], capsys)
    assert code == EXIT_OK
    assert "Verdict:   ALLOWED" in out
    assert "Relevant:  example.com (inherited from ancestor)" in out
    assert "DNSSEC:    authenticated (AD)" in out
    assert "CAA www.example.com: NXDOMAIN, AD, 0 records" in out
    out.encode("ascii")


def test_check_forbidden(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "example.com", "--ca", "digicert"], capsys)
    assert code == EXIT_FORBIDDEN
    assert "Verdict:   FORBIDDEN" in out


def test_check_wildcard_forbidden(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "*.example.com", "--ca", "letsencrypt"], capsys)
    assert code == EXIT_FORBIDDEN
    assert "issuewild properties present" in out
    code, _, _ = run(["check", "example.com", "--wildcard", "--ca", "letsencrypt"], capsys)
    assert code == EXIT_FORBIDDEN


def test_check_conditional_and_account(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "example.com", "--ca", "google"], capsys)
    assert code == EXIT_CONDITIONAL
    assert "Conditions:" in out
    code, out, _ = run(
        ["check", "example.com", "--ca", "pki.goog", "--account-uri", ACCOUNT, "--method",
         "dns-01"],
        capsys,
    )
    assert code == EXIT_OK
    assert f"Account:   {ACCOUNT}" in out
    assert "Method:    dns-01" in out


def test_check_json(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        ["check", "shop.example.com", "--ca", "sectigo", "--format", "json"], capsys
    )
    assert code == EXIT_OK
    data = json.loads(out)
    assert data["verdict"] == "allowed"
    assert data["relevant_rrset"]["owner"] == "cdn.example.net"
    assert data["relevant_rrset"]["cname_chain"] == ["cdn.example.net"]
    assert data["dnssec_authenticated"] is True
    assert "sectigo.com" in data["request"]["ca"]
    assert data["authorization"]["issuers"] == [{"issuer": "sectigo.com", "parameters": {}}]
    assert data["trace"]


def test_check_without_ca_summarizes(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "example.com"], capsys)
    assert code == EXIT_OK
    assert "May issue: letsencrypt.org, pki.goog (accounturi=" in out
    assert "Verdict" not in out
    code, out, _ = run(["check", "*.example.com"], capsys)
    assert "May issue: no CA [wildcard, governed by issuewild]" in out
    code, out, _ = run(["check", "example.org"], capsys)
    assert "May issue: any CA" in out
    assert "Relevant:  none" in out


def test_check_dns_error(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["check", "broken.example.com", "--ca", "letsencrypt"], capsys)
    assert code == EXIT_DNS_ERROR
    assert "Verdict:   ERROR" in out
    assert "SERVFAIL" in out
    code, out, _ = run(["check", "broken.example.com", "--format", "json"], capsys)
    assert code == EXIT_DNS_ERROR
    data = json.loads(out)
    assert data["error"]
    assert data["verdict"] == "error"
    assert "authorization" not in data


def test_resolver_construction_error(capsys: pytest.CaptureFixture[str]) -> None:
    def failing(nameservers: Sequence[str], timeout: float) -> Resolver:
        raise DNSLookupError("no resolver")

    assert main(["check", "example.com"], resolver_factory=failing) == EXIT_DNS_ERROR
    assert "no resolver" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "a..example.com"],
        ["check", "example.com", "--ca", "not a domain"],
        ["check", "example.com", "--method", "dns-01"],
        ["explain", "does-not-exist.zone"],
    ],
)
def test_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(argv, capsys)
    assert code == EXIT_USAGE
    assert err.startswith("caa-check: error:")


def test_lint_live(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["lint", "example.com"], capsys)
    assert code == EXIT_OK
    assert "Findings:\n  none" in out
    code, out, _ = run(["lint", "example.com", "--wildcard"], capsys)
    assert code == EXIT_FORBIDDEN
    assert "wildcard-forbidden" in out
    code, _, _ = run(["lint", "broken.example.com"], capsys)
    assert code == EXIT_DNS_ERROR


def test_lint_zone_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zone = tmp_path / "example.zone"
    zone.write_text(
        '$ORIGIN example.com.\n@ CAA 0 issue "letsencrpyt.org"\n@ CAA 0 tbs "x"\n',
        encoding="utf-8",
    )
    code, out, _ = run(["lint", "example.com", "--zone", str(zone)], capsys)
    assert code == EXIT_OK
    assert "[warning] issuer-typo" in out
    assert "dnssec-unauthenticated" not in out
    code, out, _ = run(["lint", "example.com", "--zone", str(zone), "--strict", "--format",
                        "json"], capsys)
    assert code == EXIT_FORBIDDEN
    data = json.loads(out)
    assert data["summary"]["warning"] >= 2
    assert {f["code"] for f in data["findings"]} >= {"issuer-typo", "unknown-tag", "missing-iodef"}


def test_lint_zone_parse_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zone = tmp_path / "bad.zone"
    zone.write_text('example.com. CAA 300 issue "x"\n', encoding="utf-8")
    code, _, err = run(["lint", "example.com", "--zone", str(zone)], capsys)
    assert code == EXIT_USAGE
    assert "line 1" in err


def test_explain_stdin_bare_records(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO('0 issue "letsencrypt.org"\n0 issuewild ";"\n'))
    code, out, _ = run(["explain", "--ca", "letsencrypt.org", "--wildcard"], capsys)
    assert code == EXIT_FORBIDDEN
    assert "evaluating *.example.com" in out
    assert "DNSSEC:    unknown (offline input)" in out


def test_explain_named_and_lint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO('128 tbs "x"\n0 issue "letsencrypt.org"\n'))
    code, out, _ = run(
        ["explain", "-", "--name", "www.example.net", "--ca", "letsencrypt", "--lint"], capsys
    )
    assert code == EXIT_FORBIDDEN
    assert "critical-unknown-tag" in out
    assert "dnssec-unauthenticated" not in out
    assert "Name:      www.example.net" in out


def test_explain_zone_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zone = tmp_path / "example.zone"
    zone.write_text(
        "$ORIGIN example.com.\n"
        '@ CAA 0 issue "letsencrypt.org; validationmethods=dns-01"\n'
        "www CNAME cdn.example.net.\n",
        encoding="utf-8",
    )
    code, out, _ = run(["explain", str(zone), "--ca", "letsencrypt", "--format", "json"], capsys)
    assert code == EXIT_CONDITIONAL
    data = json.loads(out)
    assert data["name"] == "example.com"
    assert data["verdict"] == "conditional"
    assert data["dnssec_authenticated"] is None
    code, out, _ = run(
        ["explain", str(zone), "--name", "www.example.com", "--ca", "letsencrypt", "--method",
         "dns-01"],
        capsys,
    )
    assert code == EXIT_OK
    assert "CNAME cdn.example.net" in out


def test_explain_empty_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("; nothing here\n"))
    code, _, err = run(["explain"], capsys)
    assert code == EXIT_USAGE
    assert "no records" in err


def test_cas(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["cas"], capsys)
    assert code == EXIT_OK
    assert "letsencrypt: letsencrypt.org\n" in out
    assert "AllCAAIdentifiersReportCSVV2" in out
    assert "may be stale" in out
    code, out, _ = run(["cas", "--all"], capsys)
    assert code == EXIT_OK
    assert "Internet Security Research Group: letsencrypt.org\n" in out


def test_ca_by_organization_name(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, _ = run(["check", "example.com", "--ca", "internet security research group"], capsys)
    assert code == EXIT_OK

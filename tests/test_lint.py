from __future__ import annotations

from caa_check.discovery import Discovery, discover, parse_target
from caa_check.lint import Finding, Severity, lint
from caa_check.resolver import StaticResolver
from tests.helpers import rrset

GOOD = [
    '0 issue "letsencrypt.org"',
    '0 issuewild ";"',
    '0 iodef "mailto:security@example.com"',
]


def run(
    records: list[str],
    *,
    wildcard: bool = False,
    name: str = "example.com",
    authenticated: bool = True,
) -> list[Finding]:
    resolver = StaticResolver(caa={"example.com": rrset(*records)}, authenticated=authenticated)
    return lint(discover(parse_target(name), resolver), wildcard_needed=wildcard)


def codes(findings: list[Finding]) -> set[str]:
    return {f.code for f in findings}


def by_code(findings: list[Finding], code: str) -> Finding:
    return next(f for f in findings if f.code == code)


def test_clean_configuration() -> None:
    assert run(GOOD) == []


def test_missing_iodef_is_info() -> None:
    findings = run(GOOD[:2])
    assert by_code(findings, "missing-iodef").severity is Severity.INFO


def test_iodef_schemes() -> None:
    assert codes(run([*GOOD[:2], '0 iodef "https://example.com/caa"'])) == set()
    http = run([*GOOD[:2], '0 iodef "http://example.com/caa"'])
    assert by_code(http, "iodef-scheme").severity is Severity.WARNING
    assert "unencrypted" in by_code(http, "iodef-scheme").message
    ftp = run([*GOOD[:2], '0 iodef "ftp://example.com/caa"'])
    assert "mailto: and https:" in by_code(ftp, "iodef-scheme").message
    no_url = run([*GOOD[:2], '0 iodef "security@example.com"'])
    assert by_code(no_url, "iodef-invalid").severity is Severity.ERROR
    assert "iodef-invalid" in codes(run([*GOOD[:2], '0 iodef "mailto:"']))


def test_wildcard_needed_but_forbidden() -> None:
    findings = run(GOOD, wildcard=True)
    assert by_code(findings, "wildcard-forbidden").severity is Severity.ERROR
    findings = run(['0 issue ";"', GOOD[2]], wildcard=True)
    assert "wildcard-forbidden" in codes(findings)


def test_wildcard_target_implies_wildcard_needed() -> None:
    assert "wildcard-forbidden" in codes(run(GOOD, name="*.example.com"))


def test_issuewild_absent() -> None:
    findings = run([GOOD[0], GOOD[2]], wildcard=True)
    assert "issuewild-absent" in codes(findings)
    assert "wildcard-forbidden" not in codes(findings)
    findings = run([GOOD[0], GOOD[2]])
    assert 'issuewild ";"' in by_code(findings, "issuewild-absent").message


def test_issuewild_without_issue() -> None:
    findings = run(['0 issuewild "letsencrypt.org"', GOOD[2]])
    assert by_code(findings, "issuewild-without-issue").severity is Severity.WARNING


def test_issuance_forbidden_info() -> None:
    assert "issuance-forbidden" in codes(run(['0 issue ";"', GOOD[2]]))


def test_duplicates() -> None:
    findings = run([*GOOD, '0 issue "LetsEncrypt.org"'])
    assert by_code(findings, "duplicate-record").severity is Severity.WARNING
    findings = run([*GOOD, '0 iodef "mailto:security@example.com"'])
    assert "duplicate-record" in codes(findings)
    distinct = run([*GOOD, '0 issue "letsencrypt.org; validationmethods=dns-01"'])
    assert "duplicate-record" not in codes(distinct)


def test_contradicting_records() -> None:
    findings = run([*GOOD, '0 issue ";"'])
    assert by_code(findings, "contradicting-records").severity is Severity.WARNING


def test_unknown_tags() -> None:
    findings = run([*GOOD, '0 tbs "x"'])
    assert by_code(findings, "unknown-tag").severity is Severity.WARNING
    findings = run([*GOOD, '0 isue "pki.goog"'])
    assert "did you mean 'issue'" in by_code(findings, "tag-typo").message
    assert codes(run([*GOOD, '0 contactemail "hostmaster@example.com"'])) == set()


def test_critical_unknown_tag() -> None:
    findings = run([*GOOD, '128 tbs "x"'])
    assert by_code(findings, "critical-unknown-tag").severity is Severity.ERROR
    assert findings[0].severity is Severity.ERROR
    registered = run([*GOOD, '128 contactemail "hostmaster@example.com"'])
    assert by_code(registered, "critical-unknown-tag").severity is Severity.WARNING
    typo = run([*GOOD, '128 isssue "x"'])
    assert "did you mean 'issue'" in by_code(typo, "critical-unknown-tag").message


def test_invalid_tag_reserved_flags_and_case() -> None:
    findings = run([*GOOD, '0 is-sue "x"'])
    assert by_code(findings, "invalid-tag").severity is Severity.ERROR
    findings = run([*GOOD[1:], '1 issue "letsencrypt.org"'])
    assert by_code(findings, "reserved-flags").severity is Severity.WARNING
    findings = run(['0 ISSUE "letsencrypt.org"', *GOOD[1:]])
    assert by_code(findings, "tag-case").severity is Severity.INFO


def test_malformed_and_issuer_checks() -> None:
    findings = run(['0 issue "letsencrypt.org."', *GOOD[1:]])
    assert "trailing dot" in by_code(findings, "malformed-value").message
    findings = run(['0 issue "letsencrpyt.org"', *GOOD[1:]])
    assert "'letsencrypt.org' (letsencrypt)" in by_code(findings, "issuer-typo").message
    findings = run(['0 issue "ca.example.net"', *GOOD[1:]])
    assert by_code(findings, "unknown-issuer").severity is Severity.INFO


def test_parameter_checks() -> None:
    base = GOOD[1:]
    acct = "https://acme-v02.api.letsencrypt.org/acme/acct/1"
    assert codes(run([f'0 issue "letsencrypt.org; accounturi={acct}"', *base])) == set()
    findings = run(['0 issue "letsencrypt.org; accounturi=acct-1"', *base])
    assert "accounturi-format" in codes(findings)
    findings = run([f'0 issue "letsencrypt.org; accounturi={acct}; accounturi={acct}"', *base])
    assert by_code(findings, "duplicate-parameter").severity is Severity.ERROR
    findings = run([f'0 issue "letsencrypt.org; AccountUri={acct}"', *base])
    assert "parameter-case" in codes(findings)
    findings = run(['0 issue "letsencrypt.org; policy=ev"', *base])
    assert by_code(findings, "unknown-parameter").severity is Severity.INFO
    findings = run(['0 issue "letsencrypt.org; validationmethods=dns-01,ca-email"', *base])
    assert codes(findings) == set()
    findings = run(['0 issue "letsencrypt.org; validationmethods=dns-1"', *base])
    assert "unknown-validation-method" in codes(findings)
    findings = run(['0 issue "letsencrypt.org; validationmethods=dns-01,"', *base])
    assert by_code(findings, "invalid-validationmethods").severity is Severity.ERROR


def test_dnssec_and_discovery_notes() -> None:
    findings = run(GOOD, authenticated=False)
    assert by_code(findings, "dnssec-unauthenticated").severity is Severity.INFO
    findings = run(GOOD, name="www.example.com")
    assert "example.com" in by_code(findings, "inherited").message
    resolver = StaticResolver(
        caa={"cdn.example.net": rrset(*GOOD)},
        cnames={"www.example.com": "cdn.example.net"},
        authenticated=True,
    )
    findings = lint(discover(parse_target("www.example.com"), resolver))
    assert "www.example.com -> cdn.example.net" in by_code(findings, "via-cname").message


def test_no_caa_and_lookup_failure() -> None:
    findings = lint(discover(parse_target("example.com"), StaticResolver(authenticated=True)))
    assert codes(findings) == {"no-caa"}
    broken = StaticResolver(failures={"example.com": "SERVFAIL"})
    findings = lint(discover(parse_target("example.com"), broken))
    assert codes(findings) == {"lookup-failed"}
    assert codes(lint(Discovery(parse_target("example.com")))) == {"no-caa"}

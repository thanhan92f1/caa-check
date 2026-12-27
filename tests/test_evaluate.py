from __future__ import annotations

from caa_check.evaluate import Request, Verdict, evaluate, summarize
from tests.helpers import rrset

LE = frozenset({"letsencrypt.org"})
ACCOUNT = "https://acme-v02.api.letsencrypt.org/acme/acct/123456"


def ask(
    records: list[str],
    *,
    wildcard: bool = False,
    account_uri: str | None = None,
    method: str | None = None,
    known_tags: frozenset[str] | None = None,
) -> Verdict:
    request = Request(
        ca_domains=LE,
        wildcard=wildcard,
        account_uri=account_uri,
        method=method,
        known_tags=known_tags or frozenset({"issue", "issuewild", "iodef"}),
    )
    return evaluate(rrset(*records), request).verdict


def test_empty_rrset_allows_everyone() -> None:
    decision = evaluate([], Request(ca_domains=LE))
    assert decision.verdict is Verdict.ALLOWED
    assert "empty" in decision.trace[0]


def test_issuer_match() -> None:
    decision = evaluate(rrset('0 issue "letsencrypt.org"'), Request(ca_domains=LE))
    assert decision.verdict is Verdict.ALLOWED
    assert decision.authorized_by == rrset('0 issue "letsencrypt.org"')


def test_issuer_match_is_case_insensitive() -> None:
    assert ask(['0 ISSUE "LetsEncrypt.Org"']) is Verdict.ALLOWED


def test_other_ca_is_forbidden() -> None:
    decision = evaluate(rrset('0 issue "pki.goog"'), Request(ca_domains=LE))
    assert decision.verdict is Verdict.FORBIDDEN
    assert any("not the requested CA" in line for line in decision.trace)


def test_any_of_several_issue_records() -> None:
    assert ask(['0 issue "pki.goog"', '0 issue "letsencrypt.org"']) is Verdict.ALLOWED


def test_empty_issue_forbids() -> None:
    assert ask(['0 issue ";"']) is Verdict.FORBIDDEN


def test_only_iodef_does_not_restrict() -> None:
    assert ask(['0 iodef "mailto:security@example.com"']) is Verdict.ALLOWED


def test_unknown_non_critical_tag_is_ignored() -> None:
    assert ask(['0 tbs "x"', '0 issue "letsencrypt.org"']) is Verdict.ALLOWED
    assert ask(['0 tbs "x"']) is Verdict.ALLOWED


def test_unknown_critical_tag_forbids() -> None:
    decision = evaluate(
        rrset('128 tbs "unknown"', '0 issue "letsencrypt.org"'), Request(ca_domains=LE)
    )
    assert decision.verdict is Verdict.FORBIDDEN
    assert "critical" in decision.trace[0]


def test_critical_known_tag_is_fine() -> None:
    assert ask(['128 issue "letsencrypt.org"']) is Verdict.ALLOWED
    assert ask(['128 ISSUE "letsencrypt.org"']) is Verdict.ALLOWED


def test_known_tag_override() -> None:
    records = ['128 contactemail "hostmaster@example.com"', '0 issue "letsencrypt.org"']
    assert ask(records) is Verdict.FORBIDDEN
    known = frozenset({"issue", "issuewild", "iodef", "contactemail"})
    assert ask(records, known_tags=known) is Verdict.ALLOWED


def test_critical_unknown_tag_forbids_even_with_issuewild_only() -> None:
    assert ask(['128 future "x"'], wildcard=True) is Verdict.FORBIDDEN


def test_malformed_value_authorizes_nobody() -> None:
    decision = evaluate(rrset('0 issue "letsencrypt.org."'), Request(ca_domains=LE))
    assert decision.verdict is Verdict.FORBIDDEN
    assert "malformed" in decision.trace[0]


def test_wildcard_uses_issue_without_issuewild() -> None:
    assert ask(['0 issue "letsencrypt.org"'], wildcard=True) is Verdict.ALLOWED


def test_issuewild_overrides_issue_for_wildcards() -> None:
    records = ['0 issue "letsencrypt.org"', '0 issuewild "pki.goog"']
    assert ask(records, wildcard=True) is Verdict.FORBIDDEN
    assert ask(records) is Verdict.ALLOWED
    assert ask(['0 issue "pki.goog"', '0 issuewild "letsencrypt.org"'], wildcard=True) is (
        Verdict.ALLOWED
    )


def test_issuewild_empty_forbids_wildcards_only() -> None:
    records = ['0 issue "letsencrypt.org"', '0 issuewild ";"']
    assert ask(records, wildcard=True) is Verdict.FORBIDDEN
    assert ask(records) is Verdict.ALLOWED


def test_issuewild_alone_does_not_restrict_non_wildcards() -> None:
    decision = evaluate(rrset('0 issuewild ";"'), Request(ca_domains=LE))
    assert decision.verdict is Verdict.ALLOWED
    assert "issuewild properties ignored" in decision.trace[0]


def test_accounturi() -> None:
    records = [f'0 issue "letsencrypt.org; accounturi={ACCOUNT}"']
    assert ask(records, account_uri=ACCOUNT) is Verdict.ALLOWED
    assert ask(records, account_uri=ACCOUNT + "9") is Verdict.FORBIDDEN
    decision = evaluate(rrset(*records), Request(ca_domains=LE))
    assert decision.verdict is Verdict.CONDITIONAL
    assert ACCOUNT in decision.conditions[0]


def test_validationmethods() -> None:
    records = ['0 issue "letsencrypt.org; validationmethods=dns-01,tls-alpn-01"']
    assert ask(records, method="dns-01") is Verdict.ALLOWED
    assert ask(records, method="DNS-01") is Verdict.ALLOWED
    assert ask(records, method="http-01") is Verdict.FORBIDDEN
    assert ask(records) is Verdict.CONDITIONAL


def test_both_parameters_must_match() -> None:
    records = [f'0 issue "letsencrypt.org; accounturi={ACCOUNT}; validationmethods=dns-01"']
    assert ask(records, account_uri=ACCOUNT, method="dns-01") is Verdict.ALLOWED
    assert ask(records, account_uri=ACCOUNT, method="http-01") is Verdict.FORBIDDEN
    assert ask(records, method="dns-01") is Verdict.CONDITIONAL


def test_parameter_names_are_case_insensitive() -> None:
    records = [f'0 issue "letsencrypt.org; AccountURI={ACCOUNT}"']
    assert ask(records, account_uri="https://example.com/other") is Verdict.FORBIDDEN


def test_unrestricted_record_wins_over_restricted_one() -> None:
    records = [
        f'0 issue "letsencrypt.org; accounturi={ACCOUNT}"',
        '0 issue "letsencrypt.org"',
    ]
    decision = evaluate(rrset(*records), Request(ca_domains=LE, account_uri="https://x.example/1"))
    assert decision.verdict is Verdict.ALLOWED
    assert decision.authorized_by == rrset('0 issue "letsencrypt.org"')


def test_conditional_is_replaced_by_allowed() -> None:
    records = [f'0 issue "letsencrypt.org; accounturi={ACCOUNT}"', '0 issue "letsencrypt.org"']
    decision = evaluate(rrset(*records), Request(ca_domains=LE))
    assert decision.verdict is Verdict.ALLOWED
    assert decision.conditions == []


def test_duplicate_rfc8657_parameter_makes_property_unusable() -> None:
    records = [f'0 issue "letsencrypt.org; accounturi={ACCOUNT}; accounturi={ACCOUNT}"']
    assert ask(records, account_uri=ACCOUNT) is Verdict.FORBIDDEN


def test_malformed_validationmethods_is_unusable() -> None:
    assert ask(['0 issue "letsencrypt.org; validationmethods=dns_01"'], method="dns-01") is (
        Verdict.FORBIDDEN
    )


def test_unknown_parameters_are_reported_not_enforced() -> None:
    decision = evaluate(rrset('0 issue "letsencrypt.org; policy=ev"'), Request(ca_domains=LE))
    assert decision.verdict is Verdict.ALLOWED
    assert "not evaluated: policy" in decision.trace[0]


def test_ca_with_several_identifiers() -> None:
    sectigo = frozenset({"sectigo.com", "comodoca.com"})
    decision = evaluate(rrset('0 issue "comodoca.com"'), Request(ca_domains=sectigo))
    assert decision.verdict is Verdict.ALLOWED


def test_summarize() -> None:
    summary = summarize(
        rrset(
            '0 issue "letsencrypt.org"',
            '0 issue "pki.goog; validationmethods=dns-01"',
            '0 issue "letsencrypt.org"',
            '0 issue ";"',
            '0 issue "bad..name"',
        ),
        wildcard=False,
    )
    assert summary.property_tag == "issue"
    assert not summary.any_ca
    assert [g.describe() for g in summary.grants] == [
        "letsencrypt.org",
        "pki.goog (validationmethods=dns-01)",
    ]


def test_summarize_special_cases() -> None:
    assert summarize([], wildcard=False).any_ca
    assert summarize(rrset('0 issue ";"'), wildcard=True).grants == []
    wild = summarize(rrset('0 issue "pki.goog"', '0 issuewild ";"'), wildcard=True)
    assert wild.property_tag == "issuewild"
    assert wild.grants == []
    blocked = summarize(rrset('128 tbs "x"'), wildcard=False)
    assert blocked.blocked_by is not None
    assert not blocked.any_ca

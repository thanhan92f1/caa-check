# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/caa-check/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

caa-check parses DNS answers and zone snippets it does not control. Crashes,
hangs or unbounded memory use caused by crafted input are security issues,
and so is a wrong "allowed" verdict for records that RFC 8659 says must
forbid issuance.

DNSSEC is not validated by caa-check itself: the reported status is the AD
flag set by the resolver you query. Problems in dnspython should be
reported to the dnspython project.

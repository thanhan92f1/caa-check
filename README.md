# caa-check

[![CI](https://github.com/thanhan92f1/caa-check/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/caa-check/actions/workflows/ci.yml)

`caa-check` answers one question about DNS CAA records
([RFC 8659](https://www.rfc-editor.org/rfc/rfc8659)):

> May CA *X* issue a certificate for name *N* (or `*.N`), for ACME account
> *A*, using validation method *M*?

It finds the relevant CAA RRset exactly as a CA does, applies `issue`,
`issuewild`, the critical flag and the [RFC 8657](https://www.rfc-editor.org/rfc/rfc8657)
`accounturi` / `validationmethods` parameters, and prints a step-by-step
trace of why the answer is what it is. A linter points out typos in CA
identifiers, contradicting or duplicate entries, risky `iodef` URLs and more.

Why: CAA mistakes fail silently until a renewal is refused (or, worse, an
unintended CA is allowed). A missing `issuewild`, a typo like
`letsencrpyt.org`, a trailing dot, or a `CNAME` that pulls in somebody
else's policy are easy to miss when reading `dig` output.

## Install

Python 3.10 or newer. The only dependency is [dnspython](https://www.dnspython.org/).

```sh
pip install "caa-check @ git+https://github.com/thanhan92f1/caa-check@v0.1.1"
```

Every [release](https://github.com/thanhan92f1/caa-check/releases) also
ships a wheel, an sdist and a self-contained zipapp (`python caa-check-0.1.1.pyz
--help`), with a `SHA256SUMS` file. The package is not published on PyPI.

## Usage

```text
caa-check check NAME [--ca ID]... [--wildcard] [--account-uri URI] [--method M]
caa-check lint NAME [--wildcard] [--zone FILE] [--strict]
caa-check explain [FILE] [--name NAME] [--ca ID]... [--lint]
caa-check cas [--all]
```

Common options: `--format text|json`, `--known-tag TAG` (see "Critical
flag" below); `check` and `lint` also take `--nameserver IP` (repeatable)
and `--timeout SECONDS`.

`--ca` takes a CAA identifier (`letsencrypt.org`, `sectigo.com`,
`digicert.com`, `pki.goog`...), a short CA name (`letsencrypt`, `sectigo`,
`digicert`, `google`...) or an exact CCADB organization name
(`"Internet Security Research Group"`); names expand to all identifiers
listed for that CA. Repeat `--ca` to combine identifiers. `caa-check cas`
lists the short names, `caa-check cas --all` every CCADB organization.

### Where the CA identifiers come from

The identifier table (`src/caa_check/data/ccadb_caa_identifiers.json`) is
generated from the [CCADB](https://www.ccadb.org/resources) report
"List of CAA Identifiers"
(<https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2>),
which lists the "Recognized CAA Domains" of every intermediate certificate
disclosed to the Common CA Database. Domains are grouped by the
organization (`O=`) of the certificate subject. The bundled snapshot was
retrieved on **2026-12-27** (the `retrieved` field in the file is the date
the data last changed; `caa-check cas` prints it).

Short names map to hand-picked CCADB organizations (`CA_ALIASES` in
`src/caa_check/cas.py`); the tests check that every one of them exists in the
data. The [Refresh CAA identifiers](.github/workflows/refresh-caa-ids.yml)
workflow regenerates the file monthly or on demand (`gh workflow run
refresh-caa-ids.yml`). When the data changed it pushes the branch
`data/caa-ids-YYYYMM` and opens an issue with a compare link; it never opens
or approves pull requests itself. To regenerate locally:

```sh
curl -sSfL -o ccadb.csv https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2
python -m caa_check.ccadb ccadb.csv src/caa_check/data/ccadb_caa_identifiers.json
```

### Live check

```sh
caa-check check www.example.com --ca letsencrypt --account-uri \
    https://acme-v02.api.letsencrypt.org/acme/acct/123456 --method dns-01
caa-check check '*.example.com' --ca pki.goog --format json
caa-check check example.com            # no --ca: who may issue?
```

### Offline: `explain`

`explain` reads records from a file or stdin and needs no network. It accepts
a zone snippet (`$ORIGIN`, `$TTL`, relative names, `CAA`/`TYPE257` and
`CNAME` records; other types are ignored) or bare CAA RDATA lines.

Given [`examples/example.zone`](examples/example.zone):

```text
$ caa-check explain examples/example.zone --name www.example.com --ca letsencrypt --method http-01
Name:      www.example.com (lookup www.example.com, wildcard: no)
Lookups:
  1. CAA www.example.com -> CNAME cdn.example.net: NXDOMAIN, 0 records
  2. CAA example.com: NOERROR, 4 records
Relevant:  example.com (inherited from ancestor)
  0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456; validationmethods=dns-01,tls-alpn-01"
  0 issue "pki.goog"
  0 issuewild ";"
  0 iodef "mailto:security@example.com"
DNSSEC:    unknown (offline input)
May issue: letsencrypt.org (accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456; validationmethods=dns-01,tls-alpn-01), pki.goog [non-wildcard, governed by issue]
CA:        letsencrypt.org
Method:    http-01
Verdict:   FORBIDDEN
Trace:
  1. non-wildcard request: issuewild properties ignored
  2. 0 issue "letsencrypt.org; accounturi=...; validationmethods=dns-01,tls-alpn-01": issuer letsencrypt.org matches, but validation method http-01 is not in dns-01,tls-alpn-01
  3. 0 issue "pki.goog": issuer pki.goog is not the requested CA
  4. no issue property authorizes the CA
```

(The long record in trace line 2 is shortened here.)

Bare records from stdin are attached to `--name` (or `example.com` if no
name is given):

```sh
printf '0 issue "letsencrypt.org"\n0 issuewild ";"\n' | caa-check explain --ca letsencrypt --wildcard --lint
```

### Lint

```sh
caa-check lint example.com
caa-check lint example.com --wildcard --strict
caa-check lint example.com --zone examples/example.zone --format json
```

| Code | Severity | Meaning |
| --- | --- | --- |
| `lookup-failed` | error | a CAA query failed (SERVFAIL, timeout, CNAME loop) |
| `invalid-tag` | error | tag is not 1-15 ASCII letters/digits |
| `critical-unknown-tag` | error (warning for registered tags) | critical flag on a tag CAs may not understand: they must refuse to issue |
| `malformed-value` | error | `issue`/`issuewild` value violates the RFC 8659 grammar (trailing dot, spaces, stray `;`...) and authorizes nobody |
| `duplicate-parameter` | error | `accounturi` or `validationmethods` repeated in one property |
| `invalid-validationmethods` | error | `validationmethods` is not a comma-separated list of labels |
| `iodef-invalid` | error/warning | `iodef` value is not a URL, or `mailto:` without an address |
| `wildcard-forbidden` | error | a wildcard is needed (`--wildcard` or `*.NAME`) but no CA may issue one |
| `issuer-typo` | warning | issuer is close to a CCADB-listed CA identifier (`letsencrpyt.org`, `letsencrypt.com`, `pki.google.com`) |
| `tag-typo` | warning | unknown tag close to `issue`/`issuewild`/`iodef` |
| `unknown-tag` | warning | unknown, non-critical tag: ignored by CAs |
| `reserved-flags` | warning | flag bits other than 128 are set |
| `duplicate-record` | warning | the same entry appears twice |
| `contradicting-records` | warning | `issue ";"` next to `issue` entries naming CAs (same for `issuewild`) |
| `issuewild-without-issue` | warning | `issuewild` present but no `issue`: non-wildcard issuance is unrestricted |
| `iodef-scheme` | warning | `iodef` scheme other than `mailto:`/`https:` |
| `parameter-case` | warning | `AccountURI` instead of `accounturi`; a CA may not recognize it |
| `accounturi-format` | warning | `accounturi` is not an `https://` URL |
| `unknown-validation-method` | warning | neither an ACME challenge type nor a `ca-` method |
| `missing-iodef` | info | no `iodef` property |
| `issuewild-absent` | info | no `issuewild`: wildcards follow `issue` |
| `issuance-forbidden` | info | no `issue` property names a CA |
| `unknown-issuer` | info | issuer not in the CCADB snapshot (it may be stale) |
| `unknown-parameter` | info | CA-specific parameter, not evaluated |
| `tag-case` | info | tag not in lower case |
| `inherited` | info | the relevant RRset belongs to an ancestor |
| `via-cname` | info | the relevant RRset was reached through a CNAME |
| `dnssec-unauthenticated` | info | the answers did not carry the AD flag |
| `no-caa` | info | no CAA records at all: any CA may issue |

### Exit codes

| Code | `check` / `explain` | `lint` |
| --- | --- | --- |
| 0 | allowed (or no `--ca` given) | no errors (no warnings with `--strict`) |
| 1 | forbidden | errors found (or warnings with `--strict`) |
| 2 | usage or input error | usage or input error |
| 3 | conditional: allowed only for the `accounturi`/`validationmethods` shown | |
| 4 | DNS lookup failed | DNS lookup failed |

## What exactly is implemented

**Relevant RRset (RFC 8659 section 3).** Starting at the requested name
(with a leading `*.` removed), caa-check queries CAA at each name up to and
including the top-level domain, and stops at the first non-empty RRset.

**CNAME handling.** Each query is an ordinary DNS lookup, so if a name is an
alias the resolver follows the CNAME/DNAME chain and the CAA RRset of the
final target is used. If the target has no CAA records, the climb continues
with the parent of the *original* name, not the parent of the target. This
is the RFC 8659 behaviour (also required by the CA/Browser Forum Baseline
Requirements since 2019). The RFC 6844 algorithm, which additionally climbed
the tree above the CNAME target, is deliberately not implemented. A CNAME
loop, SERVFAIL or timeout is reported as a lookup error (exit code 4).

**Authorization (RFC 8659 sections 4.1-4.3).**

* Property tags are matched case-insensitively.
* An empty relevant RRset, or one without `issue` properties, allows any CA.
* For a wildcard request, `issuewild` properties replace `issue` when at
  least one is present; otherwise `issue` applies. For a non-wildcard
  request `issuewild` is ignored.
* An `issue`/`issuewild` value with no issuer (`";"`) authorizes no CA. A
  value that does not match the grammar (for example `"letsencrypt.org."`
  with a trailing dot, or a stray `;`) authorizes no CA either.
* A critical flag (128) on a tag other than `issue`, `issuewild` and `iodef`
  forbids issuance. If you know the CA implements another tag (say
  `contactemail`), pass `--known-tag contactemail`.
* Issuer identifiers are compared case-insensitively. A CA is authorized if
  any applicable property names one of its identifiers and its parameters
  match.

**Parameters (RFC 8657).** `accounturi` must equal `--account-uri`;
`validationmethods` must list `--method`. If the value is needed but not
given, the verdict is *conditional* and the condition is printed. A property
that repeats either parameter, or has a malformed `validationmethods`, is
treated as unusable. Other parameters are CA-specific: they are shown but
not enforced.

**DNSSEC.** Queries set the AD bit and EDNS DO; the report shows whether
every answer came back with the AD flag. caa-check does not validate DNSSEC
itself, so point `--nameserver` at a validating resolver you trust.

## Limitations

* The CA identifier table is a dated snapshot of the CCADB report and
  **may be stale**: CAs add identifiers, and the report only covers CAs that
  disclose to the CCADB. It is used for `--ca` names and typo detection
  only; always confirm a CA's identifiers in its current CP/CPS.
* CAs may apply extra policies on top of CAA (CA-specific parameters, account
  bindings, internal blocklists, rate limits, their own treatment of lookup
  failures). An "allowed" verdict means CAA does not stand in the way, not
  that the CA will issue.
* The offline zone parser supports a practical subset of master-file syntax
  (no `$INCLUDE`, no DNS wildcard synthesis, no DNAME).
* Results reflect what your resolver sees now; CAs query from their own
  vantage points and caches may differ.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Tests use an in-memory resolver and
never touch the network.

## License

MIT, see [LICENSE](LICENSE).

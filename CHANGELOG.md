# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-28

### Changed

- The CA identifier table is now generated from the CCADB "List of CAA
  Identifiers" report (AllCAAIdentifiersReportCSVV2, retrieved 2026-12-27)
  instead of a hand-written list, and covers every CCADB organization for
  typo detection. Short `--ca` names map to CCADB organization names.
  Corrections compared with 0.1.0: DigiCert also recognizes
  `1and1.digitalcertvalidation.com`, `intermediatecertificate.digitalcertvalidation.com`,
  `stratossl.digitalcertvalidation.com`, `volusion.digitalcertvalidation.com`
  and the Amazon identifiers; Amazon adds `amazonaws.eu`,
  `amazontrustservices.eu`, `amznts.eu` and `aws.amazon.com`; Sectigo and
  Entrust both recognize `sectigo.com`, `comodoca.com`, `comodo.com`,
  `usertrust.com`, `trust-provider.com`, `entrust.net` and
  `affirmtrust.com`; IdenTrust adds `www.identrust.com`. Buypass and
  TrustAsia lost their short names (Buypass is not in the report; TrustAsia's
  organization also lists other CAs' identifiers). Telia was added.
- `--ca` accepts an exact CCADB organization name; `zerossl` maps to the
  CCADB organization "ZeroSSL GmbH".

### Added

- `caa_check.ccadb` generator and the `refresh-caa-ids` workflow (manual and
  monthly): pushes `data/caa-ids-YYYYMM` and opens an issue with a compare
  link when the CCADB data changes.
- `caa-check cas --all` lists every CCADB organization; `cas` prints the
  data source and retrieval date.
- Consistency tests for the bundled data file.

## [0.1.0] - 2026-12-28

### Added

- Relevant CAA RRset discovery following RFC 8659 section 3: climb from the
  name to the top-level domain, CNAMEs followed per query, no climbing above
  CNAME targets (the RFC 6844 behaviour).
- Evaluation of `issue`, `issuewild`, the critical flag and the RFC 8657
  `accounturi` and `validationmethods` parameters, with a step-by-step trace
  and allowed / forbidden / conditional / error verdicts.
- Strict parser for the `issue` value grammar (issuer domain name,
  parameters, empty `;` values).
- Linter: missing `iodef`, `iodef` schemes, wildcard coverage, duplicate and
  contradicting entries, unknown and critical tags, reserved flags, RFC 8657
  parameter checks, DNSSEC (AD flag) status, typos of CA identifiers and
  tags.
- `check`, `lint`, `explain` (offline, zone snippets or bare RDATA from a
  file or stdin) and `cas` commands with text and JSON output and
  documented exit codes.
- Built-in table of public CA CAA identifiers.
- Release workflow producing a wheel, an sdist, a zipapp and `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/caa-check/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/thanhan92f1/caa-check/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/thanhan92f1/caa-check/releases/tag/v0.1.0

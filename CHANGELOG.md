# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/thanhan92f1/caa-check/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/caa-check/releases/tag/v0.1.0

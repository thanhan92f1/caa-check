# Contributing

Thanks for your interest in caa-check.

## Ground rules

* Base behaviour on the text of RFC 8659, RFC 8657 or the CA/Browser Forum
  Baseline Requirements and quote the section in the pull request.
* Every lint check needs a stable finding code, a severity, a row in the
  README table and tests for both the passing and the failing case.
* Tests never touch the network. Use `StaticResolver` (an in-memory
  resolver that follows CNAMEs) or the dnspython message helpers in
  `tests/test_resolver_dnspython.py`.
* Use documentation names and addresses in examples and tests:
  `example.com`, `example.net`, `example.org`, `.test`, and the IP ranges
  from RFC 5737 and RFC 3849.
* Changes to the built-in CA identifier table should link to the CA's
  documentation (CP/CPS or support article).

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest --cov
ruff check .
mypy
```

CI runs the tests on Python 3.10 to 3.13 on Linux and Windows, plus ruff,
mypy in strict mode, a wheel/zipapp build with a smoke test, and a gitleaks
scan.

## Pull requests

Keep pull requests focused, describe the motivation, and add an entry to
`CHANGELOG.md` under "Unreleased".

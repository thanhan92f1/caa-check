"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from caa_check import __version__
from caa_check.cas import known_cas, load_data, resolve_ca
from caa_check.discovery import Target, discover, parse_target
from caa_check.evaluate import Request, Verdict, evaluate, summarize
from caa_check.lint import Finding, Severity, lint
from caa_check.presentation import parse_zone
from caa_check.records import DEFAULT_KNOWN_TAGS
from caa_check.report import Report, render_json, render_text
from caa_check.resolver import DNSLookupError, DnsPythonResolver, Resolver

EXIT_OK = 0
EXIT_FORBIDDEN = 1
EXIT_USAGE = 2
EXIT_CONDITIONAL = 3
EXIT_DNS_ERROR = 4

ResolverFactory = Callable[[Sequence[str], float], Resolver]

PLACEHOLDER_NAME = "example.com"


def _default_resolver(nameservers: Sequence[str], timeout: float) -> Resolver:
    return DnsPythonResolver(nameservers=nameservers, timeout=timeout)


class UsageError(Exception):
    pass


def _add_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    p.add_argument(
        "--known-tag",
        action="append",
        default=[],
        metavar="TAG",
        help="treat TAG as understood by the CA, so a critical TAG does not block (repeatable)",
    )


def _add_dns(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--nameserver",
        action="append",
        default=[],
        metavar="IP",
        help="query this resolver instead of the system one (repeatable)",
    )
    p.add_argument("--timeout", type=float, default=5.0, help="lookup timeout in seconds")


def _add_request(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--ca",
        action="append",
        default=[],
        metavar="ID",
        help="CA identifier (CAA domain such as letsencrypt.org) or built-in CA name; "
        "repeat for CAs with several identifiers",
    )
    p.add_argument("--wildcard", action="store_true", help="the certificate is for *.NAME")
    p.add_argument("--account-uri", help="ACME account URI (RFC 8657 accounturi)")
    p.add_argument("--method", help="validation method, e.g. dns-01 (RFC 8657 validationmethods)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="caa-check",
        description="Evaluate and lint DNS CAA records (RFC 8659, RFC 8657).",
        epilog="exit codes: 0 allowed/clean, 1 forbidden/lint failed, 2 usage error, "
        "3 conditional, 4 DNS lookup error",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="may a CA issue for NAME? (live DNS)")
    check.add_argument("name", help="domain name, optionally *.name")
    _add_request(check)
    _add_dns(check)
    _add_output(check)

    lint_p = sub.add_parser("lint", help="lint the CAA configuration of NAME")
    lint_p.add_argument("name", help="domain name, optionally *.name")
    lint_p.add_argument(
        "--wildcard", action="store_true", help="a wildcard certificate is needed for NAME"
    )
    lint_p.add_argument(
        "--zone",
        metavar="FILE",
        help="read records from a zone snippet ('-' for stdin) instead of DNS",
    )
    lint_p.add_argument("--origin", help="origin for relative names in --zone")
    lint_p.add_argument("--strict", action="store_true", help="also fail on warnings")
    _add_dns(lint_p)
    _add_output(lint_p)

    explain = sub.add_parser(
        "explain", help="evaluate records from a zone snippet or stdin, offline"
    )
    explain.add_argument("file", nargs="?", default="-", help="input file (default: stdin)")
    explain.add_argument(
        "--name",
        help="name to evaluate (default: the origin or first owner; "
        f"bare records are attached to it, falling back to {PLACEHOLDER_NAME})",
    )
    explain.add_argument("--origin", help="origin for relative names")
    explain.add_argument("--lint", action="store_true", help="also print lint findings")
    _add_request(explain)
    _add_output(explain)

    cas = sub.add_parser("cas", help="list the bundled CA identifiers (from the CCADB)")
    cas.add_argument(
        "--all", action="store_true", help="list every CCADB organization, not only short names"
    )
    return parser


def _read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc}") from exc


def _request(args: argparse.Namespace, target: Target) -> Request | None:
    if not args.ca:
        if args.account_uri or args.method:
            raise UsageError("--account-uri and --method need --ca")
        return None
    domains: list[str] = []
    for value in args.ca:
        try:
            domains.extend(resolve_ca(value))
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
    return Request(
        ca_domains=frozenset(domains),
        wildcard=target.wildcard,
        account_uri=args.account_uri,
        method=args.method,
        known_tags=_known_tags(args),
    )


def _known_tags(args: argparse.Namespace) -> frozenset[str]:
    return DEFAULT_KNOWN_TAGS | {t.lower() for t in args.known_tag}


def _target(name: str, wildcard: bool) -> Target:
    try:
        return parse_target(name, wildcard)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc


def _emit(report: Report, fmt: str) -> None:
    sys.stdout.write(render_json(report) + "\n" if fmt == "json" else render_text(report))


def _evaluation_exit(report: Report) -> int:
    verdict = report.verdict
    if verdict is Verdict.ERROR:
        return EXIT_DNS_ERROR
    if verdict is Verdict.FORBIDDEN:
        return EXIT_FORBIDDEN
    if verdict is Verdict.CONDITIONAL:
        return EXIT_CONDITIONAL
    return EXIT_OK


def _evaluate(report: Report, args: argparse.Namespace, request: Request | None) -> None:
    discovery = report.discovery
    if discovery.error is not None:
        return
    report.summary = summarize(discovery.records, discovery.target.wildcard, _known_tags(args))
    report.request = request
    if request is not None:
        report.decision = evaluate(discovery.records, request)


def _cmd_check(args: argparse.Namespace, factory: ResolverFactory) -> int:
    target = _target(args.name, args.wildcard)
    request = _request(args, target)
    report = Report(discover(target, factory(args.nameserver, args.timeout)))
    _evaluate(report, args, request)
    _emit(report, args.format)
    return _evaluation_exit(report)


def _lint(
    report: Report, wildcard: bool, args: argparse.Namespace, offline: bool
) -> list[Finding]:
    findings = lint(report.discovery, wildcard, _known_tags(args))
    if offline:
        findings = [f for f in findings if f.code != "dnssec-unauthenticated"]
    return findings


def _lint_exit(report: Report, strict: bool) -> int:
    if report.discovery.error is not None:
        return EXIT_DNS_ERROR
    failing = {Severity.ERROR, Severity.WARNING} if strict else {Severity.ERROR}
    return EXIT_FORBIDDEN if any(f.severity in failing for f in report.findings or []) else EXIT_OK


def _cmd_lint(args: argparse.Namespace, factory: ResolverFactory) -> int:
    target = _target(args.name, args.wildcard)
    if args.zone:
        try:
            zone = parse_zone(_read_input(args.zone), args.origin, target.name)
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        resolver: Resolver = zone.resolver()
    else:
        resolver = factory(args.nameserver, args.timeout)
    report = Report(discover(target, resolver), offline=bool(args.zone))
    _evaluate(report, args, None)
    report.findings = _lint(report, args.wildcard, args, offline=bool(args.zone))
    _emit(report, args.format)
    return _lint_exit(report, args.strict)


def _cmd_explain(args: argparse.Namespace) -> int:
    text = _read_input(args.file)
    requested = _target(args.name, args.wildcard) if args.name else None
    default_owner = requested.name if requested else (args.origin or PLACEHOLDER_NAME)
    try:
        zone = parse_zone(text, args.origin, default_owner)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    notes: list[str] = []
    if requested is None:
        if not zone.owners:
            raise UsageError("no records found in the input")
        origin = zone.origin
        start = origin if origin is not None and origin in zone.owners else zone.owners[0]
        requested = _target(start, args.wildcard)
        notes.append(f"evaluating {requested.display} (use --name to pick another name)")
    request = _request(args, requested)
    report = Report(discover(requested, zone.resolver()), notes=notes, offline=True)
    _evaluate(report, args, request)
    if args.lint:
        report.findings = _lint(report, requested.wildcard, args, offline=True)
    _emit(report, args.format)
    return _evaluation_exit(report)


def _cmd_cas(show_all: bool) -> int:
    data = load_data()
    rows = sorted((data.organizations if show_all else known_cas()).items())
    for name, domains in rows:
        sys.stdout.write(f"{name}: {' '.join(domains)}\n")
    sys.stdout.write(
        f"\nSource: CCADB CAA Identifiers report, {data.source}\n"
        f"Retrieved: {data.retrieved} ({len(data.organizations)} organizations). "
        "The data may be stale; check each CA's CP/CPS for its current CAA identifiers.\n"
    )
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None, resolver_factory: ResolverFactory | None = None
) -> int:
    factory = resolver_factory or _default_resolver
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return _cmd_check(args, factory)
        if args.command == "lint":
            return _cmd_lint(args, factory)
        if args.command == "explain":
            return _cmd_explain(args)
        return _cmd_cas(args.all)
    except UsageError as exc:
        sys.stderr.write(f"caa-check: error: {exc}\n")
        return EXIT_USAGE
    except DNSLookupError as exc:
        sys.stderr.write(f"caa-check: error: {exc}\n")
        return EXIT_DNS_ERROR

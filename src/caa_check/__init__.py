"""caa-check: evaluate and lint DNS CAA records (RFC 8659, RFC 8657)."""

from caa_check._version import __version__
from caa_check.discovery import Discovery, Target, discover, parse_target
from caa_check.evaluate import Decision, Request, Verdict, evaluate, summarize
from caa_check.lint import Finding, Severity, lint
from caa_check.presentation import ZoneParseError, parse_rdata, parse_zone
from caa_check.records import CAARecord, IssueValue, parse_issue_value
from caa_check.resolver import (
    CAAAnswer,
    DNSLookupError,
    DnsPythonResolver,
    Resolver,
    StaticResolver,
)

__all__ = [
    "CAAAnswer",
    "CAARecord",
    "DNSLookupError",
    "Decision",
    "Discovery",
    "DnsPythonResolver",
    "Finding",
    "IssueValue",
    "Request",
    "Resolver",
    "Severity",
    "StaticResolver",
    "Target",
    "Verdict",
    "ZoneParseError",
    "__version__",
    "discover",
    "evaluate",
    "lint",
    "parse_issue_value",
    "parse_rdata",
    "parse_target",
    "parse_zone",
    "summarize",
]

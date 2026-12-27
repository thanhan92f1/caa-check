"""Text and JSON rendering of check and lint results."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from caa_check.discovery import Discovery
from caa_check.evaluate import Decision, Request, Summary, Verdict
from caa_check.lint import Finding, Severity
from caa_check.records import CAARecord
from caa_check.resolver import CAAAnswer


@dataclass
class Report:
    discovery: Discovery
    summary: Summary | None = None
    request: Request | None = None
    decision: Decision | None = None
    findings: list[Finding] | None = None
    notes: list[str] = field(default_factory=list)
    offline: bool = False

    @property
    def verdict(self) -> Verdict | None:
        if self.discovery.error is not None:
            return Verdict.ERROR
        return self.decision.verdict if self.decision else None


def _record_json(record: CAARecord) -> dict[str, Any]:
    return {
        "flags": record.flags,
        "critical": record.critical,
        "tag": record.tag,
        "value": record.value,
        "text": record.to_text(),
    }


def _step_json(step: CAAAnswer) -> dict[str, Any]:
    return {
        "name": step.qname,
        "rcode": step.rcode,
        "cname_chain": list(step.cname_chain),
        "records": len(step.records),
        "authenticated": step.authenticated,
    }


def to_json_data(report: Report) -> dict[str, Any]:
    d = report.discovery
    data: dict[str, Any] = {
        "name": d.target.display,
        "lookup_name": d.target.name,
        "wildcard": d.target.wildcard,
        "steps": [_step_json(s) for s in d.steps],
        "error": d.error,
        "dnssec_authenticated": None if report.offline else d.authenticated,
        "relevant_rrset": None,
    }
    if d.relevant is not None:
        data["relevant_rrset"] = {
            "found_at": d.relevant.qname,
            "owner": d.relevant.owner,
            "inherited": d.inherited,
            "cname_chain": list(d.relevant.cname_chain),
            "records": [_record_json(r) for r in d.relevant.records],
        }
    if report.summary is not None:
        s = report.summary
        data["authorization"] = {
            "property": s.property_tag,
            "any_ca": s.any_ca,
            "blocked_by_critical": s.blocked_by.to_text() if s.blocked_by else None,
            "issuers": [
                {"issuer": g.issuer, "parameters": {p.tag: p.value for p in g.parameters}}
                for g in s.grants
            ],
        }
    if report.request is not None:
        r = report.request
        data["request"] = {
            "ca": sorted(r.ca_domains),
            "account_uri": r.account_uri,
            "method": r.method,
        }
    if report.verdict is not None:
        data["verdict"] = report.verdict.value
    if report.decision is not None:
        data["trace"] = list(report.decision.trace)
        data["conditions"] = list(report.decision.conditions)
    if report.findings is not None:
        data["findings"] = [
            {"severity": f.severity.value, "code": f.code, "message": f.message, "record": f.record}
            for f in report.findings
        ]
        data["summary"] = {
            sev.value: sum(1 for f in report.findings if f.severity is sev) for sev in Severity
        }
    if report.notes:
        data["notes"] = list(report.notes)
    return data


def render_json(report: Report) -> str:
    return json.dumps(to_json_data(report), indent=2)


def _describe_step(step: CAAAnswer) -> str:
    via = "".join(f" -> CNAME {c}" for c in step.cname_chain)
    count = len(step.records)
    noun = "record" if count == 1 else "records"
    ad = ", AD" if step.authenticated else ""
    return f"CAA {step.qname}{via}: {step.rcode}{ad}, {count} {noun}"


def render_text(report: Report) -> str:
    d = report.discovery
    lines: list[str] = []
    wild = "yes" if d.target.wildcard else "no"
    lines.append(f"Name:      {d.target.display} (lookup {d.target.name}, wildcard: {wild})")
    for note in report.notes:
        lines.append(f"Note:      {note}")
    lines.append("Lookups:")
    for i, step in enumerate(d.steps, 1):
        lines.append(f"  {i}. {_describe_step(step)}")
    if d.error is not None:
        lines.append(f"  {len(d.steps) + 1}. {d.error}")
    if d.relevant is not None:
        where = d.relevant.qname
        extra = []
        if d.inherited:
            extra.append("inherited from ancestor")
        if d.relevant.cname_chain:
            extra.append(f"owned by {d.relevant.owner} via CNAME")
        suffix = f" ({'; '.join(extra)})" if extra else ""
        lines.append(f"Relevant:  {where}{suffix}")
        lines.extend(f"  {r.to_text()}" for r in d.relevant.records)
    elif d.error is None:
        lines.append("Relevant:  none (no CAA records up to the top-level domain)")
    if d.steps or d.error is not None:
        if report.offline:
            dnssec = "unknown (offline input)"
        elif d.authenticated:
            dnssec = "authenticated (AD)"
        else:
            dnssec = "not authenticated (AD flag clear)"
        lines.append(f"DNSSEC:    {dnssec}")
    if report.summary is not None and d.error is None:
        s = report.summary
        if s.blocked_by is not None:
            who = f"no CA that does not understand the critical {s.blocked_by.tag!r} tag"
        elif s.any_ca:
            who = "any CA"
        elif not s.grants:
            who = "no CA"
        else:
            who = ", ".join(g.describe() for g in s.grants)
        kind = "wildcard" if d.target.wildcard else "non-wildcard"
        lines.append(f"May issue: {who} [{kind}, governed by {s.property_tag}]")
    if report.request is not None:
        r = report.request
        lines.append(f"CA:        {', '.join(sorted(r.ca_domains))}")
        if r.account_uri:
            lines.append(f"Account:   {r.account_uri}")
        if r.method:
            lines.append(f"Method:    {r.method}")
    if report.verdict is not None:
        lines.append(f"Verdict:   {report.verdict.value.upper()}")
    if report.decision is not None:
        if report.decision.conditions:
            lines.append("Conditions:")
            lines.extend(f"  - {c}" for c in report.decision.conditions)
        lines.append("Trace:")
        lines.extend(f"  {i}. {t}" for i, t in enumerate(report.decision.trace, 1))
    if report.findings is not None:
        lines.append("Findings:")
        if not report.findings:
            lines.append("  none")
        for f in report.findings:
            lines.append(f"  [{f.severity.value}] {f.code}: {f.message}")
            if f.record:
                lines.append(f"      {f.record}")
    return "\n".join(lines) + "\n"

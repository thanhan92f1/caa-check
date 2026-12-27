"""Build the CA identifier table from the CCADB "CAA Identifiers" report.

The Common CA Database publishes, for every intermediate certificate, the
CAA issuer domain names its operator recognizes:
https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2
(linked from https://www.ccadb.org/resources). The report has the columns
``Subject``, ``Subject Key Identifier (Hex)``, ``Intermediate Certificate``
and ``Recognized CAA Domains`` (comma-separated).

This module groups the domains by the organization (``O=``) in the
certificate subject and writes them as JSON. It is run by the
``refresh-caa-ids`` workflow::

    python -m caa_check.ccadb report.csv src/caa_check/data/ccadb_caa_identifiers.json

The output file is only rewritten when the organizations or domains change,
so the retrieval date records when the data last changed.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from caa_check.records import is_issuer_domain_name

SOURCE_URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2"
SUBJECT_COLUMN = "Subject"
NAME_COLUMN = "Intermediate Certificate"
DOMAINS_COLUMN = "Recognized CAA Domains"

_SPLIT_RE = re.compile(r"[\s,;]+")


@dataclass
class Table:
    organizations: dict[str, list[str]] = field(default_factory=dict)
    rejected: list[str] = field(default_factory=list)

    def content(self) -> dict[str, Any]:
        return {"organizations": self.organizations, "rejected": self.rejected}


def subject_attributes(subject: str) -> dict[str, str]:
    """Parse ``CN=x; O=y; C=z`` into a dict (first occurrence of each key wins)."""
    attrs: dict[str, str] = {}
    for part in subject.split("; "):
        key, sep, value = part.partition("=")
        if sep and key.strip() and key.strip() not in attrs:
            attrs[key.strip()] = value.strip()
    return attrs


def organization_of(subject: str, fallback: str = "") -> str:
    """The subject's O=, else OU=, else CN=, else ``fallback``."""
    attrs = subject_attributes(subject)
    for key in ("O", "OU", "CN"):
        if attrs.get(key):
            return attrs[key]
    return fallback.strip()


def parse_report(text: str) -> Table:
    """Group the report's CAA domains by organization."""
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff"), newline=""))
    fields = reader.fieldnames or []
    for column in (SUBJECT_COLUMN, DOMAINS_COLUMN):
        if column not in fields:
            raise ValueError(f"column {column!r} missing from the report (got {fields})")
    groups: dict[str, set[str]] = {}
    rejected: set[str] = set()
    for row in reader:
        org = organization_of(row.get(SUBJECT_COLUMN) or "", row.get(NAME_COLUMN) or "")
        for token in _SPLIT_RE.split(row.get(DOMAINS_COLUMN) or ""):
            domain = token.strip().lower().rstrip(".")
            if not domain:
                continue
            if not org or not is_issuer_domain_name(domain):
                rejected.add(token.strip())
                continue
            groups.setdefault(org, set()).add(domain)
    return Table(
        organizations={org: sorted(domains) for org, domains in sorted(groups.items())},
        rejected=sorted(rejected),
    )


def render(table: Table, retrieved: str) -> str:
    data = {"source": SOURCE_URL, "retrieved": retrieved, **table.content()}
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def update(report: Path, output: Path, today: str | None = None) -> bool:
    """Regenerate ``output`` from ``report``; return True if it changed."""
    table = parse_report(report.read_text(encoding="utf-8"))
    if not table.organizations:
        raise ValueError("the report contains no CAA identifiers")
    if output.exists():
        old = json.loads(output.read_text(encoding="utf-8"))
        if {k: old.get(k) for k in ("organizations", "rejected")} == table.content():
            return False
    retrieved = today or dt.datetime.now(dt.timezone.utc).date().isoformat()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(table, retrieved), encoding="utf-8", newline="\n")
    return True


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        sys.stderr.write("usage: python -m caa_check.ccadb REPORT.csv OUTPUT.json\n")
        return 2
    changed = update(Path(args[0]), Path(args[1]))
    sys.stdout.write(f"{args[1]}: {'updated' if changed else 'unchanged'}\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

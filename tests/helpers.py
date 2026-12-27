from __future__ import annotations

from caa_check.presentation import parse_rdata
from caa_check.records import CAARecord


def rrset(*lines: str) -> list[CAARecord]:
    """Build CAA records from bare presentation-format RDATA strings."""
    return [parse_rdata(line) for line in lines]

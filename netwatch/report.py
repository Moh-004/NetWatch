"""Format findings as text or JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from netwatch.model import Finding, Severity

_ICON = {Severity.HIGH: "[HIGH]", Severity.MEDIUM: "[MED ]", Severity.LOW: "[LOW ]"}


def _when(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return str(ts)


def to_text(findings: list[Finding], conn_count: int) -> str:
    lines = [
        "=" * 64,
        "  NetWatch report",
        "=" * 64,
        f"  {len(findings)} finding(s) over {conn_count} connection(s)",
        "-" * 64,
    ]
    if not findings:
        lines.append("  Nothing suspicious.")
    for f in findings:
        lines.append(f"  {_ICON[f.severity]} {f.title}")
        lines.append(f"       {f.detail}")
        lines.append(f"       {_when(f.first_seen)} -> {_when(f.last_seen)}")
    lines.append("=" * 64)
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    data = [
        {
            "kind": f.kind,
            "severity": f.severity.label,
            "src_ip": f.src_ip,
            "title": f.title,
            "detail": f.detail,
            "first_seen": f.first_seen,
            "last_seen": f.last_seen,
            "evidence": f.evidence,
        }
        for f in findings
    ]
    return json.dumps(data, indent=2)

"""Run every detector over a set of connections."""

from __future__ import annotations

from dataclasses import dataclass

from netwatch import beacon, portscan
from netwatch.model import Connection, Finding


@dataclass
class Thresholds:
    scan_ports: int = 15
    scan_hosts: int = 15
    scan_window: float = 60.0
    beacon_min_events: int = 6
    beacon_max_jitter: float = 0.15


def analyze(conns: list[Connection], t: Thresholds | None = None) -> list[Finding]:
    t = t or Thresholds()
    findings: list[Finding] = []
    findings += portscan.detect_vertical(conns, t.scan_ports, t.scan_window)
    findings += portscan.detect_horizontal(conns, t.scan_hosts, t.scan_window)
    findings += beacon.detect(conns, t.beacon_min_events, t.beacon_max_jitter)
    findings.sort(key=lambda f: (-int(f.severity), f.first_seen))
    return findings

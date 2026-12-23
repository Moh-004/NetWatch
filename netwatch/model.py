"""Data structures for NetWatch."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.title()


@dataclass(frozen=True)
class Connection:
    """One network connection record from a log."""

    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str = "tcp"
    bytes_sent: int = 0


@dataclass(frozen=True)
class Finding:
    """Something a detector flagged."""

    kind: str  # e.g. "port_scan_vertical", "beaconing"
    severity: Severity
    src_ip: str
    title: str
    detail: str
    first_seen: float
    last_seen: float
    evidence: dict = field(default_factory=dict)

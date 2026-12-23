"""Port-scan detection.

Two shapes:

- **Vertical scan** — one source hits many different *ports* on a single host
  in a short window (mapping one machine's open services).
- **Horizontal scan** — one source hits the same *port* across many different
  *hosts* in a short window (sweeping a subnet for one service).

Both use a sliding time window so a handful of connections spread over hours
doesn't look like a scan.
"""

from __future__ import annotations

from collections import defaultdict, deque

from netwatch.model import Connection, Finding, Severity


def detect_vertical(
    conns: list[Connection], distinct_ports: int = 15, window_seconds: float = 60.0
) -> list[Finding]:
    """One source -> one host, many ports, within the window."""
    return _scan(
        conns,
        group_key=lambda c: (c.src_ip, c.dst_ip),
        element=lambda c: c.dst_port,
        threshold=distinct_ports,
        window_seconds=window_seconds,
        kind="port_scan_vertical",
        describe=lambda key, n: (
            f"Vertical port scan: {key[0]} contacted {n} distinct ports on {key[1]}",
            {"target": key[1], "distinct_ports": n},
        ),
    )


def detect_horizontal(
    conns: list[Connection], distinct_hosts: int = 15, window_seconds: float = 60.0
) -> list[Finding]:
    """One source -> one port, many hosts, within the window."""
    return _scan(
        conns,
        group_key=lambda c: (c.src_ip, c.dst_port),
        element=lambda c: c.dst_ip,
        threshold=distinct_hosts,
        window_seconds=window_seconds,
        kind="port_scan_horizontal",
        describe=lambda key, n: (
            f"Horizontal scan: {key[0]} contacted port {key[1]} on {n} distinct hosts",
            {"port": key[1], "distinct_hosts": n},
        ),
    )


def _scan(conns, group_key, element, threshold, window_seconds, kind, describe):
    groups: dict = defaultdict(list)
    for c in sorted(conns, key=lambda c: c.timestamp):
        groups[group_key(c)].append(c)

    findings: list[Finding] = []
    for key, items in groups.items():
        window: deque = deque()  # (timestamp, element) still inside the window
        best = 0
        best_span = (items[0].timestamp, items[0].timestamp)
        for c in items:
            window.append((c.timestamp, element(c)))
            while window and c.timestamp - window[0][0] > window_seconds:
                window.popleft()
            distinct = len({e for _, e in window})
            if distinct > best:
                best = distinct
                best_span = (window[0][0], c.timestamp)

        if best >= threshold:
            title, evidence = describe(key, best)
            findings.append(
                Finding(
                    kind=kind,
                    severity=Severity.HIGH if best >= threshold * 2 else Severity.MEDIUM,
                    src_ip=key[0],
                    title=title,
                    detail=f"{best} distinct in a {window_seconds:.0f}s window.",
                    first_seen=best_span[0],
                    last_seen=best_span[1],
                    evidence=evidence,
                )
            )
    return findings

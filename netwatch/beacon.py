"""Beaconing detection.

Malware that calls home (C2) tends to connect on a regular timer — every 60s,
every 5 minutes, and so on. Legitimate traffic is far burstier. So for each
``src -> dst:port`` channel we look at the gaps between connections: if there
are enough of them and they're all about the same length, that regularity is
the tell.

Regularity is measured with the coefficient of variation (stdev / mean of the
gaps). A perfect timer scores 0; bursty human traffic scores high.
"""

from __future__ import annotations

from collections import defaultdict
from statistics import mean, pstdev

from netwatch.model import Connection, Finding, Severity


def detect(
    conns: list[Connection],
    min_events: int = 6,
    max_jitter: float = 0.15,
    min_interval: float = 1.0,
) -> list[Finding]:
    """Flag src->dst:port channels whose connection timing is suspiciously regular.

    `max_jitter` is the largest coefficient of variation still considered a
    beacon; `min_interval` ignores very fast chatter that isn't a timed callback.
    """
    channels: dict = defaultdict(list)
    for c in conns:
        channels[(c.src_ip, c.dst_ip, c.dst_port)].append(c.timestamp)

    findings: list[Finding] = []
    for (src, dst, port), times in channels.items():
        times.sort()
        if len(times) < min_events:
            continue

        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        avg = mean(gaps)
        if avg < min_interval:
            continue

        jitter = pstdev(gaps) / avg if avg else 1.0
        if jitter <= max_jitter:
            findings.append(
                Finding(
                    kind="beaconing",
                    severity=Severity.HIGH if jitter <= max_jitter / 2 else Severity.MEDIUM,
                    src_ip=src,
                    title=f"Beaconing: {src} -> {dst}:{port} every ~{avg:.0f}s",
                    detail=(
                        f"{len(times)} connections, {avg:.0f}s apart, "
                        f"jitter {jitter:.2f} (0 = perfectly regular)."
                    ),
                    first_seen=times[0],
                    last_seen=times[-1],
                    evidence={
                        "dst_ip": dst,
                        "dst_port": port,
                        "connections": len(times),
                        "mean_interval_s": round(avg, 1),
                        "jitter": round(jitter, 3),
                    },
                )
            )
    return findings

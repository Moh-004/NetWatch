"""Command line: ``netwatch conns.csv --format csv``."""

from __future__ import annotations

import argparse
import sys

from netwatch.engine import Thresholds, analyze
from netwatch.parsers import PARSERS, parse
from netwatch.report import to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netwatch", description="Flag port scans and beaconing in connection logs."
    )
    p.add_argument("logfile", help="the connection log to analyse")
    p.add_argument("--format", choices=sorted(PARSERS), default="csv", help="log format")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--scan-ports", type=int, default=15, help="distinct ports for a vertical scan")
    p.add_argument("--scan-hosts", type=int, default=15, help="distinct hosts for a horizontal scan")
    p.add_argument("--window", type=float, default=60.0, help="scan time window in seconds")
    p.add_argument("--beacon-events", type=int, default=6, help="min connections to consider beaconing")
    p.add_argument("--beacon-jitter", type=float, default=0.15, help="max timing jitter for a beacon (0-1)")
    p.add_argument("--fail-on-finding", action="store_true", help="exit 1 if anything is found")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"error reading {args.logfile}: {exc}", file=sys.stderr)
        return 2

    conns = parse(text, args.format)
    thresholds = Thresholds(
        scan_ports=args.scan_ports,
        scan_hosts=args.scan_hosts,
        scan_window=args.window,
        beacon_min_events=args.beacon_events,
        beacon_max_jitter=args.beacon_jitter,
    )
    findings = analyze(conns, thresholds)
    print(to_json(findings) if args.json else to_text(findings, len(conns)))

    if args.fail_on_finding and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

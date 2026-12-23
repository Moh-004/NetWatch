"""Read connection logs into :class:`Connection` records.

Two formats:

- **csv** — a header row then rows of
  ``timestamp,src_ip,dst_ip,dst_port,protocol,bytes``. Timestamps may be epoch
  seconds or ISO-8601.
- **jsonl** — one JSON object per line with the same field names (``bytes`` or
  ``bytes_sent`` both accepted).

Malformed rows are skipped rather than aborting the whole run.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from datetime import datetime

from netwatch.model import Connection


def parse_csv(text: str) -> Iterator[Connection]:
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        conn = _from_mapping(row)
        if conn is not None:
            yield conn


def parse_jsonl(text: str) -> Iterator[Connection]:
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            conn = _from_mapping(obj)
            if conn is not None:
                yield conn


PARSERS = {"csv": parse_csv, "jsonl": parse_jsonl}


def parse(text: str, fmt: str) -> list[Connection]:
    if fmt not in PARSERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(PARSERS)}")
    return list(PARSERS[fmt](text))


def _from_mapping(row: dict) -> Connection | None:
    try:
        ts = _timestamp(row.get("timestamp") or row.get("ts") or row.get("time"))
        src = str(row["src_ip"]).strip()
        dst = str(row["dst_ip"]).strip()
        port = int(str(row.get("dst_port") or row.get("port")).strip())
    except (KeyError, TypeError, ValueError):
        return None
    if not src or not dst:
        return None

    raw_bytes = row.get("bytes_sent", row.get("bytes", 0))
    try:
        bytes_sent = int(raw_bytes) if raw_bytes not in (None, "") else 0
    except (TypeError, ValueError):
        bytes_sent = 0

    return Connection(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        dst_port=port,
        protocol=str(row.get("protocol") or row.get("proto") or "tcp").strip().lower(),
        bytes_sent=bytes_sent,
    )


def _timestamp(value: object) -> float:
    if value is None:
        raise ValueError("missing timestamp")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()

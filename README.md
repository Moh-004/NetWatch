# NetWatch

[![CI](https://github.com/Moh-004/NetWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Moh-004/NetWatch/actions/workflows/ci.yml)

Reads a network connection log and flags two things that stand out from normal traffic: **port scans**
and **beaconing** (regular C2-style callbacks). It's a companion to my log-detection project
[LogHound](https://github.com/Moh-004/LogHound) — that one looks at host logs, this one looks at the
network.

I built it to learn how you spot an attacker from traffic metadata alone, without reading packet
contents. The interesting part is that both detections come down to a statistical shape rather than a
signature: a scan is *fan-out* (one source touching many ports or hosts fast), and a beacon is
*regularity* (connections spaced on a timer).

## Example

```
$ netwatch samples/conns.csv

================================================================
  NetWatch report
================================================================
  2 finding(s) over 52 connection(s)
----------------------------------------------------------------
  [HIGH] Beaconing: 10.0.0.80 -> 203.0.113.10:443 every ~60s
       12 connections, 60s apart, jitter 0.03 (0 = perfectly regular).
  [MED ] Vertical port scan: 10.0.0.66 contacted 25 distinct ports on 10.0.0.5
       25 distinct in a 60s window.
================================================================
```

## What it detects

- **Vertical port scan** — one source contacting many *ports* on a single host in a short window
  (mapping one machine's services).
- **Horizontal scan** — one source contacting the same *port* across many *hosts* in a short window
  (sweeping a subnet for one service).
- **Beaconing** — a `source -> host:port` channel whose connections are spaced on a regular timer.
  Regularity is measured with the coefficient of variation of the gaps (a perfect timer scores 0;
  bursty human traffic scores high), so normal browsing doesn't trip it.

## Input

A connection log in **csv** (a header then `timestamp,src_ip,dst_ip,dst_port,protocol,bytes`) or
**jsonl** (one object per line with the same fields). Timestamps can be epoch seconds or ISO-8601.
This is the kind of metadata a firewall, NetFlow export or Zeek `conn.log` gives you. Malformed rows
are skipped rather than aborting the run.

## Usage

```bash
netwatch conns.csv                      # text report
netwatch conns.jsonl --format jsonl     # JSON lines input
netwatch conns.csv --json               # machine-readable output
netwatch conns.csv --fail-on-finding    # exit 1 if anything is found (for pipelines)

# tune the thresholds
netwatch conns.csv --scan-ports 20 --window 30 --beacon-jitter 0.1
```

## How it's built

```
netwatch/
├── model.py      Connection and Finding records
├── parsers.py    csv / jsonl -> Connection
├── portscan.py   vertical and horizontal scan detection (sliding window)
├── beacon.py     beaconing detection (timing regularity)
├── engine.py     runs every detector, applies thresholds
├── report.py     text / JSON output
└── cli.py        command line
```

## Install

```bash
git clone https://github.com/Moh-004/NetWatch.git
cd NetWatch
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Tests

```bash
pytest -v        # 20 tests
ruff check .
bandit -r netwatch -c pyproject.toml
```

Tests cover parsing (including skipping bad rows), both scan directions, the time-window logic (a
slow scan spread out isn't flagged), and beaconing (regular vs bursty, per-channel, and ignoring
sub-second chatter).

## Notes and limits

- It works on connection metadata, not packet contents, so it can't see *what* was sent — only the
  pattern of connections.
- Thresholds are deliberately simple and tunable. A real sensor would also whitelist known-good
  beacons (NTP, software update checks) to cut false positives.
- A learning project, not a production IDS.

## What I learned

<!-- This is a starting draft — run it on your own data and rewrite it in your own words. -->
What surprised me is how much you can catch from connection metadata alone. I expected to need packet
contents, but a scan and a beacon each have a distinctive *shape* in time. The beaconing detector
taught me the most: my first version just checked that connections were evenly spaced, which flagged
anything periodic, including legitimate update checks. Measuring the coefficient of variation and
setting a sensible minimum interval cut most of that noise. It made the false-positive problem in
detection very concrete.

## Ideas for later

- [ ] Whitelist known-good periodic traffic (NTP, update checks)
- [ ] Flag data exfiltration by bytes-per-connection
- [ ] Read Zeek `conn.log` directly
- [ ] Feed findings into LogHound as events

## License

MIT

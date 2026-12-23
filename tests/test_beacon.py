from netwatch.beacon import detect
from netwatch.model import Connection


def channel(times, src="10.0.0.1", dst="203.0.113.5", port=443):
    return [Connection(timestamp=t, src_ip=src, dst_ip=dst, dst_port=port) for t in times]


def test_regular_beacon_detected():
    times = [i * 60 for i in range(10)]  # exactly every 60s
    findings = detect(channel(times))
    assert len(findings) == 1
    assert findings[0].kind == "beaconing"
    assert findings[0].evidence["mean_interval_s"] == 60


def test_small_jitter_still_detected():
    times = [0, 60, 121, 179, 240, 301, 360]  # ~60s with a little wobble
    assert len(detect(channel(times), max_jitter=0.15)) == 1


def test_irregular_traffic_not_flagged():
    times = [0, 5, 400, 410, 1200, 1205, 3000]  # bursty, not a timer
    assert detect(channel(times)) == []


def test_too_few_events_not_flagged():
    assert detect(channel([0, 60, 120]), min_events=6) == []


def test_each_channel_evaluated_separately():
    conns = channel([i * 60 for i in range(8)], dst="203.0.113.5")
    conns += channel([i * 90 for i in range(8)], dst="203.0.113.6")
    findings = detect(conns)
    assert len(findings) == 2
    ports = {f.evidence["dst_ip"] for f in findings}
    assert ports == {"203.0.113.5", "203.0.113.6"}


def test_fast_chatter_ignored():
    # sub-second intervals aren't a timed callback
    times = [i * 0.1 for i in range(20)]
    assert detect(channel(times), min_interval=1.0) == []

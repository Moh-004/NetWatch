from netwatch.model import Connection
from netwatch.portscan import detect_horizontal, detect_vertical


def conn(ts, src, dst, port):
    return Connection(timestamp=ts, src_ip=src, dst_ip=dst, dst_port=port)


def test_vertical_scan_detected():
    conns = [conn(i, "10.0.0.1", "10.0.0.2", 20 + i) for i in range(20)]
    findings = detect_vertical(conns, distinct_ports=15, window_seconds=60)
    assert len(findings) == 1
    assert findings[0].kind == "port_scan_vertical"
    assert findings[0].evidence["distinct_ports"] >= 15


def test_vertical_scan_needs_enough_ports():
    conns = [conn(i, "10.0.0.1", "10.0.0.2", 20 + i) for i in range(10)]
    assert detect_vertical(conns, distinct_ports=15) == []


def test_slow_scan_outside_window_not_flagged():
    # 20 ports but one every 10s => never 15 within a 60s window
    conns = [conn(i * 10, "10.0.0.1", "10.0.0.2", 20 + i) for i in range(20)]
    assert detect_vertical(conns, distinct_ports=15, window_seconds=60) == []


def test_repeated_same_port_is_not_a_scan():
    conns = [conn(i, "10.0.0.1", "10.0.0.2", 443) for i in range(30)]
    assert detect_vertical(conns, distinct_ports=15) == []


def test_horizontal_scan_detected():
    conns = [conn(i, "10.0.0.1", f"10.0.0.{i}", 445) for i in range(20)]
    findings = detect_horizontal(conns, distinct_hosts=15, window_seconds=60)
    assert len(findings) == 1
    assert findings[0].kind == "port_scan_horizontal"


def test_scans_are_per_source():
    conns = []
    for src in ("10.0.0.1", "10.0.0.2"):
        conns += [conn(i, src, "10.0.0.9", 20 + i) for i in range(20)]
    assert len(detect_vertical(conns, distinct_ports=15)) == 2

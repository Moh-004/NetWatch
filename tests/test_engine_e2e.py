from pathlib import Path

from netwatch.engine import analyze
from netwatch.parsers import parse

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "conns.csv"


def test_sample_log_flags_scan_and_beacon():
    conns = parse(SAMPLE.read_text(), "csv")
    findings = analyze(conns)
    kinds = {f.kind for f in findings}
    assert "port_scan_vertical" in kinds
    assert "beaconing" in kinds


def test_findings_sorted_by_severity():
    conns = parse(SAMPLE.read_text(), "csv")
    sevs = [int(f.severity) for f in analyze(conns)]
    assert sevs == sorted(sevs, reverse=True)


def test_benign_only_log_is_clean():
    rows = ["timestamp,src_ip,dst_ip,dst_port,protocol,bytes"]
    for i in range(5):
        rows.append(f"{i*1000},10.0.0.5,93.184.216.34,443,tcp,800")
    findings = analyze(parse("\n".join(rows), "csv"))
    assert findings == []

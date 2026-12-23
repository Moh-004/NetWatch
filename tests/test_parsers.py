from netwatch.parsers import parse, parse_csv, parse_jsonl

CSV = "timestamp,src_ip,dst_ip,dst_port,protocol,bytes\n1000,1.1.1.1,2.2.2.2,443,tcp,500\n"


def test_csv_parses_a_row():
    conns = list(parse_csv(CSV))
    assert len(conns) == 1
    c = conns[0]
    assert c.src_ip == "1.1.1.1" and c.dst_port == 443 and c.bytes_sent == 500


def test_jsonl_parses_and_accepts_bytes_sent():
    line = '{"timestamp":1000,"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":80,"bytes_sent":12}'
    c = list(parse_jsonl(line))[0]
    assert c.dst_port == 80 and c.bytes_sent == 12


def test_iso_timestamp():
    line = '{"timestamp":"2026-12-23T11:00:00Z","src_ip":"a","dst_ip":"b","dst_port":22}'
    c = list(parse_jsonl(line))[0]
    assert c.timestamp > 0


def test_bad_rows_are_skipped():
    bad = (
        "timestamp,src_ip,dst_ip,dst_port\n"
        "1000,1.1.1.1,2.2.2.2,notaport\n"   # bad port
        ",1.1.1.1,2.2.2.2,80\n"             # missing timestamp
        "1000,1.1.1.1,2.2.2.2,80\n"         # good
    )
    assert len(list(parse_csv(bad))) == 1


def test_unknown_format_raises():
    try:
        parse("", "pcap")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass

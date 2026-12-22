from pcapflow.reader import dissect_link, iter_packets


def test_iter_packets_counts(handshake_pcap):
    pkts = list(iter_packets(handshake_pcap))
    assert len(pkts) == 4
    assert all(p.ts > 0 for p in pkts)


def test_iter_packets_missing_file(tmp_path):
    import pytest
    with pytest.raises(FileNotFoundError):
        list(iter_packets(tmp_path / "nope.pcap"))


def test_dissect_link_ethernet(handshake_pcap):
    raw = next(iter_packets(handshake_pcap))
    eth = dissect_link(raw)
    assert eth is not None
    assert eth.type == 0x0800
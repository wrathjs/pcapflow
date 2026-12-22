from pcapflow import extract_flows


def test_extract_handshake_flow(handshake_pcap):
    flows = list(extract_flows(handshake_pcap))
    assert len(flows) == 1
    f = flows[0]
    assert f.key.proto == "tcp"
    assert f.key.src_port == 40000
    assert f.key.dst_port == 80
    assert f.packets_fwd == 3
    assert f.packets_rev == 1
    assert f.tcp_state == "SF"


def test_extract_dns_query(dns_pcap):
    flows = list(extract_flows(dns_pcap))
    assert len(flows) == 1
    f = flows[0]
    assert f.key.proto == "udp"
    assert "example.com" in f.dns_queries


def test_cli_emits_jsonl(handshake_pcap, tmp_path):
    from pcapflow.cli import main
    out = tmp_path / "flows.jsonl"
    rc = main([str(handshake_pcap), "-o", str(out), "--stats"])
    assert rc == 0
    lines = out.read_text().strip().splitlines()
    assert len(lines) == 1
    import json
    obj = json.loads(lines[0])
    assert obj["tcp_state"] == "SF"
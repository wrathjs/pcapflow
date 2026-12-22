import dpkt

from pcapflow.flow import (
    Flow, FlowKey, STATE_REJ, STATE_S0, STATE_SF, canonicalize,
)


def test_canonicalize_sorts_and_flags():
    k, fwd = canonicalize("tcp", "10.0.0.2", 80, "10.0.0.1", 40000)
    assert not fwd
    assert k == FlowKey("tcp", "10.0.0.1", 40000, "10.0.0.2", 80)

    k2, fwd2 = canonicalize("tcp", "10.0.0.1", 40000, "10.0.0.2", 80)
    assert fwd2
    assert k2 == k


def test_flow_add_and_bytes():
    k = FlowKey("tcp", "10.0.0.1", 40000, "10.0.0.2", 80)
    f = Flow(key=k, start_ts=1.0, end_ts=1.0)
    f.add(1.0, 60, True, dpkt.tcp.TH_SYN)
    f.add(1.1, 60, False, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
    assert f.packets_fwd == 1 and f.packets_rev == 1
    assert f.bytes_fwd == 60 and f.bytes_rev == 60
    assert f.end_ts == 1.1


def test_flow_close_states():
    k = FlowKey("tcp", "10.0.0.1", 40000, "10.0.0.2", 80)

    sf = Flow(key=k, start_ts=0, end_ts=0)
    sf.tcp_flags = dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN
    sf.close(True, True)
    assert sf.tcp_state == STATE_SF

    rej = Flow(key=k, start_ts=0, end_ts=0)
    rej.tcp_flags = dpkt.tcp.TH_SYN | dpkt.tcp.TH_RST
    rej.close(True, False)
    assert rej.tcp_state == STATE_REJ

    s0 = Flow(key=k, start_ts=0, end_ts=0)
    s0.tcp_flags = dpkt.tcp.TH_SYN
    s0.close(True, False)
    assert s0.tcp_state == STATE_S0
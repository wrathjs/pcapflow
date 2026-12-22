"""Build synthetic pcaps in tmp_path — no binary fixtures in the repo."""

from __future__ import annotations

import socket
from pathlib import Path

import dpkt
import pytest


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    with path.open("wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for ts, buf in packets:
            w.writepkt(buf, ts=ts)
    return path


def ethernet(ip_pkt: dpkt.ip.IP) -> bytes:
    eth = dpkt.ethernet.Ethernet(
        dst=b"\x00" * 6, src=b"\x00" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip_pkt
    )
    return bytes(eth)


def _ipb(addr: str) -> bytes:
    return socket.inet_aton(addr)


def tcp_packet(src: str, sport: int, dst: str, dport: int,
               flags: int, payload: bytes = b"") -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=_ipb(src), dst=_ipb(dst),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    return ethernet(ip)


def udp_packet(src: str, sport: int, dst: str, dport: int,
               payload: bytes = b"") -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    udp.ulen = 8 + len(payload)
    ip = dpkt.ip.IP(src=_ipb(src), dst=_ipb(dst),
                    p=dpkt.ip.IP_PROTO_UDP, data=udp)
    return ethernet(ip)


@pytest.fixture
def handshake_pcap(tmp_path: Path) -> Path:
    """One clean TCP flow: SYN, SYN-ACK, ACK, FIN. Expect state SF."""
    pkts = [
        (1000.0, tcp_packet("10.0.0.1", 40000, "10.0.0.2", 80, dpkt.tcp.TH_SYN)),
        (1000.1, tcp_packet("10.0.0.2", 80, "10.0.0.1", 40000,
                            dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)),
        (1000.2, tcp_packet("10.0.0.1", 40000, "10.0.0.2", 80, dpkt.tcp.TH_ACK)),
        (1000.3, tcp_packet("10.0.0.1", 40000, "10.0.0.2", 80, dpkt.tcp.TH_FIN)),
    ]
    return write_pcap(tmp_path / "handshake.pcap", pkts)


@pytest.fixture
def dns_pcap(tmp_path: Path) -> Path:
    q = dpkt.dns.DNS(
        qd=[dpkt.dns.DNS.Q(name="example.com", type=dpkt.dns.DNS_A)]
    )
    pkts = [
        (2000.0, udp_packet("10.0.0.1", 53000, "8.8.8.8", 53, bytes(q))),
        (2000.1, udp_packet("8.8.8.8", 53, "10.0.0.1", 53000, bytes(q))),
    ]
    return write_pcap(tmp_path / "dns.pcap", pkts)
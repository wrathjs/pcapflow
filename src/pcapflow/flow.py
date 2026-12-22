"""Flow identity, canonical direction, TCP state. Pure logic, no I/O."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

# Zeek-style TCP states, so analysts read them without a legend.
STATE_S0 = "S0"    # syn seen, no reply
STATE_SF = "SF"    # syn + fin, clean close
STATE_REJ = "REJ"  # syn + rst, rejected
STATE_OTH = "OTH"  # anything else

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_ACK = 0x10


class FlowKey(NamedTuple):
    proto: str        # "tcp" | "udp" | "icmp" | "other"
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int


def canonicalize(proto: str, src_ip: str, src_port: int,
                 dst_ip: str, dst_port: int) -> tuple[FlowKey, bool]:
    """Return (canonical_key, is_forward). Lower (ip, port) is forward."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a <= b:
        return FlowKey(proto, src_ip, src_port, dst_ip, dst_port), True
    return FlowKey(proto, dst_ip, dst_port, src_ip, src_port), False


@dataclass
class Flow:
    key: FlowKey
    start_ts: float
    end_ts: float
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    tcp_flags: int = 0
    tcp_state: str = STATE_OTH
    dns_queries: list[str] = field(default_factory=list)
    tls_sni: str | None = None

    def add(self, ts: float, length: int, is_forward: bool,
            tcp_flags: int = 0) -> None:
        if is_forward:
            self.packets_fwd += 1
            self.bytes_fwd += length
        else:
            self.packets_rev += 1
            self.bytes_rev += length
        if ts > self.end_ts:
            self.end_ts = ts
        self.tcp_flags |= tcp_flags

    def close(self, saw_syn: bool, saw_synack: bool) -> None:
        """Finalize TCP state from accumulated flags. No-op for UDP."""
        if self.key.proto != "tcp":
            self.tcp_state = STATE_OTH
            return
        flags = self.tcp_flags
        if saw_syn and (flags & _TCP_RST):
            self.tcp_state = STATE_REJ
        elif saw_syn and (flags & _TCP_FIN):
            self.tcp_state = STATE_SF
        elif saw_syn and saw_synack:
            self.tcp_state = STATE_OTH
        elif saw_syn:
            self.tcp_state = STATE_S0
        else:
            self.tcp_state = STATE_OTH

    def to_dict(self) -> dict:
        return {
            "proto": self.key.proto,
            "src_ip": self.key.src_ip,
            "src_port": self.key.src_port,
            "dst_ip": self.key.dst_ip,
            "dst_port": self.key.dst_port,
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "packets_fwd": self.packets_fwd,
            "packets_rev": self.packets_rev,
            "bytes_fwd": self.bytes_fwd,
            "bytes_rev": self.bytes_rev,
            "tcp_flags": self.tcp_flags,
            "tcp_state": self.tcp_state,
            "dns_queries": self.dns_queries,
            "tls_sni": self.tls_sni,
        }
"""Public API: wire reader -> dissect -> flow, yield completed Flows."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Iterator

import dpkt

from .flow import Flow, canonicalize, STATE_OTH
from .reader import dissect_link, iter_packets

_TCP = dpkt.tcp.TCP
_UDP = dpkt.udp.UDP


def _ip_str(ip: bytes) -> str:
    if len(ip) == 4:
        return socket.inet_ntop(socket.AF_INET, ip)
    return socket.inet_ntop(socket.AF_INET6, ip)


def _l4(pkt) -> tuple[str, bytes, int, int, int] | None:
    """Return (proto, payload, sport, dport, tcp_flags) or None."""
    if not isinstance(pkt, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return None
    l4 = pkt.data
    if isinstance(l4, _TCP):
        return "tcp", bytes(l4.data), l4.sport, l4.dport, l4.flags
    if isinstance(l4, _UDP):
        return "udp", bytes(l4.data), l4.sport, l4.dport, 0
    if isinstance(l4, dpkt.icmp.ICMP):
        return "icmp", bytes(l4.data), 0, 0, 0
    return "other", bytes(l4), 0, 0, 0


def extract_flows(path: str | Path, idle_timeout: float = 120.0) -> Iterator[Flow]:
    """Yield Flow objects from a capture, closing a flow on idle timeout."""
    open_flows: dict[tuple, Flow] = {}
    saw_syn: dict[tuple, bool] = {}
    saw_synack: dict[tuple, bool] = {}
    last_ts: dict[tuple, float] = {}

    for raw in iter_packets(path):
        eth = dissect_link(raw)
        if eth is None:
            continue
        ip = eth.data
        l4 = _l4(ip)
        if l4 is None:
            continue
        proto, payload, sport, dport, tcp_flags = l4
        src_ip = _ip_str(ip.src)
        dst_ip = _ip_str(ip.dst)
        pkt_len = len(raw.data)

        key, is_fwd = canonicalize(proto, src_ip, sport, dst_ip, dport)
        gkey = (key.proto, key.src_ip, key.src_port, key.dst_ip, key.dst_port)

        cur = open_flows.get(gkey)
        if cur is not None and (raw.ts - last_ts[gkey]) > idle_timeout:
            yield _finish(cur, saw_syn.get(gkey, False), saw_synack.get(gkey, False))
            cur = None

        if cur is None:
            cur = Flow(key=key, start_ts=raw.ts, end_ts=raw.ts)
            open_flows[gkey] = cur
            saw_syn[gkey] = False
            saw_synack[gkey] = False

        cur.add(raw.ts, pkt_len, is_fwd, tcp_flags)
        last_ts[gkey] = raw.ts

        if proto == "tcp":
            if tcp_flags & dpkt.tcp.TH_SYN and not (tcp_flags & dpkt.tcp.TH_ACK):
                if is_fwd:
                    saw_syn[gkey] = True
            if tcp_flags & dpkt.tcp.TH_SYN and tcp_flags & dpkt.tcp.TH_ACK:
                saw_synack[gkey] = True

        if proto == "udp" and (sport == 53 or dport == 53) and payload:
            name = _dns_name(payload)
            if name and name not in cur.dns_queries:
                cur.dns_queries.append(name)

        if proto == "tcp" and (sport == 443 or dport == 443) and payload and not cur.tls_sni:
            sni = _tls_sni(payload)
            if sni:
                cur.tls_sni = sni

    for gkey, cur in open_flows.items():
        yield _finish(cur, saw_syn.get(gkey, False), saw_synack.get(gkey, False))


def _finish(flow: Flow, syn: bool, synack: bool) -> Flow:
    flow.close(syn, synack)
    if flow.tcp_state == STATE_OTH and flow.key.proto != "tcp":
        flow.tcp_state = STATE_OTH
    return flow


def _dns_name(payload: bytes) -> str | None:
    try:
        dns = dpkt.dns.DNS(payload)
    except (dpkt.UnpackError, ValueError):
        return None
    if dns.qd:
        return dns.qd[0].name or None
    return None


def _tls_sni(payload: bytes) -> str | None:
    """Parse a TLS ClientHello record and return SNI, or None."""
    if len(payload) < 5 or payload[0] != 0x16:
        return None
    try:
        # handshake header: 5 bytes record, then 4 bytes handshake
        if payload[5] != 0x01:
            return None
        record_len = int.from_bytes(payload[3:5], "big")
        body = payload[5:5 + record_len]
        pos = 4 + 2 + 32              # handshake hdr + version + random
        sid_len = body[pos]
        pos += 1 + sid_len
        cs_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2 + cs_len
        comp_len = body[pos]
        pos += 1 + comp_len
        ext_total = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        end = pos + ext_total
        while pos + 4 <= end:
            etype = int.from_bytes(body[pos:pos + 2], "big")
            elen = int.from_bytes(body[pos + 2:pos + 4], "big")
            pos += 4
            if etype == 0x0000:       # server_name
                if body[pos] == 0x00:
                    nlen = int.from_bytes(body[pos + 3:pos + 5], "big")
                    return body[pos + 5:pos + 5 + nlen].decode("ascii", "replace")
            pos += elen
    except (IndexError, ValueError):
        return None
    return None
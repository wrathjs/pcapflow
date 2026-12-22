"""Lowest layer: pcap/pcapng -> raw packet iterator. No protocol knowledge."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import dpkt


@dataclass(frozen=True)
class RawPacket:
    ts: float          # epoch seconds, float
    data: bytes        # link-layer frame
    linktype: int      # dpkt.pcap.DLT_*


def iter_packets(path: str | Path) -> Iterator[RawPacket]:
    """Yield packets from a .pcap or .pcapng file, one at a time.

    Raises FileNotFoundError if path is missing.
    Raises ValueError if the capture format is unsupported.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(p)

    with p.open("rb") as fh:
        try:
            cap = dpkt.pcap.Reader(fh)
        except (dpkt.NeedData, ValueError):
            fh.seek(0)
            try:
                cap = dpkt.pcapng.Reader(fh)
            except (dpkt.NeedData, ValueError) as exc:
                raise ValueError(f"unsupported capture format: {p}") from exc

        linktype = getattr(cap, "datalink", lambda: 0)()
        for ts, buf in cap:
            yield RawPacket(ts=float(ts), data=bytes(buf), linktype=linktype)


def dissect_link(pkt: RawPacket) -> dpkt.ethernet.Ethernet | None:
    """Strip link layer. Returns Ethernet, or None if unparseable."""
    try:
        if pkt.linktype == dpkt.pcap.DLT_EN10MB:
            return dpkt.ethernet.Ethernet(pkt.data)
        if pkt.linktype == dpkt.pcap.DLT_RAW:
            return dpkt.ethernet.Ethernet(
                dpkt.ethernet.ETH_TYPE_IP.to_bytes(2, "big") + pkt.data
            )
        if pkt.linktype == dpkt.pcap.DLT_LINUX_SLL:
            return dpkt.sll.SLL(pkt.data)
        return dpkt.ethernet.Ethernet(pkt.data)
    except (dpkt.UnpackError, ValueError):
        return None
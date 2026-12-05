"""Zero-copy parsing of Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP headers.

All header layouts are pre-compiled ``struct.Struct`` objects and every slice is a
``memoryview`` so no packet bytes are copied except the (optional) payload preview.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from functools import lru_cache
from struct import Struct
from typing import Optional, Tuple, Union

Buffer = Union[bytes, bytearray, memoryview]

_ETH = Struct("!6s6sH")
_VLAN = Struct("!HH")  # TCI, inner EtherType
_IPV4 = Struct("!BBHHHBBH4s4s")
_IPV6 = Struct("!IHBB16s16s")
_TCP = Struct("!HHIIBBHHH")
_UDP = Struct("!HHHH")
_ICMP = Struct("!BBH")

ETH_P_IPV4 = 0x0800
ETH_P_IPV6 = 0x86DD
_VLAN_TYPES = frozenset((0x8100, 0x88A8))

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMPV6 = 58

PROTOCOL_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPV6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPV6",
    89: "OSPF",
    132: "SCTP",
}

_TCP_FLAG_BITS = (
    (0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
    (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"),
)
_IPV6_SKIPPABLE = frozenset((0, 43, 60))  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44


@dataclass(frozen=True, slots=True)
class Packet:
    """A decoded IP packet. ``length`` is the IP-level size in bytes."""

    timestamp: float
    length: int
    ip_version: int
    src: str
    dst: str
    protocol: int
    proto_name: str
    ttl: int
    src_port: Optional[int]
    dst_port: Optional[int]
    detail: str          # "flags=SYN,ACK" for TCP, "type=8 code=0" for ICMP
    payload_len: int
    payload: bytes       # truncated preview (may be empty)


@lru_cache(maxsize=256)
def tcp_flags_str(flags: int) -> str:
    names = [name for bit, name in _TCP_FLAG_BITS if flags & bit]
    return ",".join(names) if names else "NONE"


@lru_cache(maxsize=256)
def protocol_name(proto: int) -> str:
    return PROTOCOL_NAMES.get(proto, f"PROTO{proto}")


def parse_frame(
    buf: Buffer,
    *,
    timestamp: float,
    link_layer: bool = True,
    payload_preview: int = 0,
) -> Optional[Packet]:
    """Decode one captured frame.

    ``link_layer=True`` means ``buf`` starts with an Ethernet header (Linux AF_PACKET);
    otherwise it starts at the IP header (Windows SIO_RCVALL). Returns ``None`` for
    non-IP traffic (e.g. ARP) and for malformed or truncated frames.
    """
    view = buf if isinstance(buf, memoryview) else memoryview(buf)
    if not link_layer:
        if not view:
            return None
        version = view[0] >> 4
        if version == 4:
            return _parse_ipv4(view, timestamp, payload_preview)
        if version == 6:
            return _parse_ipv6(view, timestamp, payload_preview)
        return None

    total = len(view)
    if total < _ETH.size:
        return None
    ethertype = _ETH.unpack_from(view)[2]
    off = _ETH.size
    while ethertype in _VLAN_TYPES:  # 802.1Q / QinQ
        if total < off + _VLAN.size:
            return None
        ethertype = _VLAN.unpack_from(view, off)[1]
        off += _VLAN.size
    if ethertype == ETH_P_IPV4:
        return _parse_ipv4(view[off:], timestamp, payload_preview)
    if ethertype == ETH_P_IPV6:
        return _parse_ipv6(view[off:], timestamp, payload_preview)
    return None


def _parse_ipv4(ip: memoryview, ts: float, preview: int) -> Optional[Packet]:
    if len(ip) < 20:
        return None
    vihl, _tos, tot_len, _ident, frag, ttl, proto, _csum, src, dst = _IPV4.unpack_from(ip)
    ihl = (vihl & 0x0F) << 2
    if vihl >> 4 != 4 or ihl < 20 or len(ip) < ihl:
        return None
    if tot_len:  # tot_len == 0 happens with TCP segmentation offload; keep the full buffer
        if tot_len < ihl:
            return None
        if tot_len < len(ip):
            ip = ip[:tot_len]  # strip Ethernet padding / trailers
    l4 = ip[ihl:] if not (frag & 0x1FFF) else None  # non-first fragments carry no L4 header
    sport, dport, detail, plen, payload = _parse_l4(proto, l4, preview)
    return Packet(
        ts, len(ip), 4, socket.inet_ntoa(src), socket.inet_ntoa(dst),
        proto, protocol_name(proto), ttl, sport, dport, detail, plen, payload,
    )


def _parse_ipv6(ip: memoryview, ts: float, preview: int) -> Optional[Packet]:
    if len(ip) < 40:
        return None
    vtf, plen, nxt, hlim, src, dst = _IPV6.unpack_from(ip)
    if vtf >> 28 != 6:
        return None
    if plen and 40 + plen < len(ip):
        ip = ip[: 40 + plen]
    proto, l4 = _walk_ipv6_extensions(ip, nxt)
    sport, dport, detail, pl, payload = _parse_l4(proto, l4, preview)
    return Packet(
        ts, len(ip), 6,
        socket.inet_ntop(socket.AF_INET6, src), socket.inet_ntop(socket.AF_INET6, dst),
        proto, protocol_name(proto), hlim, sport, dport, detail, pl, payload,
    )


def _walk_ipv6_extensions(ip: memoryview, nxt: int) -> Tuple[int, Optional[memoryview]]:
    off = 40
    n = len(ip)
    while True:
        if nxt in _IPV6_SKIPPABLE:
            if n < off + 8:
                return nxt, None
            nxt, off = ip[off], off + (ip[off + 1] + 1) * 8
        elif nxt == _IPV6_FRAGMENT:
            if n < off + 8:
                return nxt, None
            frag_offset = ((ip[off + 2] << 8) | ip[off + 3]) >> 3
            nxt, off = ip[off], off + 8
            if frag_offset:
                return nxt, None
        else:
            return nxt, (ip[off:] if off <= n else None)


def _parse_l4(
    proto: int, l4: Optional[memoryview], preview: int
) -> Tuple[Optional[int], Optional[int], str, int, bytes]:
    """Return ``(src_port, dst_port, detail, payload_len, payload_preview)``."""
    if l4 is None:
        return None, None, "", 0, b""
    n = len(l4)
    sport = dport = None
    detail = ""
    if proto == IPPROTO_TCP and n >= 20:
        sport, dport, _seq, _ack, off_byte, flags, _win, _csum, _urg = _TCP.unpack_from(l4)
        hdr = (off_byte >> 4) << 2
        payload = l4[hdr:] if 20 <= hdr <= n else l4[n:]
        detail = "flags=" + tcp_flags_str(flags)
    elif proto == IPPROTO_UDP and n >= 8:
        sport, dport, ulen, _csum = _UDP.unpack_from(l4)
        payload = l4[8:ulen] if 8 <= ulen <= n else l4[8:]
    elif proto in (IPPROTO_ICMP, IPPROTO_ICMPV6) and n >= 4:
        icmp_type, icmp_code, _csum = _ICMP.unpack_from(l4)
        payload = l4[4:]
        detail = f"type={icmp_type} code={icmp_code}"
    else:
        payload = l4
    return sport, dport, detail, len(payload), (bytes(payload[:preview]) if preview > 0 else b"")

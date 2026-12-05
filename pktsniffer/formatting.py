"""Human- and machine-readable renderings of a :class:`~pktsniffer.parsers.Packet`."""

from __future__ import annotations

import json
from typing import Optional

from .parsers import Packet

_ASCII = bytes(b if 32 <= b < 127 else 46 for b in range(256))


def ascii_preview(data: bytes) -> str:
    return data.translate(_ASCII).decode("ascii")


def _endpoint(addr: str, port: Optional[int], version: int) -> str:
    if port is None:
        return addr
    return f"[{addr}]:{port}" if version == 6 else f"{addr}:{port}"


def format_packet(p: Packet) -> str:
    line = (
        f"{p.proto_name:<6} {_endpoint(p.src, p.src_port, p.ip_version)} -> "
        f"{_endpoint(p.dst, p.dst_port, p.ip_version)} len={p.length} ttl={p.ttl}"
    )
    if p.detail:
        line += f" {p.detail}"
    line += f" payload={p.payload_len}B"
    if p.payload:
        line += f" hex={p.payload.hex(' ')} ascii=|{ascii_preview(p.payload)}|"
    return line


def packet_to_json(p: Packet) -> str:
    return json.dumps(
        {
            "ts": round(p.timestamp, 6),
            "ip_version": p.ip_version,
            "proto": p.proto_name,
            "src": p.src,
            "src_port": p.src_port,
            "dst": p.dst,
            "dst_port": p.dst_port,
            "len": p.length,
            "ttl": p.ttl,
            "detail": p.detail,
            "payload_len": p.payload_len,
            "payload_hex": p.payload.hex(),
        },
        separators=(",", ":"),
    )

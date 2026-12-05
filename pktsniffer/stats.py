"""Bounded-memory traffic statistics."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, Dict, List, Optional

from .parsers import Packet

OVERFLOW = "<other>"


def human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{int(n)} B" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    raise AssertionError("unreachable")


class TrafficStats:
    """Aggregates per-protocol, per-host, per-port and TCP-flag counters.

    High-cardinality counters (hosts, ports) are capped at ``max_tracked`` distinct keys;
    additional keys are folded into ``<other>`` so memory stays bounded on long captures.
    """

    def __init__(self, max_tracked: int = 10_000) -> None:
        self.max_tracked = max_tracked
        self.started_at = time.time()
        self._t0 = time.monotonic()
        self._t1: Optional[float] = None
        self.packets = 0
        self.bytes = 0
        self.payload_bytes = 0
        self.min_size = 0
        self.max_size = 0
        self.ignored = 0   # non-IP or malformed frames
        self.filtered = 0  # valid packets rejected by the filter
        self.proto_packets: Counter = Counter()
        self.proto_bytes: Counter = Counter()
        self.ip_versions: Counter = Counter()
        self.src_bytes: Counter = Counter()
        self.dst_bytes: Counter = Counter()
        self.ports: Counter = Counter()
        self.tcp_flags: Counter = Counter()

    # -- recording ------------------------------------------------------------------
    def _bump(self, counter: Counter, key: Any, inc: int) -> None:
        if key in counter or len(counter) < self.max_tracked:
            counter[key] += inc
        else:
            counter[OVERFLOW] += inc

    def record(self, p: Packet) -> None:
        size = p.length
        if self.packets == 0:
            self.min_size = self.max_size = size
        elif size < self.min_size:
            self.min_size = size
        elif size > self.max_size:
            self.max_size = size
        self.packets += 1
        self.bytes += size
        self.payload_bytes += p.payload_len
        self.proto_packets[p.proto_name] += 1
        self.proto_bytes[p.proto_name] += size
        self.ip_versions[p.ip_version] += 1
        self._bump(self.src_bytes, p.src, size)
        self._bump(self.dst_bytes, p.dst, size)
        if p.dst_port is not None:
            self._bump(self.ports, (p.proto_name, p.dst_port), 1)
        if p.proto_name == "TCP":
            self.tcp_flags[p.detail[6:]] += 1

    def finish(self) -> None:
        self._t1 = time.monotonic()

    @property
    def elapsed(self) -> float:
        return (self._t1 if self._t1 is not None else time.monotonic()) - self._t0

    # -- reporting ------------------------------------------------------------------
    @staticmethod
    def _top(counter: Counter, n: int) -> List[tuple]:
        return [(k, v) for k, v in counter.most_common(n + 1) if k != OVERFLOW][:n]

    def to_dict(self, top_n: int = 10) -> Dict[str, Any]:
        el = self.elapsed
        return {
            "started_at": self.started_at,
            "duration_s": round(el, 3),
            "packets": self.packets,
            "bytes": self.bytes,
            "payload_bytes": self.payload_bytes,
            "packets_per_s": round(self.packets / el, 2) if el > 0 else 0.0,
            "bits_per_s": round(self.bytes * 8 / el, 2) if el > 0 else 0.0,
            "min_packet_size": self.min_size,
            "max_packet_size": self.max_size,
            "ignored_frames": self.ignored,
            "filtered_packets": self.filtered,
            "protocols": {
                k: {"packets": v, "bytes": self.proto_bytes[k]}
                for k, v in self.proto_packets.most_common()
            },
            "ip_versions": {f"IPv{k}": v for k, v in self.ip_versions.items()},
            "top_sources_bytes": dict(self._top(self.src_bytes, top_n)),
            "top_destinations_bytes": dict(self._top(self.dst_bytes, top_n)),
            "top_destination_ports": {
                f"{proto}/{port}": c for (proto, port), c in self._top(self.ports, top_n)
            },
            "tcp_flag_combinations": dict(self.tcp_flags.most_common()),
        }

    def render(self, title: str, top_n: int = 5) -> List[str]:
        el = self.elapsed
        pps = self.packets / el if el > 0 else 0.0
        bps = self.bytes * 8 / el if el > 0 else 0.0
        avg = self.bytes / self.packets if self.packets else 0
        out = [
            f"==== {title} ====",
            f"Duration       : {el:,.1f} s",
            f"Packets        : {self.packets:,} ({pps:,.1f} pkt/s)",
            f"Bytes          : {human_bytes(self.bytes)} ({bps / 1000:,.1f} kbit/s)",
            f"Packet size    : avg {avg:,.0f} B, min {self.min_size}, max {self.max_size}",
            f"Payload bytes  : {human_bytes(self.payload_bytes)}",
            f"Not decoded    : {self.ignored:,} (non-IP/malformed), filtered out: {self.filtered:,}",
        ]
        if self.packets:
            out.append("Protocols      : " + ", ".join(
                f"{k} {v:,} ({v * 100 / self.packets:.1f}%, {human_bytes(self.proto_bytes[k])})"
                for k, v in self.proto_packets.most_common()
            ))
            out.append(f"Top sources (bytes, top {top_n}):")
            out += [f"  {k:<40} {human_bytes(v)}" for k, v in self._top(self.src_bytes, top_n)]
            out.append(f"Top destinations (bytes, top {top_n}):")
            out += [f"  {k:<40} {human_bytes(v)}" for k, v in self._top(self.dst_bytes, top_n)]
            ports = self._top(self.ports, top_n)
            if ports:
                out.append(f"Top destination ports (packets, top {top_n}):")
                out += [f"  {proto + '/' + str(port):<40} {c:,}" for (proto, port), c in ports]
            if self.tcp_flags:
                out.append("TCP flags      : " + ", ".join(
                    f"{k} {v:,}" for k, v in self.tcp_flags.most_common(top_n)))
        return out

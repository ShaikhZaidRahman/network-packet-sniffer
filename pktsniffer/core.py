"""Capture loop, packet filter and configuration."""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .capture import RawCapture
from .formatting import format_packet, packet_to_json
from .logs import MAIN_LOGGER, PACKET_LOGGER
from .parsers import Packet, parse_frame
from .stats import TrafficStats


@dataclass(frozen=True)
class SnifferConfig:
    interface: Optional[str] = None
    count: int = 0                      # stop after N matching packets (0 = unlimited)
    duration: float = 0.0               # stop after N seconds (0 = unlimited)
    protocols: frozenset = frozenset()  # upper-case names, e.g. {"TCP", "UDP"}
    ports: frozenset = frozenset()
    hosts: frozenset = frozenset()      # normalised IP strings
    payload_bytes: int = 0              # bytes of payload to include in log lines
    stats_interval: float = 30.0        # periodic summary every N seconds (0 = off)
    top_n: int = 5
    json_packets: bool = False
    stats_json: Optional[Path] = None


class PacketFilter:
    """Cheap post-decode filter (empty criteria match everything)."""

    __slots__ = ("_protocols", "_ports", "_hosts", "_active")

    def __init__(self, protocols=frozenset(), ports=frozenset(), hosts=frozenset()) -> None:
        self._protocols, self._ports, self._hosts = protocols, ports, hosts
        self._active = bool(protocols or ports or hosts)

    def matches(self, p: Packet) -> bool:
        if not self._active:
            return True
        if self._protocols and p.proto_name not in self._protocols:
            return False
        if self._ports and p.src_port not in self._ports and p.dst_port not in self._ports:
            return False
        if self._hosts and p.src not in self._hosts and p.dst not in self._hosts:
            return False
        return True


class Sniffer:
    def __init__(self, config: SnifferConfig, stop: Optional[threading.Event] = None) -> None:
        self.config = config
        self.stop = stop or threading.Event()
        self.stats = TrafficStats()
        self._log = logging.getLogger(MAIN_LOGGER)
        self._packet_log = logging.getLogger(PACKET_LOGGER)

    def _report(self, title: str) -> None:
        for line in self.stats.render(title, self.config.top_n):
            self._log.info(line)

    def run(self) -> TrafficStats:
        cfg, stats, stop = self.config, self.stats, self.stop
        flt = PacketFilter(cfg.protocols, cfg.ports, cfg.hosts)
        render = packet_to_json if cfg.json_packets else format_packet
        emit = self._packet_log.info if self._packet_log.handlers else None
        monotonic, wall = time.monotonic, time.time

        with RawCapture(cfg.interface) as cap:
            link_layer = cap.link_layer
            self._log.info(
                "Capture started on %s | filters: protocols=%s ports=%s hosts=%s",
                cfg.interface or "all interfaces",
                sorted(cfg.protocols) or "any", sorted(cfg.ports) or "any", sorted(cfg.hosts) or "any",
            )
            start = monotonic()
            deadline = start + cfg.duration if cfg.duration else None
            next_report = start + cfg.stats_interval if cfg.stats_interval else None
            try:
                while not stop.is_set():
                    now = monotonic()
                    if deadline is not None and now >= deadline:
                        break
                    if next_report is not None and now >= next_report:
                        self._report("Traffic summary (interim)")
                        next_report = now + cfg.stats_interval
                    frame = cap.read()
                    if frame is None:
                        continue
                    pkt = parse_frame(
                        frame, timestamp=wall(), link_layer=link_layer,
                        payload_preview=cfg.payload_bytes,
                    )
                    if pkt is None:
                        stats.ignored += 1
                        continue
                    if not flt.matches(pkt):
                        stats.filtered += 1
                        continue
                    stats.record(pkt)
                    if emit is not None:
                        emit(render(pkt))
                    if cfg.count and stats.packets >= cfg.count:
                        break
            finally:
                stats.finish()

        self._log.info("Capture stopped")
        self._report("Traffic summary (final)")
        if cfg.stats_json:
            cfg.stats_json.parent.mkdir(parents=True, exist_ok=True)
            cfg.stats_json.write_text(
                json.dumps(stats.to_dict(max(cfg.top_n, 10)), indent=2) + "\n", encoding="utf-8"
            )
            self._log.info("Statistics written to %s", cfg.stats_json)
        return stats

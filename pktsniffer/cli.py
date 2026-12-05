"""Command-line interface."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import List, Optional

from . import __version__
from .capture import CaptureError, CapturePermissionError
from .core import Sniffer, SnifferConfig
from .logs import MAIN_LOGGER, configure_logging
from .parsers import PROTOCOL_NAMES

EXIT_OK, EXIT_ERROR, EXIT_NOPERM = 0, 1, 77
MAX_PAYLOAD_PREVIEW = 1024


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="packet_sniffer",
        description="Raw-socket packet sniffer: decodes IP/TCP/UDP/ICMP headers and logs "
                    "traffic statistics. Requires root/Administrator. Use only on networks "
                    "you own or are authorised to monitor.",
    )
    p.add_argument("-i", "--interface", help="interface to capture on (Linux: eth0, lo, ...; "
                                             "Windows: local IP address). Default: all/primary")
    p.add_argument("-c", "--count", type=int, default=0, metavar="N",
                   help="stop after N matching packets (default: unlimited)")
    p.add_argument("-d", "--duration", type=float, default=0.0, metavar="SEC",
                   help="stop after SEC seconds (default: unlimited)")
    p.add_argument("-p", "--protocol", default="", metavar="LIST",
                   help="comma-separated protocol filter, e.g. tcp,udp,icmp")
    p.add_argument("--port", default="", metavar="LIST",
                   help="comma-separated port filter (matches source or destination)")
    p.add_argument("--host", default="", metavar="LIST",
                   help="comma-separated IP filter (matches source or destination)")
    p.add_argument("-x", "--payload", type=int, default=0, metavar="BYTES",
                   help=f"log up to BYTES of payload per packet as hex+ASCII (max {MAX_PAYLOAD_PREVIEW})")
    p.add_argument("-l", "--log-file", type=Path, default=Path("logs/sniffer.log"),
                   help="log file path, rotated at 10 MiB x5 (default: %(default)s)")
    p.add_argument("--stats-interval", type=float, default=30.0, metavar="SEC",
                   help="write an interim summary every SEC seconds, 0 to disable (default: 30)")
    p.add_argument("--top", type=int, default=5, metavar="N", help="entries in top-N lists (default: 5)")
    p.add_argument("--stats-json", type=Path, metavar="PATH", help="also write final statistics as JSON")
    p.add_argument("--json", action="store_true", help="emit per-packet records as JSON lines")
    p.add_argument("-q", "--quiet", action="store_true", help="no per-packet console output")
    p.add_argument("--summary-only", action="store_true", help="no per-packet lines in the log file")
    p.add_argument("--list-interfaces", action="store_true", help="list network interfaces and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _csv(value: str) -> List[str]:
    return [t.strip() for t in value.split(",") if t.strip()]


def _config_from_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> SnifferConfig:
    if args.count < 0 or args.duration < 0 or args.stats_interval < 0 or args.top < 1:
        parser.error("--count, --duration and --stats-interval must be >= 0 and --top >= 1")
    if not 0 <= args.payload <= MAX_PAYLOAD_PREVIEW:
        parser.error(f"--payload must be between 0 and {MAX_PAYLOAD_PREVIEW}")

    known = set(PROTOCOL_NAMES.values())
    protocols = {t.upper() for t in _csv(args.protocol)}
    unknown = protocols - known
    if unknown:
        parser.error(f"unknown protocol(s) {sorted(unknown)}; choose from {sorted(known)}")

    try:
        ports = {int(t) for t in _csv(args.port)}
    except ValueError:
        parser.error("--port expects integers")
    if any(not 0 <= port <= 65535 for port in ports):
        parser.error("--port values must be 0-65535")

    try:
        hosts = {ipaddress.ip_address(t).compressed for t in _csv(args.host)}
    except ValueError as exc:
        parser.error(f"--host: {exc}")

    return SnifferConfig(
        interface=args.interface, count=args.count, duration=args.duration,
        protocols=frozenset(protocols), ports=frozenset(ports), hosts=frozenset(hosts),
        payload_bytes=args.payload, stats_interval=args.stats_interval, top_n=args.top,
        json_packets=args.json, stats_json=args.stats_json,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        for _idx, name in socket.if_nameindex():
            print(name)
        return EXIT_OK

    config = _config_from_args(args, parser)
    try:
        configure_logging(args.log_file, quiet=args.quiet, summary_only=args.summary_only)
    except OSError as exc:
        print(f"error: cannot open log file {args.log_file}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    log = logging.getLogger(MAIN_LOGGER)
    try:
        Sniffer(config, stop).run()
    except CapturePermissionError as exc:
        print(f"error: {exc}\n  Linux: sudo python3 packet_sniffer.py ...   "
              f"Windows: run the shell as Administrator", file=sys.stderr)
        return EXIT_NOPERM
    except CaptureError as exc:
        log.error("%s", exc)
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())

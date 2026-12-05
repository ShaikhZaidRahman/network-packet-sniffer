"""Logging configuration: rotating file log plus optional console echo."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

MAIN_LOGGER = "pktsniffer"
PACKET_LOGGER = "pktsniffer.packets"

_FILE_FORMAT = "%(asctime)s.%(msecs)03d | %(levelname)-7s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def configure_logging(
    log_file: Path,
    *,
    quiet: bool = False,
    summary_only: bool = False,
    max_bytes: int = 10 * 1024 * 1024,
    backups: int = 5,
) -> None:
    """Attach handlers.

    * Events and statistics always go to the log file and the console.
    * Per-packet lines go to the file unless ``summary_only`` and to the console unless ``quiet``.
    """
    log_file.parent.mkdir(parents=True, exist_ok=True)

    file_handler = RotatingFileHandler(
        log_file, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter(_FILE_FORMAT, _DATE_FORMAT))

    console_events = logging.StreamHandler(sys.stdout)
    console_events.setFormatter(logging.Formatter("%(message)s"))
    console_packets = logging.StreamHandler(sys.stdout)
    console_packets.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))

    for name in (MAIN_LOGGER, PACKET_LOGGER):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.setLevel(logging.INFO)
        lg.propagate = False

    events = logging.getLogger(MAIN_LOGGER)
    events.addHandler(file_handler)
    events.addHandler(console_events)

    packets = logging.getLogger(PACKET_LOGGER)
    if not summary_only:
        packets.addHandler(file_handler)
    if not quiet:
        packets.addHandler(console_packets)

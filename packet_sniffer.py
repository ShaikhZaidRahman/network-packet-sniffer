#!/usr/bin/env python3
"""Convenience entry point: ``sudo python3 packet_sniffer.py [options]``."""

from pktsniffer.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

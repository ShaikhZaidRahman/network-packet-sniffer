# pktsniffer — Network Packet Sniffer

A command-line packet sniffer written in pure Python (standard library only). It opens a
raw socket, decodes Ethernet → IPv4/IPv6 → TCP/UDP/ICMP headers, previews payload bytes,
and writes a per-packet log plus traffic summary statistics to a rotating log file.

> **Use responsibly.** Capture only on networks and hosts you own or are explicitly
> authorised to monitor. Payload previews can expose sensitive data; keep logs protected.

## Requirements

* Python 3.10+
* **Linux** (`AF_PACKET`) or **Windows** (`SIO_RCVALL`, IPv4 only). macOS/BSD are not supported (they need BPF).
* Root / `CAP_NET_RAW` (Linux) or Administrator (Windows).

## Quick start

```bash
# Linux – capture everything for 30 s, show 16 bytes of each payload
sudo python3 packet_sniffer.py -d 30 -x 16

# Only DNS/HTTPS traffic on eth0, stop after 200 packets
sudo python3 packet_sniffer.py -i eth0 -p udp,tcp --port 53,443 -c 200

# Machine-readable output, summary only in the log, JSON stats at the end
sudo python3 packet_sniffer.py --json --summary-only --stats-json logs/stats.json

# Windows (elevated prompt) – interface is the local IP to bind
python packet_sniffer.py -i 192.168.1.20 -d 30
```

Also available as `python -m pktsniffer` or, after `pip install .`, the `pktsniffer` command.
Press **Ctrl-C** to stop; the final summary is always written. Use `--list-interfaces` to see names.

| Option | Purpose |
|---|---|
| `-i, --interface` | Interface (Linux name / Windows IP). Default: all (Linux) / primary (Windows) |
| `-c, --count N` / `-d, --duration SEC` | Stop after N matching packets / SEC seconds |
| `-p, --protocol LIST` | `tcp,udp,icmp,icmpv6,igmp,gre,sctp,...` |
| `--port LIST`, `--host LIST` | Match source **or** destination |
| `-x, --payload BYTES` | Hex + ASCII preview of up to BYTES payload bytes (max 1024) |
| `-l, --log-file PATH` | Default `logs/sniffer.log`; rotates at 10 MiB, 5 backups |
| `--stats-interval SEC` | Interim summary period (default 30, `0` = off) |
| `--top N`, `--stats-json PATH` | Top-N list size; export final stats as JSON |
| `--json` | Per-packet JSON lines |
| `-q` / `--summary-only` | Silence per-packet console output / per-packet log lines |

Exit codes: `0` ok · `1` runtime error · `2` bad arguments · `77` insufficient privileges.

## What gets logged

```
2026-10-25 16:04:59.346 | INFO    | TCP    127.0.0.1:60134 -> 127.0.0.1:8080 len=94 ttl=64 flags=PSH,ACK payload=42B hex=47 45 54 ... ascii=|GET /item/0 HTTP/1.1..Host: demo|
2026-10-25 16:04:59.942 | INFO    | ICMP   127.0.0.1 -> 127.0.0.1 len=43 ttl=64 type=8 code=0 payload=19B
```

`len` is the IP packet size (Ethernet header excluded, so Linux and Windows agree).
Summaries (interim and final) contain duration, packet/byte totals and rates, packet-size
min/avg/max, per-protocol share, top sources/destinations by bytes, top destination ports,
and TCP flag combinations. See `sample_logs/sample_network.log` and `sample_stats.json`
(real loopback capture produced with `scripts/generate_traffic.py`).

## Design notes

* **Zero-copy decode** – one reusable 64 KiB buffer (`recvfrom_into`), `memoryview` slicing and
  pre-compiled `struct.Struct` headers; only the optional payload preview is copied.
* **Correctness** – validates IP version/IHL/total length, strips Ethernet padding, handles
  802.1Q/QinQ tags, IPv4 options, TCP options, non-first IPv4 fragments, IPv6 extension headers,
  and truncated frames (counted as "not decoded", never crash the loop).
* **Loopback de-duplication** – Linux delivers `lo` frames twice (outgoing + incoming); one copy is kept.
* **Bounded memory** – host/port counters are capped at 10 000 keys with an `<other>` bucket.
* **Responsive shutdown** – 1 s socket timeout lets SIGINT/SIGTERM, `--duration` and the interim
  report timer fire even on an idle network.
* **Layout** – `capture.py` (sockets) · `parsers.py` (decode) · `stats.py` · `core.py` (loop/filter) ·
  `formatting.py` · `logs.py` · `cli.py`.

## Development

```bash
make test        # 22 unit tests, no root needed (packets are synthesised)
make demo        # real loopback capture + generated traffic (needs sudo)
```

## Limitations

Pure Python tops out at roughly tens of thousands of packets per second; for line-rate capture
use `libpcap`-based tooling. Only IP traffic is decoded (ARP, STP, etc. are counted as "not decoded").

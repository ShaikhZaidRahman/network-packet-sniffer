#!/usr/bin/env python3
"""Generate harmless local traffic (TCP, UDP, ICMP) on 127.0.0.1 for demos and smoke tests.

Run it in a second terminal while the sniffer is capturing on ``lo``:
    sudo python3 packet_sniffer.py -i lo -d 10
    python3 scripts/generate_traffic.py
ICMP echo needs root; it is skipped silently otherwise.
"""

import socket
import struct
import threading
import time

HOST = "127.0.0.1"
TCP_PORT, UDP_PORT = 8080, 5300


def _tcp_server(ready: threading.Event) -> None:
    with socket.socket() as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, TCP_PORT))
        srv.listen()
        ready.set()
        for _ in range(3):
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                body = b"hello from pktsniffer demo server"
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))


def _udp_server(ready: threading.Event) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
        srv.bind((HOST, UDP_PORT))
        ready.set()
        for _ in range(5):
            data, addr = srv.recvfrom(2048)
            srv.sendto(data[::-1], addr)


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total += total >> 16
    return ~total & 0xFFFF


def _icmp_ping(count: int = 3) -> None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        return
    with sock:
        sock.settimeout(1)
        for seq in range(count):
            body = struct.pack("!BBHHH", 8, 0, 0, 0x4242, seq) + b"pktsniffer-demo"
            packet = body[:2] + struct.pack("!H", _checksum(body)) + body[4:]
            sock.sendto(packet, (HOST, 0))
            try:
                sock.recvfrom(1024)
            except OSError:
                pass
            time.sleep(0.2)


def main() -> None:
    tcp_ready, udp_ready = threading.Event(), threading.Event()
    threads = [threading.Thread(target=_tcp_server, args=(tcp_ready,), daemon=True),
               threading.Thread(target=_udp_server, args=(udp_ready,), daemon=True)]
    for t in threads:
        t.start()
    tcp_ready.wait(2), udp_ready.wait(2)

    for i in range(3):
        with socket.create_connection((HOST, TCP_PORT), timeout=2) as c:
            c.sendall(f"GET /item/{i} HTTP/1.1\r\nHost: demo.local\r\n\r\n".encode())
            c.recv(4096)
        time.sleep(0.2)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.settimeout(1)
        for i in range(5):
            u.sendto(f"udp-demo-{i}".encode(), (HOST, UDP_PORT))
            u.recvfrom(2048)
            time.sleep(0.1)

    _icmp_ping()


if __name__ == "__main__":
    main()

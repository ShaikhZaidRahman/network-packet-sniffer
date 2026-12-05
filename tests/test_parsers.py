import socket
import struct
import unittest

from pktsniffer.formatting import format_packet, packet_to_json
from pktsniffer.parsers import parse_frame


def ipv4(proto, l4, src="10.0.0.1", dst="10.0.0.2", ttl=64, frag=0, ihl_words=5):
    opts = b"\x00" * ((ihl_words - 5) * 4)
    total = ihl_words * 4 + len(l4)
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl_words, 0, total, 1, frag, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + opts + l4


def ipv6(nxt, l4, src="2001:db8::1", dst="2001:db8::2"):
    hdr = struct.pack("!IHBB16s16s", 6 << 28, len(l4), nxt, 64,
                      socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
    return hdr + l4


def eth(payload, ethertype=0x0800):
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", ethertype) + payload


def tcp(sport, dport, flags, payload=b"", opt_words=0):
    off = (5 + opt_words) << 4
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 2, off, flags, 8192, 0, 0) + b"\x01" * (opt_words * 4) + payload


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


class ParserTests(unittest.TestCase):
    def parse(self, frame, **kw):
        kw.setdefault("timestamp", 1.0)
        return parse_frame(frame, **kw)

    def test_tcp_syn_ack(self):
        p = self.parse(eth(ipv4(6, tcp(51234, 443, 0x12))))
        self.assertEqual((p.ip_version, p.src, p.dst, p.proto_name), (4, "10.0.0.1", "10.0.0.2", "TCP"))
        self.assertEqual((p.src_port, p.dst_port, p.ttl, p.length), (51234, 443, 64, 40))
        self.assertEqual(p.detail, "flags=SYN,ACK")
        self.assertEqual(p.payload_len, 0)

    def test_tcp_options_and_payload_preview(self):
        body = b"GET / HTTP/1.1\r\n"
        p = self.parse(eth(ipv4(6, tcp(1, 80, 0x18, body, opt_words=2))), payload_preview=8)
        self.assertEqual(p.payload_len, len(body))
        self.assertEqual(p.payload, body[:8])
        self.assertIn("ascii=|GET / HT|", format_packet(p))

    def test_udp_and_ethernet_padding_stripped(self):
        frame = eth(ipv4(17, udp(5353, 53, b"abcd"))) + b"\x00" * 10
        p = self.parse(frame)
        self.assertEqual((p.proto_name, p.src_port, p.dst_port, p.payload_len, p.length), ("UDP", 5353, 53, 4, 32))

    def test_icmp(self):
        p = self.parse(eth(ipv4(1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping")))
        self.assertEqual((p.proto_name, p.detail, p.src_port), ("ICMP", "type=8 code=0", None))

    def test_vlan_tag(self):
        inner = ipv4(17, udp(1, 2))
        frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x8100, 5, 0x0800) + inner
        self.assertEqual(self.parse(frame).proto_name, "UDP")

    def test_ipv4_options(self):
        p = self.parse(eth(ipv4(17, udp(7, 9, b"xy"), ihl_words=7)))
        self.assertEqual((p.src_port, p.dst_port, p.payload_len), (7, 9, 2))

    def test_non_first_fragment_has_no_ports(self):
        p = self.parse(eth(ipv4(17, b"\x00" * 16, frag=0x00B9)))
        self.assertIsNone(p.src_port)
        self.assertEqual(p.proto_name, "UDP")

    def test_ipv6_udp(self):
        p = self.parse(eth(ipv6(17, udp(1000, 53, b"q")), 0x86DD))
        self.assertEqual((p.ip_version, p.src, p.dst, p.dst_port), (6, "2001:db8::1", "2001:db8::2", 53))
        self.assertIn("[2001:db8::1]:1000", format_packet(p))

    def test_ipv6_extension_header_skipped(self):
        hop = struct.pack("!BB", 17, 0) + b"\x00" * 6  # next=UDP, 8 bytes total
        p = self.parse(eth(ipv6(0, hop + udp(1, 2, b"z")), 0x86DD))
        self.assertEqual((p.proto_name, p.dst_port, p.payload_len), ("UDP", 2, 1))

    def test_raw_ip_without_link_layer(self):
        p = self.parse(ipv4(6, tcp(1, 2, 0x02)), link_layer=False)
        self.assertEqual(p.detail, "flags=SYN")

    def test_unknown_protocol_name(self):
        self.assertEqual(self.parse(eth(ipv4(253, b"\x00" * 8))).proto_name, "PROTO253")

    def test_rejects_non_ip_and_malformed(self):
        self.assertIsNone(self.parse(eth(b"\x00" * 28, 0x0806)))        # ARP
        self.assertIsNone(self.parse(b"\x00" * 5))                       # short frame
        self.assertIsNone(self.parse(eth(b"\x45\x00\x00")))              # truncated IPv4
        self.assertIsNone(self.parse(eth(b"\x65" + b"\x00" * 19)))       # bad version
        self.assertIsNone(self.parse(eth(b"\x41" + b"\x00" * 19)))       # IHL < 5
        self.assertIsNone(self.parse(b"", link_layer=False))

    def test_truncated_tcp_header_is_tolerated(self):
        p = self.parse(eth(ipv4(6, b"\x00" * 10)))
        self.assertEqual((p.proto_name, p.src_port), ("TCP", None))

    def test_accepts_memoryview_and_bytearray(self):
        frame = eth(ipv4(17, udp(1, 2)))
        self.assertIsNotNone(self.parse(bytearray(frame)))
        self.assertIsNotNone(self.parse(memoryview(frame)))

    def test_json_output(self):
        import json
        p = self.parse(eth(ipv4(17, udp(1, 2, b"hi"))), payload_preview=4)
        d = json.loads(packet_to_json(p))
        self.assertEqual((d["proto"], d["payload_hex"], d["dst_port"]), ("UDP", "6869", 2))


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

from pktsniffer.cli import main
from pktsniffer.core import PacketFilter
from pktsniffer.parsers import Packet
from pktsniffer.stats import OVERFLOW, TrafficStats, human_bytes


def pkt(proto="TCP", src="1.1.1.1", dst="2.2.2.2", sport=1234, dport=80, length=100, detail="flags=SYN"):
    return Packet(0.0, length, 4, src, dst, 6, proto, 64, sport, dport, detail, length - 40, b"")


class StatsTests(unittest.TestCase):
    def test_counts_and_sizes(self):
        s = TrafficStats()
        s.record(pkt(length=100))
        s.record(pkt(proto="UDP", dport=53, length=60, detail=""))
        s.record(pkt(length=1500))
        s.finish()
        self.assertEqual((s.packets, s.bytes, s.min_size, s.max_size), (3, 1660, 60, 1500))
        self.assertEqual(s.proto_packets["TCP"], 2)
        self.assertEqual(s.tcp_flags["SYN"], 2)
        d = s.to_dict()
        self.assertEqual(d["top_destination_ports"]["TCP/80"], 2)
        json.dumps(d)  # must be serialisable
        self.assertTrue(any("Traffic summary" in line for line in s.render("Traffic summary")))

    def test_cardinality_cap(self):
        s = TrafficStats(max_tracked=3)
        for i in range(10):
            s.record(pkt(src=f"10.0.0.{i}"))
        self.assertLessEqual(len(s.src_bytes), 4)  # 3 keys + overflow bucket
        self.assertEqual(sum(s.src_bytes.values()), 1000)
        self.assertNotIn(OVERFLOW, dict(s._top(s.src_bytes, 10)))

    def test_human_bytes(self):
        self.assertEqual(human_bytes(512), "512 B")
        self.assertEqual(human_bytes(2048), "2.0 KiB")


class FilterTests(unittest.TestCase):
    def test_empty_matches_all(self):
        self.assertTrue(PacketFilter().matches(pkt()))

    def test_protocol_port_host(self):
        f = PacketFilter(frozenset({"TCP"}), frozenset({80}), frozenset({"2.2.2.2"}))
        self.assertTrue(f.matches(pkt()))
        self.assertFalse(f.matches(pkt(proto="UDP")))
        self.assertFalse(f.matches(pkt(dport=22, sport=5000)))
        self.assertFalse(f.matches(pkt(dst="3.3.3.3")))
        self.assertTrue(f.matches(pkt(sport=80, dport=5000)))  # either direction


class CliTests(unittest.TestCase):
    def test_list_interfaces(self):
        self.assertEqual(main(["--list-interfaces"]), 0)

    def test_validation_errors_exit_2(self):
        for argv in (["-p", "bogus"], ["--port", "70000"], ["--host", "nope"], ["-x", "5000"], ["-c", "-1"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as cm:
                main(argv)
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

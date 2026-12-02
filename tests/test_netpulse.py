"""Unit tests for NetPulse binary PCAP parser and anomaly signatures."""

import socket
import struct
import unittest

from engine.netpulse import load_sample_packets, parse_pcap_bytes
from engine.signatures import classify_packet_anomaly, shannon_entropy


def _build_synthetic_tcp_syn_pcap(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
    # Ethernet II (14 bytes): dst MAC + src MAC + EtherType 0x0800
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    # Minimal 20-byte IPv4 header with protocol=6 (TCP)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    # Minimal 20-byte TCP header with SYN flag (0x02) and data offset = 5 words
    tcp = struct.pack("!HHIIHHHH", src_port, dst_port, 100, 0, (5 << 12) | 0x02, 65535, 0, 0)
    frame = eth + ipv4 + tcp

    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000000, 250000, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


class NetPulseTests(unittest.TestCase):
    def test_binary_pcap_syn_scan_detection(self) -> None:
        raw_pcap = _build_synthetic_tcp_syn_pcap("185.220.101.4", "10.0.4.18", 60211, 3306)
        frames = parse_pcap_bytes(raw_pcap)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].src, "185.220.101.4:60211")
        self.assertEqual(frames[0].dst, "10.0.4.18:3306")
        self.assertIn("SYN", frames[0].flags)
        self.assertIsNotNone(frames[0].anomaly)
        self.assertIn("MySQL", frames[0].anomaly or "")

    def test_dns_tunnel_entropy_flag(self) -> None:
        entropy = shannon_entropy("a9f8e1c4b72201d9e")
        self.assertGreater(entropy, 3.4)
        finding = classify_packet_anomaly(
            protocol="DNS",
            src_port=53,
            dst_port=55110,
            flags="QUERY",
            info="Query TXT a9f8e1c4b72201d9e.exfil-check.xyz",
        )
        self.assertEqual(finding, "High-Entropy Subdomain (Possible DNS Tunnel)")

    def test_sample_dataset_integrity(self) -> None:
        samples = load_sample_packets()
        self.assertGreaterEqual(len(samples), 6)


if __name__ == "__main__":
    unittest.main()

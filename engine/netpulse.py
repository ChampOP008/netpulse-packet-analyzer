#!/usr/bin/env python3
"""NetPulse CLI — Pure-Python PCAP Binary Parser & Wireshark Traffic Inspector.

Parses IEEE 802.3 Ethernet / IPv4 / TCP / UDP packets directly from libpcap (.pcap)
files or Wireshark JSON exports using only the Python standard library (`struct`,
`ipaddress`, `argparse`, `json`).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import struct
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .signatures import classify_packet_anomaly

PCAP_GLOBAL_HEADER_FMT = "IHHIIII"
PCAP_GLOBAL_HEADER_LEN = 24
PCAP_PACKET_HEADER_FMT = "IIII"
PCAP_PACKET_HEADER_LEN = 16

LITTLE_ENDIAN_MAGIC = {0xA1B2C3D4, 0xA1B23C4D}
BIG_ENDIAN_MAGIC = {0xD4C3B2A1, 0x4D3CB2A1}


@dataclass(frozen=True)
class PacketFrame:
    id: int
    time: str
    src: str
    dst: str
    protocol: str
    length: int
    flags: str
    info: str
    hex: str
    anomaly: Optional[str]


def _format_hex_preview(raw: bytes, limit: int = 16) -> str:
    return " ".join(f"{byte:02x}" for byte in raw[:limit])


def _decode_tcp_flags(flag_byte: int) -> str:
    flag_names = (
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x08, "PSH"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x20, "URG"),
    )
    active = [name for mask, name in flag_names if flag_byte & mask]
    return ", ".join(active) if active else "NONE"


def _infer_protocol(proto_num: int, src_port: Optional[int], dst_port: Optional[int], payload: bytes) -> str:
    ports = {src_port, dst_port}
    if 53 in ports:
        return "DNS"
    if 22 in ports or payload.startswith(b"SSH-"):
        return "SSH"
    if 443 in ports:
        return "TLSv1.3"
    if 80 in ports or 8080 in ports:
        return "HTTP"
    if proto_num == 6:
        return "TCP"
    if proto_num == 17:
        return "UDP"
    if proto_num == 1:
        return "ICMP"
    return f"IP-{proto_num}"


def _decode_ethernet_ipv4(frame_id: int, rel_time: float, cap_len: int, raw: bytes) -> PacketFrame:
    """Decode Ethernet II + IPv4 + L4 (TCP/UDP) headers."""
    if len(raw) < 34:
        return PacketFrame(
            id=frame_id,
            time=f"{rel_time:08.3f}",
            src="unknown",
            dst="unknown",
            protocol="RAW",
            length=cap_len,
            flags="TRUNCATED",
            info=f"Short frame ({len(raw)} bytes)",
            hex=_format_hex_preview(raw),
            anomaly=None,
        )

    eth_type = struct.unpack("!H", raw[12:14])[0]
    offset = 14
    if eth_type != 0x0800:
        return PacketFrame(
            id=frame_id,
            time=f"{rel_time:08.3f}",
            src="layer2",
            dst="broadcast",
            protocol=f"ETH-0x{eth_type:04x}",
            length=cap_len,
            flags="L2",
            info=f"Non-IPv4 EtherType 0x{eth_type:04x}",
            hex=_format_hex_preview(raw[offset:]),
            anomaly=None,
        )

    ihl = (raw[offset] & 0x0F) * 4
    ip_proto = raw[offset + 9]
    src_ip = str(ipaddress.IPv4Address(raw[offset + 12 : offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(raw[offset + 16 : offset + 20]))
    l4_offset = offset + ihl

    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    flags = "DATAGRAM"
    payload = b""

    if ip_proto == 6 and len(raw) >= l4_offset + 20:
        src_port, dst_port, _seq, _ack, data_off_flags = struct.unpack(
            "!HHIIH", raw[l4_offset : l4_offset + 14]
        )
        tcp_header_len = ((data_off_flags >> 12) & 0x0F) * 4
        flags = _decode_tcp_flags(data_off_flags & 0x3F)
        payload = raw[l4_offset + tcp_header_len :]
    elif ip_proto == 17 and len(raw) >= l4_offset + 8:
        src_port, dst_port, _udp_len, _cksum = struct.unpack("!HHHH", raw[l4_offset : l4_offset + 8])
        flags = "QUERY" if 53 in (src_port, dst_port) else "UDP"
        payload = raw[l4_offset + 8 :]

    protocol = _infer_protocol(ip_proto, src_port, dst_port, payload)
    payload_ascii = payload.decode("ascii", errors="ignore").strip()
    preview_line = payload_ascii.splitlines()[0][:84] if payload_ascii else ""

    src_label = f"{src_ip}:{src_port}" if src_port is not None else src_ip
    dst_label = f"{dst_ip}:{dst_port}" if dst_port is not None else dst_ip
    info = preview_line or f"{protocol} frame ({flags}) len={len(payload)}"

    anomaly = classify_packet_anomaly(
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        flags=flags,
        info=info,
        payload_ascii=payload_ascii,
    )

    return PacketFrame(
        id=frame_id,
        time=f"{rel_time:08.3f}",
        src=src_label,
        dst=dst_label,
        protocol=protocol,
        length=cap_len,
        flags=flags,
        info=info,
        hex=_format_hex_preview(raw[l4_offset:]),
        anomaly=anomaly,
    )


def parse_pcap_bytes(data: bytes) -> List[PacketFrame]:
    """Parse raw libpcap byte stream into normalized PacketFrame objects."""
    if len(data) < PCAP_GLOBAL_HEADER_LEN:
        raise ValueError("Data shorter than 24-byte libpcap global header.")

    raw_magic = struct.unpack("<I", data[:4])[0]
    if raw_magic in LITTLE_ENDIAN_MAGIC:
        endian = "<"
    elif raw_magic in BIG_ENDIAN_MAGIC:
        endian = ">"
    else:
        raise ValueError(f"Unsupported PCAP magic header: 0x{raw_magic:08x}")

    frames: List[PacketFrame] = []
    pos = PCAP_GLOBAL_HEADER_LEN
    base_ts: Optional[float] = None
    idx = 1

    while pos + PCAP_PACKET_HEADER_LEN <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            endian + PCAP_PACKET_HEADER_FMT, data[pos : pos + PCAP_PACKET_HEADER_LEN]
        )
        pos += PCAP_PACKET_HEADER_LEN
        pkt_end = pos + incl_len
        if pkt_end > len(data):
            break

        timestamp = ts_sec + ts_usec / 1_000_000.0
        if base_ts is None:
            base_ts = timestamp
        rel_time = max(0.0, timestamp - base_ts)

        frames.append(_decode_ethernet_ipv4(idx, rel_time, orig_len, data[pos:pkt_end]))
        pos = pkt_end
        idx += 1

    return frames


def analyze_pcap_file(path: Path) -> List[PacketFrame]:
    """Read either a binary `.pcap` file or a NetPulse/Wireshark JSON export."""
    if path.suffix.lower() == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        return [PacketFrame(**item) for item in payload]
    return parse_pcap_bytes(path.read_bytes())


def load_sample_packets() -> List[PacketFrame]:
    """Built-in defensive training capture dataset."""
    sample_specs: List[Tuple[str, str, str, int, str, str, str, Optional[str]]] = [
        ("00:00.012", "192.168.1.24:51422", "10.0.4.18:443", 1420, "TLSv1.3", "PSH, ACK", "Application Data · Encrypted API Payload", None),
        ("00:00.104", "192.168.1.24:59102", "8.8.8.8:53", 94, "DNS", "QUERY", "Standard query A api.github.com", None),
        ("00:00.289", "45.142.120.9:44102", "10.0.4.18:22", 186, "SSH", "SYN, PSH", "Repeated SSH authentication probe (root)", "Suspicious SSH Brute-Force Probe"),
        ("00:00.415", "192.168.1.55:53210", "172.16.0.12:80", 412, "HTTP", "PSH, ACK", "POST /legacy/login HTTP/1.1 (cleartext form body)", "Unencrypted HTTP Credential Transport"),
        ("00:00.510", "185.220.101.4:60211", "10.0.4.18:3306", 60, "TCP", "SYN", "Port scan probe targeting MySQL 3306", "External DB Port Scan (SYN)"),
        ("00:00.642", "10.0.4.18:53", "192.168.1.88:55110", 238, "DNS", "QUERY", "Query TXT a9f8e1c4b72201d9e.exfil-check.xyz", "High-Entropy Subdomain (Possible DNS Tunnel)"),
    ]
    return [
        PacketFrame(
            id=index,
            time=time_s,
            src=src,
            dst=dst,
            protocol=proto,
            length=length,
            flags=flags,
            info=info,
            hex="45 00 00 3c 1c 46 40 00 40 06 b1 e6 ac 10 0a 63",
            anomaly=anomaly,
        )
        for index, (time_s, src, dst, length, proto, flags, info, anomaly) in enumerate(sample_specs, start=1)
    ]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetPulse PCAP & Traffic Anomaly CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    inspect_cmd = sub.add_parser("inspect", help="Inspect sample packets or a .pcap/.json capture")
    inspect_cmd.add_argument("capture", nargs="?", type=Path, help="Optional .pcap or .json capture file")
    inspect_cmd.add_argument("--anomalies-only", action="store_true")
    inspect_cmd.add_argument("--protocol", default="ALL")
    inspect_cmd.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "inspect":
        frames = analyze_pcap_file(args.capture) if args.capture else load_sample_packets()
        filtered = [
            frame
            for frame in frames
            if (args.protocol == "ALL" or frame.protocol.upper() == args.protocol.upper())
            and (not args.anomalies_only or frame.anomaly is not None)
        ]

        if args.json:
            print(json.dumps([asdict(f) for f in filtered], indent=2))
            return 0

        proto_counts: Dict[str, int] = dict(Counter(frame.protocol for frame in filtered))
        print(f"Packets Matched: {len(filtered)} | Protocols: {proto_counts}")
        for frame in filtered:
            tag = f"[ALERT: {frame.anomaly}]" if frame.anomaly else "[OK]"
            print(f"#{frame.id:02d} {frame.time} {frame.protocol:<7} {frame.src} -> {frame.dst} | {tag}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

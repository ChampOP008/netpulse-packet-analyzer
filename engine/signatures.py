"""Protocol anomaly detection signatures for NetPulse Packet Analyzer."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Optional

SENSITIVE_DB_PORTS = {
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

CLEARTEXT_CREDENTIAL_MARKERS = re.compile(
    r"(POST\s+/.*login|Authorization:\s*Basic|password=|passwd=|USER\s+|PASS\s+)",
    re.IGNORECASE,
)

DNS_SUBDOMAIN_RE = re.compile(r"\b([a-z0-9-]{12,})\.[a-z0-9.-]+\.[a-z]{2,}\b", re.IGNORECASE)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for DNS tunneling checks."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def classify_packet_anomaly(
    *,
    protocol: str,
    src_port: Optional[int],
    dst_port: Optional[int],
    flags: str,
    info: str,
    payload_ascii: str = "",
) -> Optional[str]:
    """Evaluate Wireshark/PCAP frame metadata against defensive IDS heuristics."""
    proto_upper = protocol.upper()
    flags_upper = flags.upper()

    # 1. External SYN scan against exposed database ports
    if dst_port in SENSITIVE_DB_PORTS and flags_upper == "SYN":
        service = SENSITIVE_DB_PORTS[dst_port]
        return f"External DB Port Scan ({service} {dst_port} SYN)"

    # 2. SSH authentication bursts or brute-force probes
    if (dst_port == 22 or proto_upper == "SSH") and (
        "SYN" in flags_upper or "authentication" in info.lower() or "root" in info.lower()
    ):
        return "Suspicious SSH Brute-Force Probe"

    # 3. Unencrypted HTTP credential submission or Basic Auth headers
    combined_http = f"{info} {payload_ascii}"
    if (proto_upper == "HTTP" or dst_port == 80) and CLEARTEXT_CREDENTIAL_MARKERS.search(combined_http):
        return "Unencrypted HTTP Credential Transport"

    # 4. High-entropy DNS subdomain label indicative of C2/exfil tunneling
    if proto_upper == "DNS" or dst_port == 53 or src_port == 53:
        match = DNS_SUBDOMAIN_RE.search(info)
        if match and shannon_entropy(match.group(1)) >= 3.4:
            return "High-Entropy Subdomain (Possible DNS Tunnel)"

    # 5. Telnet or cleartext FTP legacy traffic
    if dst_port in (21, 23):
        service_name = "FTP" if dst_port == 21 else "Telnet"
        return f"Legacy Cleartext Protocol Detected ({service_name} port {dst_port})"

    return None

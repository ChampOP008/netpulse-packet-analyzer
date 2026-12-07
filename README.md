<div align="center">

# 📡 NetPulse Packet Analyzer

**Python Binary PCAP Parser & TypeScript Wireshark-Style Traffic Inspector**

[![Live Demo](https://img.shields.io/badge/Live_Demo-netpulse--analyzer--abhay.netlify.app-10B981?style=for-the-badge&logo=netlify&logoColor=white)](https://netpulse-analyzer-abhay.netlify.app)
[![CI](https://img.shields.io/github/actions/workflow/status/ChampOP008/netpulse-packet-analyzer/ci.yml?branch=main&style=for-the-badge&label=CI_Build)](https://github.com/ChampOP008/netpulse-packet-analyzer/actions)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Wireshark](https://img.shields.io/badge/Wireshark-PCAP%20/%20JSON-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)

</div>

---

## 🎯 Overview
NetPulse combines a **pure-Python libpcap (`.pcap`) binary frame parser & anomaly engine (`engine/netpulse.py`)** with a **TypeScript + React** packet table, hex/ASCII frame dissector, and Wireshark JSON upload inspector.

### ✨ Key Capabilities
- **Binary `.pcap` & JSON Dissector**: Decodes Ethernet II, IPv4, TCP flags (`SYN/ACK/PSH`), and UDP/DNS headers using Python `struct`.
- **IDS Signature Engine (`engine/signatures.py`)**: Detects SSH brute-force probes, MySQL/PostgreSQL external SYN scans, cleartext HTTP login credentials, and high-entropy DNS tunneling subdomains (Shannon entropy > `3.4`).
- **Interactive Filter Matrix**: Filter frames by protocol (`TLSv1.3`, `DNS`, `SSH`, `HTTP`, `TCP`), IP/port search, or anomalies-only view.

---

## 💻 Quick Start

### Python PCAP CLI
```bash
# Inspect sample anomalies or pass a real .pcap / .json capture
python3 -m engine.netpulse inspect --anomalies-only
python3 -m engine.netpulse inspect ./capture.pcap --json
python3 -m unittest discover -s tests -v
```

### TypeScript Web UI
```bash
git clone https://github.com/ChampOP008/netpulse-packet-analyzer.git
cd netpulse-packet-analyzer
npm install
npm run dev
```

---

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`

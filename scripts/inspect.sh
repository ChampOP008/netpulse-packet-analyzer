#!/usr/bin/env bash
set -euo pipefail

echo "[NetPulse] Verifying PCAP parser unit tests..."
python3 -m unittest discover -s tests -v

echo "[NetPulse] Inspecting built-in capture anomalies..."
python3 -m engine.netpulse inspect --anomalies-only

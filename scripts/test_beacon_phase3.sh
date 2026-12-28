#!/usr/bin/env bash
# ==============================================================================
# HL-EDR Phase 3 Controlled Periodic Beacon & WebRTC UDP Filter Test
# Feeds a synthetic eBPF flow stream containing:
#   - 200 LiveKit WebRTC UDP media flows (must be 100% filtered)
#   - 5 periodic outbound TCP beacon flows (every 15s -> must trigger EDR-005)
# Pipes edr-netflow -> edr-engine -> edr-notifier (--dry-run) locally.
# ==============================================================================
set -euo pipefail

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

FLOW_IN="${TMP_DIR}/ebpf_flows.jsonl"
EVENTS_OUT="${TMP_DIR}/events.jsonl"
ALERTS_OUT="${TMP_DIR}/alerts.jsonl"

python3 - <<PYEOF > "${FLOW_IN}"
import json
from datetime import datetime, timedelta, timezone

base = datetime(2026, 12, 28, 13, 0, 0, tzinfo=timezone.utc)

# 200 LiveKit WebRTC UDP media packets (ports 50000-50199) -> must be dropped
for i in range(200):
    ts = (base + timedelta(milliseconds=i * 50)).isoformat().replace("+00:00", "Z")
    print(json.dumps({
        "timestamp": ts, "protocol": "udp", "pid": 900,
        "exe": "/livekit-server", "dst_ip": "198.51.100.40", "dst_port": 50000 + i
    }))

# 1 DNS resolution event for C2 domain
print(json.dumps({
    "timestamp": base.isoformat().replace("+00:00", "Z"),
    "protocol": "udp", "pid": 4444, "exe": "/tmp/beacon-test",
    "dst_ip": "203.0.113.88", "dst_port": 53, "dns_domain": "heartbeat.c2.invalid"
}))

# 5 periodic TCP beacon hits (every 15s +- 1s)
for offset in [5, 20, 34, 50, 65]:
    ts = (base + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z")
    print(json.dumps({
        "timestamp": ts, "protocol": "tcp", "pid": 4444,
        "exe": "/tmp/beacon-test", "dst_ip": "203.0.113.88", "dst_port": 443
    }))
PYEOF

echo "[*] Step 1: Running edr-netflow (WebRTC UDP media filter + DNS correlation)..."
./dist/edr-netflow --ebpf-input "${FLOW_IN}" --output "${EVENTS_OUT}" --host-tag vds-beacon-test --once
EVENT_COUNT=$(wc -l < "${EVENTS_OUT}")
echo "[*] Emitted ${EVENT_COUNT} events (expected 6: 1 DNS + 5 TCP beacons; 200 WebRTC UDP filtered)"

echo "[*] Step 2: Running edr-engine..."
./dist/edr-engine \
    --rules-dir rules \
    --baseline profiles/media-proxy-baseline.example.yml \
    --input "${EVENTS_OUT}" \
    --output "${ALERTS_OUT}" \
    --once

echo "[*] Step 3: Running edr-notifier (--dry-run)..."
./dist/edr-notifier --alerts-input "${ALERTS_OUT}" --once --dry-run

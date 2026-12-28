#!/usr/bin/env bash
# ==============================================================================
# HL-EDR Phase 1 Pre-Production Load & Stress Test Helper
# Generates a controlled burst of short-lived `execve` processes while sampling
# auditctl lost/backlog counters and edr-collector RSS/CPU overhead.
# Run on staging or during a maintenance window before setting CPUQuota.
# ==============================================================================
set -euo pipefail

BURST_COUNT="${1:-500}"
HEALTH_JSON="${2:-/var/log/edr/health.json}"

echo "[*] Pre-test auditctl status:"
sudo auditctl -s || true

echo "[*] Generating ${BURST_COUNT} short-lived execve events..."
START_TS=$(date +%s)
for _ in $(seq 1 "${BURST_COUNT}"); do
    /bin/true
done
END_TS=$(date +%s)
echo "[*] Burst finished in $((END_TS - START_TS))s"

sleep 2

echo "[*] Post-test auditctl status:"
sudo auditctl -s || true

if [[ -f "${HEALTH_JSON}" ]]; then
    echo "[*] Latest collector health snapshot (${HEALTH_JSON}):"
    cat "${HEALTH_JSON}"
fi

echo "[*] systemd edr.slice resource usage:"
systemctl status edr.slice --no-pager || true

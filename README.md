# HL-EDR — Host-Level EDR, Behavioral Telemetry & Detection-as-Code (Rust)

A lightweight, **Observe-First** Linux Host-Level EDR, behavioral telemetry, and Detection-as-Code pipeline written in **Rust**. Designed for resource-constrained Debian 12 servers running latency-sensitive services (such as WebRTC/LiveKit media servers and Caddy reverse proxies) without introducing CPU spikes, disk I/O jitter, or heavy SIEM dependencies.

---

## Architecture & Deployment Strategy

This project intentionally separates **build/test containerization** from **production host execution**:

* **Build & Test in Docker (`rust:1-bookworm`):**
  * Compiles, lints, tests, validates YAML/Sigma rules, and runs TP/FP fixture regression inside a Debian 12 (Bookworm) container via [Dockerfile.build](Dockerfile.build).
  * Guarantees **100% `glibc` ABI compatibility** with the target Debian 12 production server regardless of the developer's host OS (Fedora, Arch, macOS, etc.) and requires no host Rust installation.
* **Production Deployment as Native `systemd` Binaries:**
  * On the target VDS, `auditd` and the compiled Rust binaries run directly under `systemd` (`edr.slice`), **not** inside Docker containers.
  * **Why native on host?** Running a host-level EDR collector inside Docker requires `pid: host`, host `/proc` mounts, and elevated capabilities—weakening container isolation while making the security sensor dependent on the Docker daemon itself. Native `systemd` execution eliminates Docker overhead, keeps total binary size under **7 MB** (all 5 stripped binaries combined), and ensures telemetry remains independent of container runtime failures.

```mermaid
flowchart TD
    subgraph Sources["Host & Kernel Telemetry Sources"]
        A["Linux Kernel / auditd (-f 1, -b 8192)"]
        B["systemd-journald (SSH / Auth)"]
        C["eBPF CO-RE / procfs Flow (WebRTC UDP Filtered)"]
    end

    subgraph Collectors["Collectors (Unprivileged, edr.slice)"]
        D["edr-collector (518 KB, PrivateNetwork=yes)"]
        E["edr-netflow (438 KB, DNS + Flow)"]
    end

    F["/var/log/edr/events.jsonl (Buffered + zstd logrotate)"]
    H["/var/log/edr/health.json (Self-Monitoring)"]

    subgraph Detection["Detection Engine (Zero Caps, PrivateNetwork=yes)"]
        G["edr-engine (1.6 MB) — YAML Rules EDR-000..006 + CV Beaconing"]
    end

    I["/var/log/edr/alerts.jsonl"]

    subgraph Triage["Out-of-Band Alerting & Local Triage"]
        J["edr-notifier (2.6 MB) — Push-Only Telegram Bot + Heartbeat"]
        K["edr-cli (1.7 MB) — Incident Correlation, Timelines & Sigma Export"]
    end

    A --> D
    B --> D
    C --> E
    D --> F
    D --> H
    E --> F
    F --> G
    G --> I
    I --> J
    H --> J
    I --> K
    F --> K
```

---

## Core Design Principles & Security Guardrails

* **Observe-First:** Passive monitoring and alerting only. Automatic `SIGKILL` or automatic firewall drops are disabled by design to prevent self-DoS on live services.
* **Resource Isolation (`edr.slice`):** Low CPU/IO priority (`CPUWeight=20`, `IOWeight=20`, `Nice=10`) and strict memory caps (`MemoryHigh=200M`, `MemoryMax=350M`).
* **Kernel & Disk Safety:** `auditd` configured with failure mode `-f 1` (`printk`, never `panic`), `-b 8192` backlog, bounded `audit.log` rotation (`50 MB x 4`), and buffered JSONL writes without per-event `fsync` to protect WebRTC audio from `iowait` jitter.
* **Privilege Separation:** Every daemon runs under its own non-root system user; `edr-collector` and `edr-engine` run with `PrivateNetwork=yes`; `edr-notifier` has zero Linux capabilities and outbound HTTPS only.
* **Out-of-Band Push-Only Telegram Alerting:** High/Critical sanitized alerts (strict allowlist + regex redaction verified by unit tests) and periodic heartbeats are pushed one-way via Telegram Bot API—no inbound ports, no `getUpdates` polling, no remote command execution.

---

## Detection Rules Matrix (`EDR-000` – `EDR-006`)

| Rule ID | MITRE ATT&CK | Severity | What It Detects | Cooldown |
| :--- | :--- | :--- | :--- | :--- |
| `EDR-000` | `T1562.001` (Defense Evasion) | `CRITICAL` | `auditd` rule tampering (`CONFIG_CHANGE`), daemon stop (`DAEMON_END`), or kernel dropped events (`lost > 0`) | 5 min |
| `EDR-001` | `T1059.004` (Execution) | `HIGH` | Unexpected shell (`/bin/sh`, `/bin/bash`, `/bin/dash`, `/bin/ash`, `/bin/busybox`) inside containers | 5 min |
| `EDR-002` | `T1548` (Privilege Escalation) | `HIGH` | Non-root process (`uid != 0`) escalating to `euid = 0` outside allowlisted system SUID helpers | 5 min |
| `EDR-003` | `T1110` (Credential Access) | `HIGH` | SSH brute-force (`>= 5` failed/invalid attempts from same `src_ip` within 5 minutes via `journald`) | 10 min |
| `EDR-004` | `T1543.002` (Persistence) | `HIGH` | Writes to `/etc/ld.so.preload`, `systemd` unit dirs, `cron`, `authorized_keys`, `sshd_config`, `sudoers` | 5 min |
| `EDR-005` | `T1071` (Command & Control) | `HIGH` | Periodic outbound TCP beaconing (`>= 5` hits, low jitter `CV <= 0.25`, WebRTC UDP media excluded) | 10 min |
| `EDR-006` | `T1620` (Defense Evasion) | `HIGH` | Fileless/in-memory execution (`memfd_create`) or process injection (`ptrace`) outside system debuggers | 5 min |

---

## Out-of-Band Telegram Alerting & Dead-Man's Switch

`edr-notifier` runs as an isolated, zero-capability process (`User=edr-notifier`) that communicates exclusively outbound over HTTPS (`POST https://api.telegram.org/bot<TOKEN>/sendMessage`):

* **Push-Only (No Attack Surface):** Zero inbound sockets, no webhooks, no `getUpdates` polling, and zero remote command execution.
* **Defense-in-Depth Sanitization:** Because Telegram Bot API traffic is TLS-encrypted in transit but not E2E encrypted at rest, raw logs, env vars, and command-line credentials are never forwarded. Every outbound message passes through an allowlisted formatter + `redact_sensitive()` (masking tokens, passwords, Bearer headers, PEM keys, and emails).
* **Rate Limiting & Cooldown:** Per-rule cooldown deduplication + global cap (`10 msg/min`) prevent alert storms and Telegram `429` throttling.
* **Dead-Man's Switch Heartbeat:** Sends a compact status snapshot every 6 hours (`uptime`, `RSS`, `disk%`, `lost`, `ENOENT%`). If an attacker compromises root and kills `edr-collector`, missing or `STALE` heartbeats immediately reveal tampering.

Example sanitized Telegram alert (using RFC 5737 documentation IP):

```text
[HIGH] EDR-005: Şüpheli Periyodik Dış Bağlantı (Egress / Beaconing Anomalisi)
Host: vds-sim-01 | Service: livekit
MITRE: Command and Control (T1071)
Time: 2026-12-28 14:01:10Z
Alert ID: d0292f3f-11ae-4476-92b8-a4d76ab4de91
Summary: Periodic egress beacon: exe='/tmp/sync-beacon' -> 203.0.113.88:8443 (5 hits, mean=15.0s, cv=0.05, domain=cdn-sync.c2.invalid)
Container: a1b2c3d4e5f6
Action: Observe-Only (inspect locally via edr-cli / WireGuard)
```

---

## Quickstart: Build, Test & Release Export (Docker)

Run formatting (`rustfmt`), static analysis (`clippy -D warnings`), all 26 unit/integration tests, YAML rule validation, TP/FP fixture replay (**120 benign / 24 malicious**), and Sigma export verification inside Debian 12:

```bash
docker build -f Dockerfile.build --target test .
```

Export all 5 stripped Debian 12 release binaries to `./dist/`:

```bash
docker build -f Dockerfile.build --target export --output type=local,dest=./dist .
```

---

## Triage CLI & Sigma Bridge (`edr-cli`)

Inspect alerts, correlate multi-stage incidents, generate Markdown timelines with ASCII process ancestry trees, and export Sigma rules:

```bash
# List high/critical alerts
./dist/edr-cli list-alerts --alerts /var/log/edr/alerts.jsonl --min-severity high

# Correlate alerts into incidents by container ID & PID/PPID lineage
./dist/edr-cli correlate --alerts /var/log/edr/alerts.jsonl --events /var/log/edr/events.jsonl

# Generate a single-command Markdown incident timeline for an Alert ID
./dist/edr-cli timeline \
  --alert-id <ALERT_UUID> \
  --alerts /var/log/edr/alerts.jsonl \
  --events /var/log/edr/events.jsonl \
  --output incident-report.md

# Convert native YAML rules into standard Sigma YAML format
./dist/edr-cli export-sigma --rules-dir rules --output-dir rules/sigma
```

---

## Production Deployment Outline (Debian 12 VDS)

1. Install `auditd` and `zstd`, copy `deploy/auditd/99-edr-minimal.rules` to `/etc/audit/rules.d/`, apply `deploy/auditd/auditd.conf.example`, and grant read group access on `/var/log/audit`:
   ```bash
   sudo apt update && sudo apt install -y auditd audispd-plugins zstd
   sudo install -m 0640 deploy/auditd/99-edr-minimal.rules /etc/audit/rules.d/99-edr-minimal.rules
   sudo cp deploy/auditd/auditd.conf.example /etc/audit/auditd.conf
   sudo chgrp adm /var/log/audit && sudo chmod 0750 /var/log/audit
   sudo augenrules --load && sudo systemctl restart auditd
   ```
2. Create dedicated least-privilege system users and group-isolated log files:
   ```bash
   for u in edr-collector edr-netflow edr-engine edr-notifier; do
       sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
   done
   sudo install -d -o root -g root -m 0755 /etc/edr /etc/edr/rules
   sudo install -d -o edr-collector -g edr-collector -m 2770 /var/log/edr
   sudo install -o edr-collector -g edr-collector -m 0660 /dev/null /var/log/edr/events.jsonl
   sudo install -o edr-engine    -g edr-engine    -m 0640 /dev/null /var/log/edr/alerts.jsonl
   ```
3. Install binaries (`./dist/*` → `/usr/local/bin/`), rules (`rules/edr-0*.yml` → `/etc/edr/rules/`), baseline (`profiles/media-proxy-baseline.example.yml` → `/etc/edr/baseline.yml`), and `deploy/logrotate/edr-telemetry` (`/etc/logrotate.d/`).
4. Configure Push-Only Telegram Bot credentials (`chmod 600`, never commit to Git):
   ```bash
   sudo install -o edr-notifier -g edr-notifier -m 0600 deploy/config/secrets.env.example /etc/edr/secrets.env
   # Edit /etc/edr/secrets.env with BotFather TELEGRAM_BOT_TOKEN & private TELEGRAM_CHAT_ID, then verify:
   sudo su -s /bin/bash edr-notifier -c 'set -a; source /etc/edr/secrets.env; /usr/local/bin/edr-notifier --test-message'
   ```
5. Install all `deploy/systemd/*` units (including `edr-audit-status.timer`, which snapshots `auditctl -s` without granting `CAP_AUDIT_CONTROL` to `edr-collector`), enable, and run the pre-production load check:
   ```bash
   sudo install -m 0644 deploy/systemd/* /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now edr-audit-status.timer edr-collector.service edr-netflow.service edr-engine.service edr-notifier.service
   ./scripts/stress_test_phase1.sh 500
   ```

---

## Completed Phases & Engineering Evidence

* [x] **Phase 1 — Host Telemetry, Normalization & Sensor Health:** `edr-common`, `edr-collector`, narrowed `auditd` rules (`-f 1`, `-b 8192`), `journald` SSH adapter, cgroup v2 + `ppid` fallback container enrichment, buffered JSONL writer, rate limiter, self-monitoring health snapshots, and hardened `systemd` units.
* [x] **Phase 2 — Detection-as-Code Engine & Telegram Notifier:** `edr-engine` (`PrivateNetwork=yes`), `EDR-000`–`EDR-004`, GitHub Actions CI TP/FP regression gate, [docs/tuning-log.md](docs/tuning-log.md), and push-only sanitized `edr-notifier` Telegram Bot + Dead-Man's Switch heartbeat.
* [x] **Phase 3 — Selective eBPF Flow & DNS Telemetry:** `edr-netflow` dual-backend collector ([deploy/ebpf/edr_netflow.bpf.c](deploy/ebpf/edr_netflow.bpf.c) + `/proc/net` fallback), kernel/userspace WebRTC UDP media exclusion, TTL DNS correlation cache, statistical periodicity (CV) egress beaconing (`EDR-005` / `T1071`), and fileless `memfd_create`/`ptrace` detection (`EDR-006` / `T1620`).
* [x] **Phase 4 — Incident Management, Triage CLI & Sigma Bridge:** `edr-cli` incident correlator, single-command Markdown timeline + process tree generator, Sigma YAML export ([rules/sigma/](rules/sigma/)), [docs/threat-model.md](docs/threat-model.md), and simulated incident reports under [docs/incidents/](docs/incidents/).

---

## Repository Hygiene

No real server IP addresses, hostnames, domains, credentials, Telegram bot tokens, or production logs are stored in this repository. All fixtures use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and anonymized `.example` templates.

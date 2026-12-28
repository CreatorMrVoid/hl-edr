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

```text
[Linux Kernel / auditd (-f 1, -b 8192)]  +  [journald (SSH/auth)]  +  [eBPF CO-RE / procfs Flow (UDP media filtered)]
                                                    │
                                                    ▼
     [edr-collector (518 KB)]  +  [edr-netflow (438 KB)]  ──►  /var/log/edr/events.jsonl (Buffered + zstd logrotate)
                                                                          │
                                                                          ▼
                       [edr-engine (1.6 MB | Unprivileged | PrivateNetwork=yes)]
                         • YAML MITRE ATT&CK rules (EDR-000 .. EDR-006), linear-time regex
                         • Sliding-window thresholds + statistical CV beaconing detector
                                                                          │
                                                                          ▼
                                                     /var/log/edr/alerts.jsonl
                                                       ├──► [edr-notifier (2.6 MB | Push-Only Telegram Bot)]
                                                       │      • Sanitized summaries + Dead-Man's Switch heartbeat
                                                       └──► [edr-cli (1.7 MB | Local / WireGuard)]
                                                              • Incident correlation, Markdown timelines & Sigma export
```

---

## Core Design Principles & Security Guardrails

* **Observe-First:** Passive monitoring and alerting only. Automatic `SIGKILL` or automatic firewall drops are disabled by design to prevent self-DoS on live services.
* **Resource Isolation (`edr.slice`):** Low CPU/IO priority (`CPUWeight=20`, `IOWeight=20`, `Nice=10`) and strict memory caps (`MemoryHigh=200M`, `MemoryMax=350M`).
* **Kernel & Disk Safety:** `auditd` configured with failure mode `-f 1` (`printk`, never `panic`), `-b 8192` backlog, bounded `audit.log` rotation (`50 MB x 4`), and buffered JSONL writes without per-event `fsync` to protect WebRTC audio from `iowait` jitter.
* **Privilege Separation:** Every daemon runs under its own non-root system user; `edr-collector` and `edr-engine` run with `PrivateNetwork=yes`; `edr-notifier` has zero Linux capabilities and outbound HTTPS only.
* **Out-of-Band Push-Only Telegram Alerting:** High/Critical sanitized alerts (strict allowlist + regex redaction verified by unit tests) and periodic heartbeats are pushed one-way via Telegram Bot API—no inbound ports, no `getUpdates` polling, no remote command execution.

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

1. Install `auditd` and copy `deploy/auditd/99-edr-minimal.rules` to `/etc/audit/rules.d/` (apply with `sudo augenrules --load`).
2. Apply disk guardrails from `deploy/auditd/auditd.conf.example` to `/etc/audit/auditd.conf`.
3. Create dedicated least-privilege system users and directories:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-collector
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-netflow
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-engine
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-notifier
   sudo install -d -o edr-collector -g edr-collector -m 0750 /var/log/edr
   sudo install -d -o root -g root -m 0755 /etc/edr/rules
   ```
4. Copy `./dist/{edr-collector,edr-netflow,edr-engine,edr-notifier,edr-cli}` to `/usr/local/bin/`, copy `rules/*.yml` to `/etc/edr/rules/`, and copy `profiles/media-proxy-baseline.example.yml` to `/etc/edr/baseline.yml`.
5. Configure Push-Only Telegram Bot credentials (`chmod 600`, never commit to Git):
   ```bash
   sudo cp deploy/config/secrets.env.example /etc/edr/secrets.env
   sudo chown edr-notifier:edr-notifier /etc/edr/secrets.env
   sudo chmod 0600 /etc/edr/secrets.env
   # Edit /etc/edr/secrets.env with BotFather token & private chat_id, then verify:
   sudo -u edr-notifier bash -c 'set -a; source /etc/edr/secrets.env; /usr/local/bin/edr-notifier --test-message'
   ```
6. Install `deploy/systemd/{edr.slice,edr-collector.service,edr-netflow.service,edr-engine.service,edr-notifier.service}` and `deploy/logrotate/edr-telemetry`, then enable & run the pre-production load check:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now edr-collector.service edr-netflow.service edr-engine.service edr-notifier.service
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

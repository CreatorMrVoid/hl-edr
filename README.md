# HL-EDR — Host-Level EDR, Behavioral Telemetry & Detection-as-Code (Rust)

A lightweight, **Observe-First** Linux Host-Level EDR and Detection-as-Code pipeline written in **Rust**. Designed to provide kernel- and process-level visibility on resource-constrained Debian 12 servers running latency-sensitive services (such as WebRTC/LiveKit media servers and Caddy reverse proxies) without introducing CPU spikes, disk I/O jitter, or heavy SIEM dependencies.

---

## Architecture & Deployment Strategy

This project intentionally separates **build/test containerization** from **production host execution**:

* **Build & Test in Docker (`rust:1-bookworm`):**
  * Compiles and tests inside a Debian 12 (Bookworm) container via [Dockerfile.build](Dockerfile.build).
  * Guarantees **100% `glibc` ABI compatibility** with the target Debian 12 production server regardless of the developer's host OS (e.g., Fedora, Arch, macOS) and requires no host Rust toolchain installation.
* **Production Deployment as Native `systemd` Binaries:**
  * On the target VDS, `auditd` and the compiled Rust binaries run directly under `systemd` (`edr.slice`), **not** inside Docker containers.
  * **Why native on host?** Running a host-level EDR collector inside Docker requires `pid: host`, host `/proc` mounts, and elevated capabilities—weakening container isolation while making the security sensor dependent on the Docker daemon itself. Native `systemd` execution eliminates Docker overhead, keeps runtime RAM minimal, and ensures telemetry remains independent of container runtime failures.

```text
[Linux Kernel / auditd (-f 1, -b 8192)]  +  [systemd-journald (SSH/auth)]  +  [/proc/<pid>/cgroup v2]
                                                    │
                                                    ▼
              [edr-collector (Rust | Unprivileged | Minimal Caps | PrivateNetwork=yes)]
                • Correlates multi-line auditd records & hex proctitles
                • Container cgroup v2 enrichment + PPID fallback for short-lived processes
                • Buffered JSONL writer (logrotate-safe) + 4 KB raw cap + rate limiter
                • Self-monitoring (auditctl lost/backlog, RSS, disk %, ENOENT rate)
                                                    │
                                                    ▼
              [edr-engine (Phase 2 | Rust | PrivateNetwork=yes)] ──► [Alert JSONL]
                                                                           │
                                                                           ▼
                                             [edr-notifier (Phase 2 | Push-Only Telegram Bot)]
                                               • Sanitized alert summaries (no secrets/PII)
                                               • Rate-limited + Dead-Man's Switch heartbeat
```

---

## Core Design Principles & Security Guardrails

* **Observe-First:** Passive monitoring and alerting only. Automatic `SIGKILL` or automatic firewall drops are disabled by design to prevent self-DoS on live services.
* **Resource Isolation (`edr.slice`):** Low CPU/IO priority (`CPUWeight=20`, `IOWeight=20`, `Nice=10`) and strict memory caps (`MemoryHigh=200M`, `MemoryMax=350M`).
* **Kernel & Disk Safety:** `auditd` configured with failure mode `-f 1` (`printk`, never `panic`), `-b 8192` backlog, bounded `audit.log` rotation (`50 MB x 4`), and buffered JSONL writes without per-event `fsync` to protect WebRTC audio from `iowait` jitter.
* **Privilege Separation:** `edr-collector` runs as a dedicated non-root user with only `CAP_AUDIT_READ`, `CAP_DAC_READ_SEARCH`, `PrivateNetwork=yes`, and `ProtectSystem=strict`.
* **Out-of-Band Push-Only Alerting (Phase 2):** High/Critical sanitized alerts and periodic heartbeats are pushed one-way via Telegram Bot API (no inbound ports, no remote command execution, no raw secrets/PII in notifications).

---

## Quickstart: Build & Test (Docker)

Run formatting (`rustfmt`), static analysis (`clippy -D warnings`), unit tests, and end-to-end integration tests inside Debian 12:

```bash
docker build -f Dockerfile.build --target test .
```

Export stripped Debian 12 release binaries to `./dist/`:

```bash
docker build -f Dockerfile.build --target export --output type=local,dest=./dist .
```

---

## Phase 1 & 2 Deployment Outline (Debian 12 VDS)

1. Install `auditd` and copy `deploy/auditd/99-edr-minimal.rules` to `/etc/audit/rules.d/` (apply with `sudo augenrules --load`).
2. Apply disk guardrails from `deploy/auditd/auditd.conf.example` to `/etc/audit/auditd.conf`.
3. Create dedicated least-privilege system users and directories:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-collector
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-engine
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin edr-notifier
   sudo install -d -o edr-collector -g edr-collector -m 0750 /var/log/edr
   sudo install -d -o root -g root -m 0755 /etc/edr/rules
   ```
4. Copy `./dist/{edr-collector,edr-engine,edr-notifier}` to `/usr/local/bin/`, copy `rules/*.yml` to `/etc/edr/rules/`, and copy `profiles/media-proxy-baseline.example.yml` to `/etc/edr/baseline.yml`.
5. Configure Push-Only Telegram Bot credentials (never commit to Git):
   ```bash
   sudo cp deploy/config/secrets.env.example /etc/edr/secrets.env
   sudo chown edr-notifier:edr-notifier /etc/edr/secrets.env
   sudo chmod 0600 /etc/edr/secrets.env
   # Edit /etc/edr/secrets.env with your BotFather token & private chat_id, then test:
   sudo -u edr-notifier bash -c 'set -a; source /etc/edr/secrets.env; /usr/local/bin/edr-notifier --test-message'
   ```
6. Install `deploy/systemd/{edr.slice,edr-collector.service,edr-engine.service,edr-notifier.service}` and `deploy/logrotate/edr-telemetry`, then enable & verify:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now edr-collector.service edr-engine.service edr-notifier.service
   ./scripts/stress_test_phase1.sh 500
   ```

---

## Roadmap

* [x] **Phase 1 — Host Telemetry, Normalization & Sensor Health:** Rust workspace (`edr-common`, `edr-collector`), narrowed `auditd` rules, `journald` SSH adapter, cgroup v2 + `ppid` fallback container enrichment, buffered JSONL writer, rate limiter, self-monitoring health snapshots, hardened `systemd` units, and Debian 12 Docker build/test pipeline.
* [x] **Phase 2 — Detection-as-Code Engine & Telegram Notifier:** `edr-engine` (`PrivateNetwork=yes`) with YAML MITRE ATT&CK rules (`EDR-000`–`EDR-004`), sliding-window threshold correlation, baseline exclusions, 100 benign / 20 malicious fixture replay CI (`100% TP`, `0% FP`), `docs/tuning-log.md`, and push-only sanitized `edr-notifier` Telegram Bot + Dead-Man's Switch heartbeat.
* [x] **Phase 3 — Selective eBPF Flow & DNS Telemetry:** `edr-netflow` dual-backend collector (CO-RE eBPF `deploy/ebpf/edr_netflow.bpf.c` + `/proc/net` fallback), kernel/userspace WebRTC UDP media exclusion (`50000-60000`, `3478`, `5349`, `7881`, `7882`), TTL-bounded DNS correlation cache, statistical periodicity (CV) egress beaconing rule (`EDR-005` / `T1071`), and fileless `memfd_create`/`ptrace` detection (`EDR-006` / `T1620`).
* [ ] **Phase 4 — Incident Triage CLI & Sigma Bridge:** `edr-cli` Markdown incident timeline generator and Sigma rule conversion layer.

---

## Repository Hygiene

No real server IP addresses, hostnames, domains, credentials, Telegram bot tokens, or production logs are stored in this repository. All configuration files under `deploy/` and `profiles/` are anonymized `.example` templates.

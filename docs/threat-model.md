# HL-EDR Threat Model, Security Boundaries & Blind Spots

## 1. Scope & Operating Philosophy
HL-EDR is a **detective (Observe-First)** host telemetry and detection pipeline deployed natively via `systemd` on a single-host Debian 12 VDS co-located with latency-sensitive services (WebRTC/LiveKit media, Caddy reverse proxy, Rust services). It is **not** a preventive IPS/firewall and does not replace baseline host/container hardening.

---

## 2. Threat Scenarios & Residual Risk

### Scenario A: Compromise Inside an Application Container (Non-Root RCE)
* **Attacker Capability:** Arbitrary command execution inside LiveKit, Caddy, or an application container without root privileges on the host.
* **EDR Effectiveness:** **High.** Because `auditd`, `edr-collector`, `edr-netflow`, `edr-engine`, and `edr-notifier` run natively on the host outside Docker, the attacker cannot inspect, stop, or tamper with EDR services or logs.
* **Detections Triggered:** `EDR-001` (container shell via cgroup v2 + `ppid` fallback), `EDR-002` (priv-esc attempt), `EDR-005` (periodic C2 egress beacon), `EDR-006` (`memfd_create`/`ptrace`).

### Scenario B: Host Root Compromise (SSH Key Theft or Container Escape)
* **Attacker Capability:** Full root access on the VDS host; can run `systemctl stop edr-*`, `auditctl -D`, or wipe `/var/log/edr/`.
* **Mitigations Implemented:**
  1. **Out-of-Band Push-Only Telegram Alerting (`edr-notifier`):** High/Critical alerts (including `EDR-000` `CONFIG_CHANGE` / `DAEMON_END`) are pushed off-host immediately before logs can be scrubbed.
  2. **Dead-Man's Switch Heartbeat:** Periodic heartbeats report `uptime`, `lost`, `disk%`, and `enoent%`—plus explicit `STALE`/`MISSING` alerts if `health.json` stops updating.
* **Residual Risk:** A fast automated rootkit that immediately blocks outbound HTTPS to `api.telegram.org` before stopping `edr-collector` prevents final alerts; detection then relies on the operator noticing the missed scheduled heartbeat.

### Scenario C: Attack Against the EDR Pipeline Itself
* **Log Injection / Parser Exploitation:** Mitigated via Rust memory safety, strict `serde_json` encoding, inline control-character stripping, linear-time `regex` matching (no ReDoS), and strongly-typed `serde_yaml_ng` deserialization.
* **Log Flooding / Disk & Memory DoS:** Mitigated via `edr.slice` (`MemoryHigh=200M`, `MemoryMax=350M`, `CPUWeight=20`, `IOWeight=20`), `MAX_RAW_BYTES=4096` truncation, per-second rate limiters, bounded in-memory correlation tables (`MAX_TRACKED_GROUPS=4096`), `auditd` `max_log_file=50` x 4, and `logrotate` + `zstd`.
* **Privilege Escalation via EDR Services:** Mitigated via privilege separation (`edr-collector`, `edr-netflow`, `edr-engine`, `edr-notifier` each run as dedicated non-root users; `edr-collector` and `edr-engine` run with `PrivateNetwork=yes`; `edr-notifier` has zero capabilities and only outbound HTTPS).
* **Secret Leakage via Telegram:** Mitigated by strict field allowlisting + defense-in-depth redaction (`edr_common::sanitize::redact_sensitive`) verified by unit tests; Telegram Bot is strictly one-way (no `getUpdates`, no remote command execution).

---

## 3. Known Blind Spots
1. **Kernel-Mode Rootkits / LKM Tampering:** A kernel-space attacker can hook syscalls or hide processes from `auditd`/`/proc`.
2. **Pure In-Memory / Interpreter-Internal Payloads:** Malware executing solely within an already-running process without `execve`, `memfd_create`, `ptrace`, persistence writes, or periodic C2 beacons may evade host syscall rules.
3. **High-Jitter / Low-and-Slow C2:** Beacons with randomized intervals (`CV > 0.25`) or intervals longer than `window_secs` (600s) can bypass `EDR-005` unless window/profile thresholds are tuned.
4. **Encrypted Payload Inspection:** HL-EDR does not perform TLS MITM or full packet capture (`pcap`) by design to preserve performance and privacy.

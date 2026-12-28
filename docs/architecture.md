# HL-EDR Architecture Notes (Phase 1)

## Data Flow

1. **Kernel Audit (`auditd`):**
   - Watches high-signal syscalls (`execve`, `execveat`, `setuid` family) and sensitive persistence/config paths (`/etc/ld.so.preload`, `systemd` unit dirs, `cron`, `authorized_keys`, `sudoers`, `/etc/audit/`).
   - Configured with `-f 1` (`printk`), `-b 8192`, and bounded `audit.log` rotation (`max_log_file=50`, `num_logs=4`).
2. **`journald` SSH Adapter:**
   - Streams `ssh`/`sshd` JSON records via a bounded `sync_channel(512)` so brute-force storms cannot exhaust collector memory.
3. **Container Metadata Enrichment (`cgroup v2` + `ppid` Fallback):**
   - Reads `/proc/<pid>/cgroup` to detect Docker/containerd/Podman containers on Debian 12 (`0::/...`).
   - Because short-lived commands (e.g., `/bin/sh -c whoami`) often exit before userspace reads `/proc/<pid>`, `ContainerEnricher` automatically falls back to `/proc/<ppid>/cgroup` (`resolved_via: "proc_ppid"`) and tracks `enoent_rate_pct` as a first-class sensor health metric.
4. **Normalization, Sanitization & Buffered Output:**
   - Control characters (`\n`, `\r`, ANSI escapes) are stripped from inline string fields to prevent JSONL/log injection.
   - `raw` payloads are strictly capped at `4096` bytes (`raw_truncated: true` if exceeded).
   - `BufferedJsonlWriter` batches disk writes (`BufWriter` + periodic flush, no per-event `fsync`) and detects `logrotate` inode transitions seamlessly.
5. **Self-Monitoring (`HealthMonitor`):**
   - Periodically samples `auditctl -s` (`lost`, `backlog`), `/proc/self/status` (`VmRSS`), `statvfs` disk usage, and `enoent_rate_pct`.
   - Writes atomic JSON snapshots to `/var/log/edr/health.json` and emits `health_alert` events when `audit_lost_delta > 0`, `auditd` is disabled, or disk usage reaches critical levels.

# Incident Report: INC-001 (CRITICAL)

## 1. Executive Summary

- **Host:** `vds-sim-01`
- **Max Severity:** `CRITICAL`
- **Time Window (UTC):** `2026-12-28 14:00:16Z` → `2026-12-28 14:00:50Z`
- **Requested Alert ID:** `76acdcb2-dd2e-4664-a64d-6c469f700eb6`
- **Container Scope:** `host-only`
- **Triggered Rules:** `EDR-000`, `EDR-003`, `EDR-004`
- **MITRE ATT&CK Techniques:** `T1110`, `T1543.002`, `T1562.001`
- **Response Mode:** Observe-First (no automated kill/block executed)

## 2. Correlated Alerts

| Time (UTC) | Severity | Rule | MITRE | Service | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2026-12-28 14:00:16Z` | `HIGH` | `EDR-003` | `T1110` | `ssh.service` | Threshold exceeded for 198.51.100.77 (event_type=AuthEvent, user=root) |
| `2026-12-28 14:00:35Z` | `HIGH` | `EDR-004` | `T1543.002` | `host` | Target path '/etc/ld.so.preload' touched by exe='/usr/bin/tee' (pid=Some(2310), euid=Some(0)) |
| `2026-12-28 14:00:50Z` | `CRITICAL` | `EDR-000` | `T1562.001` | `host` | Process exe='/usr/sbin/auditctl' (pid=Some(2315), ppid=Some(2204), uid=Some(0), euid=Some(0)) |

## 3. Process Ancestry Tree

```text
PID 500 (parent)
  ├── PID 2200 (uid=0/euid=0) /usr/sbin/sshd
  ├── PID 2201 (uid=0/euid=0) /usr/sbin/sshd
  ├── PID 2202 (uid=0/euid=0) /usr/sbin/sshd
  ├── PID 2203 (uid=0/euid=0) /usr/sbin/sshd
  └── PID 2204 (uid=0/euid=0) /usr/sbin/sshd
      ├── PID 2310 (uid=0/euid=0) /usr/bin/tee [tee /etc/ld.so.preload]
      └── PID 2315 (uid=0/euid=0) /usr/sbin/auditctl
```

## 4. Chronological Telemetry Timeline

| Time (UTC) | Source | Event Type | PID/PPID | Executable | Target | Container |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `14:00:00Z` | `Journald` | `AuthEvent` | `2200/500` | `/usr/sbin/sshd` | src=`198.51.100.77` user=`root` | `host` |
| `14:00:04Z` | `Journald` | `AuthEvent` | `2201/500` | `/usr/sbin/sshd` | src=`198.51.100.77` user=`root` | `host` |
| `14:00:08Z` | `Journald` | `AuthEvent` | `2202/500` | `/usr/sbin/sshd` | src=`198.51.100.77` user=`root` | `host` |
| `14:00:12Z` | `Journald` | `AuthEvent` | `2203/500` | `/usr/sbin/sshd` | src=`198.51.100.77` user=`root` | `host` |
| `14:00:16Z` | `Journald` | `AuthEvent` | `2204/500` | `/usr/sbin/sshd` | src=`198.51.100.77` user=`root` | `host` |
| `14:00:35Z` | `Auditd` | `FileModify` | `2310/2204` | `/usr/bin/tee` | `/etc/ld.so.preload` | `host` |
| `14:00:50Z` | `Auditd` | `HealthAlert` | `2315/2204` | `/usr/sbin/auditctl` | audit=`CONFIG_CHANGE` | `host` |

## 5. Recommended Analyst Triage & Containment (Manual)

1. Verify whether activity corresponds to planned maintenance or deployment.
2. Preserve `/var/log/edr/events.jsonl` and `/var/log/edr/alerts.jsonl` evidence before remediation.
3. Audit SSH `authorized_keys`, `systemd` unit files, `cron`, and `/etc/ld.so.preload` for persistence artifacts.
4. Rotate exposed credentials/keys and update baseline profiles or rules in Git if false positive.

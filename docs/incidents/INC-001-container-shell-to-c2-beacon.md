# Incident Report: INC-001 (HIGH)

## 1. Executive Summary

- **Host:** `vds-sim-01`
- **Max Severity:** `HIGH`
- **Time Window (UTC):** `2026-12-28 14:00:00Z` → `2026-12-28 14:01:10Z`
- **Requested Alert ID:** `d0292f3f-11ae-4476-92b8-a4d76ab4de91`
- **Container Scope:** `a1b2c3d4e5f6`
- **Triggered Rules:** `EDR-001`, `EDR-005`
- **MITRE ATT&CK Techniques:** `T1059.004`, `T1071`
- **Response Mode:** Observe-First (no automated kill/block executed)

## 2. Correlated Alerts

| Time (UTC) | Severity | Rule | MITRE | Service | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2026-12-28 14:00:00Z` | `HIGH` | `EDR-001` | `T1059.004` | `livekit` | Process exe='/bin/sh' (pid=Some(4120), ppid=Some(900), uid=Some(0), euid=Some(0)) |
| `2026-12-28 14:01:10Z` | `HIGH` | `EDR-005` | `T1071` | `livekit` | Periodic egress beacon: exe='/tmp/sync-beacon' -> 203.0.113.88:8443 (5 hits, mean=15.0s, cv=0.05, domain=cdn-sync.c2.invalid) |

## 3. Process Ancestry Tree

```text
PID 900 (parent)
  └── PID 4120 (uid=0/euid=0) /bin/sh [/bin/sh -c id && uname -a]
      └── PID 4125 (uid=0/euid=0) /tmp/sync-beacon
```

## 4. Chronological Telemetry Timeline

| Time (UTC) | Source | Event Type | PID/PPID | Executable | Target | Container |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `14:00:00Z` | `Auditd` | `ProcessExec` | `4120/900` | `/bin/sh` | - | `a1b2c3d4e5f6` |
| `14:00:05Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:53` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |
| `14:00:10Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:8443` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |
| `14:00:25Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:8443` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |
| `14:00:41Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:8443` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |
| `14:00:55Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:8443` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |
| `14:01:10Z` | `Ebpf` | `NetworkConnect` | `4125/4120` | `/tmp/sync-beacon` | `203.0.113.88:8443` (cdn-sync.c2.invalid) | `a1b2c3d4e5f6` |

## 5. Recommended Analyst Triage & Containment (Manual)

1. Verify whether activity corresponds to planned maintenance or deployment.
2. Preserve `/var/log/edr/events.jsonl` and `/var/log/edr/alerts.jsonl` evidence before remediation.
3. Inspect affected container filesystem diff (`docker diff <container_id>`) and redeploy from an immutable image if unauthorized.
4. Rotate exposed credentials/keys and update baseline profiles or rules in Git if false positive.

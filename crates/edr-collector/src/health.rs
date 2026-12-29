use chrono::{DateTime, Utc};
use edr_common::{
    AuditStatus, ContainerInfo, Event, EventSource, EventType, ProcessInfo, SensorHealthReport,
    TargetInfo,
};
use serde_json::json;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Tracks sensor health metrics and detects auditd drops, high backlog, disk pressure,
/// and excessive unresolved process lookups.
pub struct HealthMonitor {
    host: String,
    started_at: Instant,
    prev_audit_lost: Option<u64>,
    audit_status_file: Option<PathBuf>,
}

impl HealthMonitor {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            started_at: Instant::now(),
            prev_audit_lost: None,
            audit_status_file: None,
        }
    }

    pub fn with_audit_status_file(mut self, path: Option<PathBuf>) -> Self {
        self.audit_status_file = path;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sample(
        &mut self,
        disk_path: &Path,
        last_event_time: Option<DateTime<Utc>>,
        events_emitted: u64,
        events_rate_limited: u64,
        proc_lookups: u64,
        proc_enoent: u64,
        proc_unresolved: u64,
    ) -> (SensorHealthReport, Option<Event>) {
        let audit_status = self
            .audit_status_file
            .as_deref()
            .and_then(read_audit_status_file)
            .or_else(query_auditctl_status);
        let mut warnings = Vec::new();
        let mut audit_lost_delta = 0u64;

        if let Some(ref st) = audit_status {
            if let Some(prev) = self.prev_audit_lost {
                audit_lost_delta = st.lost.saturating_sub(prev);
            }
            self.prev_audit_lost = Some(st.lost);

            if st.enabled == 0 {
                warnings.push("auditd subsystem is disabled (enabled=0)".to_string());
            }
            if st.failure == 2 {
                warnings.push(
                    "auditd failure mode is panic (failure=2); expected printk (failure=1)"
                        .to_string(),
                );
            }
            if audit_lost_delta > 0 {
                warnings.push(format!(
                    "auditd dropped {audit_lost_delta} events since last check"
                ));
            }
            if st.backlog_utilization_pct() >= 75.0 {
                warnings.push(format!(
                    "auditd backlog utilization high: {:.1}%",
                    st.backlog_utilization_pct()
                ));
            }
        } else {
            warnings.push("auditctl -s unavailable or insufficient privileges".to_string());
        }

        let (disk_used_pct, disk_avail_mb) = query_disk_usage(disk_path).unwrap_or((0.0, 0));
        if disk_used_pct >= 85.0 {
            warnings.push(format!(
                "disk utilization high: {disk_used_pct:.1}% ({disk_avail_mb} MB free)"
            ));
        }

        let rss_kb = read_self_rss_kb().unwrap_or(0);
        if rss_kb > 180 * 1024 {
            warnings.push(format!(
                "collector RSS approaching limit: {} MB",
                rss_kb / 1024
            ));
        }

        let enoent_rate_pct = if proc_lookups == 0 {
            0.0
        } else {
            (proc_enoent as f64 / proc_lookups as f64) * 100.0
        };
        let unresolved_rate_pct = if proc_lookups == 0 {
            0.0
        } else {
            (proc_unresolved as f64 / proc_lookups as f64) * 100.0
        };
        // Only warn when BOTH pid and ppid fallback fail at high rates.
        if proc_lookups >= 50 && unresolved_rate_pct >= 50.0 {
            warnings.push(format!(
                "high unresolved process cgroup rate (pid+ppid ENOENT): {unresolved_rate_pct:.1}%"
            ));
        }

        let critical_warning = audit_lost_delta > 0
            || audit_status.as_ref().is_some_and(|s| s.enabled == 0)
            || disk_used_pct >= 90.0;

        let report = SensorHealthReport {
            timestamp: Utc::now(),
            host: self.host.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            last_event_time,
            events_emitted,
            events_rate_limited,
            proc_lookups,
            proc_enoent,
            enoent_rate_pct,
            rss_kb,
            disk_used_pct,
            disk_avail_mb,
            audit_status,
            audit_lost_delta,
            healthy: warnings.is_empty(),
            warnings: warnings.clone(),
        };

        let alert_event = if critical_warning {
            Some(Event::new(
                EventSource::SensorHealth,
                EventType::HealthAlert,
                &self.host,
                ProcessInfo {
                    pid: Some(std::process::id()),
                    ..Default::default()
                },
                ContainerInfo::host_default(),
                TargetInfo::default(),
                json!({
                    "audit_lost_delta": audit_lost_delta,
                    "disk_used_pct": disk_used_pct,
                    "rss_kb": rss_kb,
                    "enoent_rate_pct": enoent_rate_pct,
                    "warnings": warnings,
                }),
            ))
        } else {
            None
        };

        (report, alert_event)
    }
}

fn read_audit_status_file(path: &Path) -> Option<AuditStatus> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    if modified.elapsed().ok()? > Duration::from_secs(300) {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    let st = AuditStatus::parse_auditctl_output(&content);
    if st.pid == 0 && st.backlog_limit == 0 && st.enabled == 0 {
        return None;
    }
    Some(st)
}

pub fn query_auditctl_status() -> Option<AuditStatus> {
    for bin in ["/usr/sbin/auditctl", "/sbin/auditctl", "auditctl"] {
        if let Ok(output) = Command::new(bin).arg("-s").output() {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return Some(AuditStatus::parse_auditctl_output(&stdout));
            }
        }
    }
    None
}

pub fn read_self_rss_kb() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

pub fn query_disk_usage(path: &Path) -> Option<(f64, u64)> {
    let check_path = if path.exists() {
        path
    } else {
        path.parent()
            .filter(|p| p.exists())
            .unwrap_or(Path::new("/"))
    };

    let c_path = CString::new(check_path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }

    let frsize = stat.f_frsize as u64;
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let avail = (stat.f_bavail as u64).saturating_mul(frsize);
    if total == 0 {
        return Some((0.0, 0));
    }
    let used = total.saturating_sub(avail);
    let used_pct = (used as f64 / total as f64) * 100.0;
    let avail_mb = avail / (1024 * 1024);
    Some((used_pct, avail_mb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_self_rss_and_disk_usage_on_linux() {
        let rss = read_self_rss_kb();
        assert!(rss.is_some());
        assert!(rss.unwrap() > 0);

        let disk = query_disk_usage(Path::new("/"));
        assert!(disk.is_some());
        let (pct, _avail_mb) = disk.unwrap();
        assert!((0.0..=100.0).contains(&pct));
    }
}

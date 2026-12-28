use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Parsed fields from `auditctl -s`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuditStatus {
    pub enabled: u8,
    pub failure: u8,
    pub pid: u32,
    pub rate_limit: u64,
    pub backlog_limit: u64,
    pub lost: u64,
    pub backlog: u64,
}

impl AuditStatus {
    pub fn backlog_utilization_pct(&self) -> f64 {
        if self.backlog_limit == 0 {
            return 0.0;
        }
        (self.backlog as f64 / self.backlog_limit as f64) * 100.0
    }

    /// Parses standard key-value output from `auditctl -s`.
    pub fn parse_auditctl_output(output: &str) -> Self {
        let mut status = Self::default();
        for line in output.lines() {
            let mut parts = line.split_whitespace();
            let Some(key) = parts.next() else {
                continue;
            };
            let Some(val) = parts.next() else {
                continue;
            };
            match key {
                "enabled" => status.enabled = val.parse().unwrap_or(0),
                "failure" => status.failure = val.parse().unwrap_or(0),
                "pid" => status.pid = val.parse().unwrap_or(0),
                "rate_limit" => status.rate_limit = val.parse().unwrap_or(0),
                "backlog_limit" => status.backlog_limit = val.parse().unwrap_or(0),
                "lost" => status.lost = val.parse().unwrap_or(0),
                "backlog" => status.backlog = val.parse().unwrap_or(0),
                _ => {}
            }
        }
        status
    }
}

/// Self-monitoring telemetry snapshot emitted by `edr-collector`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorHealthReport {
    pub timestamp: DateTime<Utc>,
    pub host: String,
    pub uptime_secs: u64,
    pub last_event_time: Option<DateTime<Utc>>,
    pub events_emitted: u64,
    pub events_rate_limited: u64,
    pub proc_lookups: u64,
    pub proc_enoent: u64,
    pub enoent_rate_pct: f64,
    pub rss_kb: u64,
    pub disk_used_pct: f64,
    pub disk_avail_mb: u64,
    pub audit_status: Option<AuditStatus>,
    pub audit_lost_delta: u64,
    pub healthy: bool,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_auditctl_status_output() {
        let sample = "\
enabled 1
failure 1
pid 412
rate_limit 0
backlog_limit 8192
lost 3
backlog 128
backlog_wait_time 60000
";
        let st = AuditStatus::parse_auditctl_output(sample);
        assert_eq!(st.enabled, 1);
        assert_eq!(st.failure, 1);
        assert_eq!(st.pid, 412);
        assert_eq!(st.backlog_limit, 8192);
        assert_eq!(st.lost, 3);
        assert_eq!(st.backlog, 128);
        assert!((st.backlog_utilization_pct() - 1.5625).abs() < 0.01);
    }
}

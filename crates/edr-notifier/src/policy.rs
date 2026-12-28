use edr_common::{Alert, Severity};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Enforces severity filtering, per-rule cooldowns, and a global sliding-window rate limit
/// to prevent Telegram API `429` throttling or alert-flood DoS.
pub struct NotificationPolicy {
    min_severity: Severity,
    max_per_minute: usize,
    recent_sends: VecDeque<Instant>,
    rule_cooldowns: HashMap<(String, String), Instant>,
    pub suppressed_count: u64,
}

impl NotificationPolicy {
    pub fn new(min_severity: Severity, max_per_minute: usize) -> Self {
        Self {
            min_severity,
            max_per_minute: max_per_minute.max(1),
            recent_sends: VecDeque::new(),
            rule_cooldowns: HashMap::new(),
            suppressed_count: 0,
        }
    }

    pub fn should_send(&mut self, alert: &Alert, now: Instant) -> bool {
        if !alert.notify || alert.severity < self.min_severity {
            return false;
        }

        // Prune global 60-second window.
        let minute_ago = now.checked_sub(Duration::from_secs(60));
        if let Some(cutoff) = minute_ago {
            while self.recent_sends.front().is_some_and(|&ts| ts < cutoff) {
                self.recent_sends.pop_front();
            }
        }

        if self.recent_sends.len() >= self.max_per_minute {
            self.suppressed_count += 1;
            return false;
        }

        let cd_key = (alert.rule_id.clone(), alert.host.clone());
        if alert.cooldown_secs > 0 {
            if let Some(&last_sent) = self.rule_cooldowns.get(&cd_key) {
                if now.duration_since(last_sent) < Duration::from_secs(alert.cooldown_secs) {
                    self.suppressed_count += 1;
                    return false;
                }
            }
        }

        if self.rule_cooldowns.len() >= 1024 {
            self.rule_cooldowns.clear();
        }
        self.rule_cooldowns.insert(cd_key, now);
        self.recent_sends.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use edr_common::MitreInfo;
    use uuid::Uuid;

    fn sample_alert(rule_id: &str, severity: Severity, cooldown_secs: u64) -> Alert {
        Alert {
            alert_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            rule_id: rule_id.to_string(),
            title: "Test Alert".to_string(),
            severity,
            notify: true,
            cooldown_secs,
            mitre: MitreInfo {
                tactic: "Execution".to_string(),
                technique: "T1059".to_string(),
            },
            host: "vds-01".to_string(),
            service_tag: "livekit".to_string(),
            event_ids: vec![Uuid::new_v4()],
            container_id: None,
            pid: Some(100),
            summary: "test".to_string(),
        }
    }

    #[test]
    fn filters_low_severity_and_enforces_cooldown_and_rate_limit() {
        let mut policy = NotificationPolicy::new(Severity::High, 2);
        let t0 = Instant::now();

        // Medium severity ignored
        assert!(!policy.should_send(&sample_alert("EDR-001", Severity::Medium, 60), t0));
        // High severity passes
        assert!(policy.should_send(&sample_alert("EDR-001", Severity::High, 60), t0));
        // Same rule inside cooldown suppressed
        assert!(!policy.should_send(
            &sample_alert("EDR-001", Severity::High, 60),
            t0 + Duration::from_secs(10)
        ));
        // Different rule passes (hits global cap of 2/min)
        assert!(policy.should_send(
            &sample_alert("EDR-002", Severity::Critical, 60),
            t0 + Duration::from_secs(15)
        ));
        // Third rule inside same minute suppressed by global rate cap
        assert!(!policy.should_send(
            &sample_alert("EDR-004", Severity::High, 60),
            t0 + Duration::from_secs(20)
        ));
        assert_eq!(policy.suppressed_count, 2);
    }
}

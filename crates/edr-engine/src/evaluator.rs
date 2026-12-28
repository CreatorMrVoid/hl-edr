use crate::baseline::BaselineMatcher;
use crate::rules::CompiledRule;
use chrono::{DateTime, Duration, Utc};
use edr_common::{Alert, Event};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

const MAX_TRACKED_GROUPS: usize = 4096;

type WindowEntry = (DateTime<Utc>, Uuid);
type WindowMap = HashMap<(String, String), VecDeque<WindowEntry>>;

/// Stateful, memory-bounded detection engine supporting single-event matching,
/// baseline exclusions, sliding-window threshold correlation, and alert cooldowns.
pub struct DetectionEngine {
    rules: Vec<CompiledRule>,
    baseline: BaselineMatcher,
    /// `(rule_id, group_key)` -> recent matching `(timestamp, event_id)`
    windows: WindowMap,
    /// `(rule_id, group_key)` -> last alert emission time (for cooldown deduplication)
    cooldowns: HashMap<(String, String), DateTime<Utc>>,
    /// Disable cooldowns during fixture replay so each distinct test case is measured cleanly.
    enforce_cooldowns: bool,
}

impl DetectionEngine {
    pub fn new(
        rules: Vec<CompiledRule>,
        baseline: BaselineMatcher,
        enforce_cooldowns: bool,
    ) -> Self {
        Self {
            rules,
            baseline,
            windows: HashMap::new(),
            cooldowns: HashMap::new(),
            enforce_cooldowns,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn evaluate(&mut self, event: &Event) -> Vec<Alert> {
        let is_baseline = self.baseline.is_baseline_match(event);
        let mut alerts = Vec::new();

        for compiled in &self.rules {
            if !matches_rule(compiled, event, is_baseline) {
                continue;
            }

            let rule = &compiled.rule;
            let group_key = extract_group_key(
                rule.detection
                    .threshold
                    .as_ref()
                    .map(|t| t.group_by.as_str()),
                event,
            );

            let (triggered, matched_ids) = if let Some(ref th) = rule.detection.threshold {
                let state_key = (rule.id.clone(), group_key.clone());
                if self.windows.len() >= MAX_TRACKED_GROUPS
                    && !self.windows.contains_key(&state_key)
                {
                    prune_windows(&mut self.windows, event.timestamp);
                }

                let window_dur = Duration::seconds(th.window_secs as i64);
                let cutoff = event.timestamp - window_dur;
                let queue = self.windows.entry(state_key).or_default();
                while queue.front().is_some_and(|(ts, _)| *ts < cutoff) {
                    queue.pop_front();
                }
                queue.push_back((event.timestamp, event.event_id));

                if queue.len() >= th.count {
                    let ids: Vec<Uuid> = queue.iter().map(|(_, id)| *id).collect();
                    queue.clear();
                    (true, ids)
                } else {
                    (false, Vec::new())
                }
            } else {
                (true, vec![event.event_id])
            };

            if !triggered {
                continue;
            }

            if self.enforce_cooldowns && rule.cooldown_secs > 0 {
                let cd_key = (rule.id.clone(), group_key.clone());
                if let Some(&last_ts) = self.cooldowns.get(&cd_key) {
                    if event.timestamp - last_ts < Duration::seconds(rule.cooldown_secs as i64) {
                        continue;
                    }
                }
                if self.cooldowns.len() >= MAX_TRACKED_GROUPS {
                    self.cooldowns.clear();
                }
                self.cooldowns.insert(cd_key, event.timestamp);
            }

            alerts.push(Alert {
                alert_id: Uuid::new_v4(),
                timestamp: event.timestamp,
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                notify: rule.notify,
                cooldown_secs: rule.cooldown_secs,
                mitre: rule.mitre.clone(),
                host: event.host.clone(),
                service_tag: event.container.service_tag.clone(),
                event_ids: matched_ids,
                container_id: event.container.container_id.clone(),
                pid: event.process.pid,
                summary: build_alert_summary(event, &group_key, rule.detection.threshold.is_some()),
            });
        }

        alerts
    }
}

fn prune_windows(windows: &mut WindowMap, now: DateTime<Utc>) {
    let fallback_cutoff = now - Duration::seconds(600);
    windows.retain(|_, q| {
        q.back()
            .is_some_and(|(last_ts, _)| *last_ts >= fallback_cutoff)
    });
}

fn matches_rule(compiled: &CompiledRule, event: &Event, is_baseline: bool) -> bool {
    let rule = &compiled.rule;
    if event.event_type != rule.logsource.event_type {
        return false;
    }
    if let Some(expected_source) = rule.logsource.source {
        if event.source != expected_source {
            return false;
        }
    }

    // Check exclusions first.
    if let Some(ref ex) = rule.detection.exclude {
        if ex.baseline_match == Some(true) && is_baseline {
            return false;
        }
        if !ex.process_exe_in.is_empty() {
            if let Some(ref exe) = event.process.exe {
                if ex.process_exe_in.iter().any(|e| e == exe) {
                    return false;
                }
            }
        }
        if !ex.container_service_tag_in.is_empty()
            && ex
                .container_service_tag_in
                .iter()
                .any(|s| s == &event.container.service_tag)
        {
            return false;
        }
    }

    let cond = &rule.detection.condition;

    if let Some(expected_in_container) = cond.container_in_container {
        if event.container.in_container != expected_in_container {
            return false;
        }
    }

    if !cond.container_service_tag_in.is_empty()
        && !cond
            .container_service_tag_in
            .iter()
            .any(|s| s == &event.container.service_tag)
    {
        return false;
    }

    if !cond.process_exe_in.is_empty() {
        let Some(ref exe) = event.process.exe else {
            return false;
        };
        if !cond.process_exe_in.iter().any(|allowed| allowed == exe) {
            return false;
        }
    }

    if let Some(ref re) = compiled.exe_regex {
        let Some(ref exe) = event.process.exe else {
            return false;
        };
        if !re.is_match(exe) {
            return false;
        }
    }

    if let Some(ref re) = compiled.cmdline_regex {
        let Some(ref cmd) = event.process.cmdline else {
            return false;
        };
        if !re.is_match(cmd) {
            return false;
        }
    }

    if let Some(expected_euid) = cond.process_euid {
        if event.process.euid != Some(expected_euid) {
            return false;
        }
    }

    if let Some(forbidden_uid) = cond.process_uid_ne {
        match event.process.uid {
            Some(uid) if uid != forbidden_uid => {}
            _ => return false,
        }
    }

    if !cond.target_path_in.is_empty() || !cond.target_path_prefix_in.is_empty() {
        let Some(ref path) = event.target.path else {
            return false;
        };
        let exact_ok = cond.target_path_in.iter().any(|p| p == path);
        let prefix_ok = cond
            .target_path_prefix_in
            .iter()
            .any(|prefix| path.starts_with(prefix));
        if !exact_ok && !prefix_ok {
            return false;
        }
    }

    if !cond.raw_auth_outcome_in.is_empty() {
        let Some(outcome) = event.raw.get("auth_outcome").and_then(|v| v.as_str()) else {
            return false;
        };
        if !cond.raw_auth_outcome_in.iter().any(|o| o == outcome) {
            return false;
        }
    }

    if !cond.raw_audit_type_in.is_empty() {
        let audit_type = event
            .raw
            .get("audit_type")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let has_lost_delta = event
            .raw
            .get("audit_lost_delta")
            .and_then(|v| v.as_u64())
            .is_some_and(|d| d > 0);
        let has_warnings = event
            .raw
            .get("warnings")
            .and_then(|v| v.as_array())
            .is_some_and(|w| !w.is_empty());

        let matched = cond.raw_audit_type_in.iter().any(|expected| {
            expected == audit_type
                || (expected == "SENSOR_HEALTH_LOST" && (has_lost_delta || has_warnings))
        });
        if !matched {
            return false;
        }
    }

    true
}

fn extract_group_key(group_by: Option<&str>, event: &Event) -> String {
    match group_by {
        Some("target.src_ip") => event
            .target
            .src_ip
            .clone()
            .unwrap_or_else(|| "unknown-ip".to_string()),
        Some("container.container_id") => event
            .container
            .container_id
            .clone()
            .unwrap_or_else(|| event.host.clone()),
        Some("process.exe") => event
            .process
            .exe
            .clone()
            .unwrap_or_else(|| "unknown-exe".to_string()),
        _ => event.host.clone(),
    }
}

fn build_alert_summary(event: &Event, group_key: &str, is_threshold: bool) -> String {
    if is_threshold {
        return format!(
            "Threshold exceeded for {group_key} (event_type={:?}, user={})",
            event.event_type,
            event.target.user.as_deref().unwrap_or("-")
        );
    }
    if let Some(ref path) = event.target.path {
        return format!(
            "Target path '{}' touched by exe='{}' (pid={:?}, euid={:?})",
            path,
            event.process.exe.as_deref().unwrap_or("-"),
            event.process.pid,
            event.process.euid
        );
    }
    if let Some(ref exe) = event.process.exe {
        return format!(
            "Process exe='{}' (pid={:?}, ppid={:?}, uid={:?}, euid={:?})",
            exe, event.process.pid, event.process.ppid, event.process.uid, event.process.euid
        );
    }
    if let Some(audit_type) = event.raw.get("audit_type").and_then(|v| v.as_str()) {
        return format!("Audit tampering/config event detected: {audit_type}");
    }
    format!(
        "Behavioral alert on {:?} from {:?}",
        event.event_type, event.source
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::load_rules_from_dir;
    use edr_common::{ContainerInfo, EventSource, EventType, ProcessInfo, TargetInfo};
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn evaluates_threshold_rule_for_ssh_bruteforce() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("edr-003.yml"),
            r#"
id: EDR-003
title: SSH Brute-Force
status: active
severity: high
notify: true
cooldown_secs: 300
mitre:
  tactic: Credential Access
  technique: T1110
description: Detects SSH brute-force attempts
logsource:
  event_type: auth_event
  source: journald
detection:
  condition:
    raw.auth_outcome_in:
      - auth_failed
      - invalid_user
  threshold:
    group_by: target.src_ip
    count: 3
    window_secs: 60
"#,
        )
        .unwrap();

        let rules = load_rules_from_dir(dir.path()).unwrap();
        let mut engine = DetectionEngine::new(rules, BaselineMatcher::default(), true);
        let base_ts = Utc::now();

        for i in 0..3 {
            let mut ev = Event::new(
                EventSource::Journald,
                EventType::AuthEvent,
                "vds-01",
                ProcessInfo::default(),
                ContainerInfo::host_default(),
                TargetInfo {
                    src_ip: Some("203.0.113.55".to_string()),
                    user: Some("root".to_string()),
                    ..Default::default()
                },
                json!({ "auth_outcome": "auth_failed" }),
            );
            ev.timestamp = base_ts + Duration::seconds(i * 5);
            let alerts = engine.evaluate(&ev);
            if i < 2 {
                assert!(alerts.is_empty());
            } else {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].rule_id, "EDR-003");
                assert_eq!(alerts[0].event_ids.len(), 3);
            }
        }
    }
}

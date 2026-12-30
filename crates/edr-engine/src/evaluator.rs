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
            let group_key = if rule.detection.beacon.is_some() {
                build_beacon_group_key(event)
            } else {
                extract_group_key(
                    rule.detection
                        .threshold
                        .as_ref()
                        .map(|t| t.group_by.as_str()),
                    event,
                )
            };

            let mut beacon_stats: Option<(usize, f64, f64)> = None;
            let (triggered, matched_ids) = if let Some(ref beacon) = rule.detection.beacon {
                let state_key = (rule.id.clone(), group_key.clone());
                if self.windows.len() >= MAX_TRACKED_GROUPS
                    && !self.windows.contains_key(&state_key)
                {
                    prune_windows(&mut self.windows, event.timestamp);
                }

                let cutoff = event.timestamp - Duration::seconds(beacon.window_secs as i64);
                let queue = self.windows.entry(state_key).or_default();
                while queue.front().is_some_and(|(ts, _)| *ts < cutoff) {
                    queue.pop_front();
                }
                queue.push_back((event.timestamp, event.event_id));

                if queue.len() >= beacon.min_connections {
                    if let Some((mean, cv)) = check_beacon_periodicity(
                        queue,
                        beacon.min_interval_secs,
                        beacon.max_jitter_cv,
                    ) {
                        let ids: Vec<Uuid> = queue.iter().map(|(_, id)| *id).collect();
                        beacon_stats = Some((ids.len(), mean, cv));
                        queue.clear();
                        (true, ids)
                    } else {
                        // Keep a bounded sliding tail so ongoing beacons can still converge.
                        while queue.len() > beacon.min_connections * 2 {
                            queue.pop_front();
                        }
                        (false, Vec::new())
                    }
                } else {
                    (false, Vec::new())
                }
            } else if let Some(ref th) = rule.detection.threshold {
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
                summary: build_alert_summary(
                    event,
                    &group_key,
                    rule.detection.threshold.is_some(),
                    beacon_stats,
                ),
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
        if !compiled.exclude_cmdline_regexes.is_empty() {
            if let Some(ref cmd) = event.process.cmdline {
                if compiled
                    .exclude_cmdline_regexes
                    .iter()
                    .any(|re| re.is_match(cmd))
                {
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
        if !ex.target_dst_port_in.is_empty() {
            if let Some(port) = event.target.dst_port {
                if ex.target_dst_port_in.contains(&port) {
                    return false;
                }
            }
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

    if !cond.target_protocol_in.is_empty() {
        let Some(ref proto) = event.target.protocol else {
            return false;
        };
        if !cond
            .target_protocol_in
            .iter()
            .any(|p| p.eq_ignore_ascii_case(proto))
        {
            return false;
        }
    }

    if !cond.target_dst_port_in.is_empty() {
        let Some(port) = event.target.dst_port else {
            return false;
        };
        if !cond.target_dst_port_in.contains(&port) {
            return false;
        }
    }

    if !cond.raw_syscall_in.is_empty() {
        let Some(sc) = event.raw.get("syscall").and_then(|v| v.as_str()) else {
            return false;
        };
        if !cond.raw_syscall_in.iter().any(|s| s == sc) {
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

fn build_beacon_group_key(event: &Event) -> String {
    format!(
        "{}|{}|{}:{}",
        event.container.service_tag,
        event.process.exe.as_deref().unwrap_or("unknown"),
        event.target.dst_ip.as_deref().unwrap_or("unknown"),
        event.target.dst_port.unwrap_or(0)
    )
}

/// Computes consecutive inter-arrival intervals and returns `Some((mean_secs, cv))`
/// when connections exhibit periodic C2-like timing (`mean >= min_interval` and `cv <= max_cv`).
fn check_beacon_periodicity(
    queue: &VecDeque<WindowEntry>,
    min_interval_secs: f64,
    max_jitter_cv: f64,
) -> Option<(f64, f64)> {
    if queue.len() < 3 {
        return None;
    }

    let mut intervals = Vec::with_capacity(queue.len() - 1);
    for pair in queue.iter().collect::<Vec<_>>().windows(2) {
        let dt_ms = (pair[1].0 - pair[0].0).num_milliseconds();
        if dt_ms <= 0 {
            return None;
        }
        intervals.push(dt_ms as f64 / 1000.0);
    }

    let n = intervals.len() as f64;
    let mean = intervals.iter().sum::<f64>() / n;
    if mean < min_interval_secs {
        return None;
    }

    let variance = intervals
        .iter()
        .map(|&x| {
            let diff = x - mean;
            diff * diff
        })
        .sum::<f64>()
        / n;
    let stddev = variance.sqrt();
    let cv = stddev / mean;

    if cv <= max_jitter_cv {
        Some((mean, cv))
    } else {
        None
    }
}

fn build_alert_summary(
    event: &Event,
    group_key: &str,
    is_threshold: bool,
    beacon_stats: Option<(usize, f64, f64)>,
) -> String {
    if let Some((hits, mean, cv)) = beacon_stats {
        return format!(
            "Periodic egress beacon: exe='{}' -> {}:{} ({hits} hits, mean={mean:.1}s, cv={cv:.2}, domain={})",
            event.process.exe.as_deref().unwrap_or("-"),
            event.target.dst_ip.as_deref().unwrap_or("-"),
            event.target.dst_port.unwrap_or(0),
            event.target.dns_domain.as_deref().unwrap_or("-")
        );
    }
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

    #[test]
    fn detects_periodic_beacon_and_ignores_irregular_human_traffic() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("edr-005.yml"),
            r#"
id: EDR-005
title: Egress Beaconing Anomaly
status: active
severity: high
notify: true
cooldown_secs: 600
mitre:
  tactic: Command and Control
  technique: T1071
description: Detects periodic C2-like outbound TCP beacons
logsource:
  event_type: network_connect
detection:
  condition:
    target.protocol_in:
      - tcp
  beacon:
    min_connections: 5
    window_secs: 600
    min_interval_secs: 5.0
    max_jitter_cv: 0.25
"#,
        )
        .unwrap();

        let rules = load_rules_from_dir(dir.path()).unwrap();
        let mut engine = DetectionEngine::new(rules, BaselineMatcher::default(), false);
        let base_ts = Utc::now();

        // 1. Irregular human/API traffic (offsets: 0, 2, 50, 52, 180s -> high CV) => 0 alerts
        for &offset in &[0i64, 2, 50, 52, 180] {
            let mut ev = Event::new(
                EventSource::Ebpf,
                EventType::NetworkConnect,
                "vds-01",
                ProcessInfo {
                    exe: Some("/usr/bin/curl".to_string()),
                    ..Default::default()
                },
                ContainerInfo::host_default(),
                TargetInfo {
                    dst_ip: Some("198.51.100.10".to_string()),
                    dst_port: Some(443),
                    protocol: Some("tcp".to_string()),
                    ..Default::default()
                },
                json!({}),
            );
            ev.timestamp = base_ts + Duration::seconds(offset);
            assert!(engine.evaluate(&ev).is_empty());
        }

        // 2. Periodic C2 beacon (~15s ± 1s: 0, 15, 29, 45, 60s -> CV ~ 0.05) => fires on 5th hit
        let mut fired = 0;
        for &offset in &[0i64, 15, 29, 45, 60] {
            let mut ev = Event::new(
                EventSource::Ebpf,
                EventType::NetworkConnect,
                "vds-01",
                ProcessInfo {
                    exe: Some("/tmp/implant".to_string()),
                    ..Default::default()
                },
                ContainerInfo::host_default(),
                TargetInfo {
                    dst_ip: Some("203.0.113.77".to_string()),
                    dst_port: Some(443),
                    protocol: Some("tcp".to_string()),
                    dns_domain: Some("beacon.example.invalid".to_string()),
                    ..Default::default()
                },
                json!({}),
            );
            ev.timestamp = base_ts + Duration::seconds(offset);
            let alerts = engine.evaluate(&ev);
            fired += alerts.len();
            if let Some(a) = alerts.first() {
                assert_eq!(a.rule_id, "EDR-005");
                assert!(a.summary.contains("Periodic egress beacon"));
            }
        }
        assert_eq!(fired, 1);
    }
}

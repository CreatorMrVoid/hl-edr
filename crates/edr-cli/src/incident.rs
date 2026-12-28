use chrono::{DateTime, Duration, Utc};
use edr_common::{Alert, Event, Severity};
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;

/// Correlated security incident grouping related alerts sharing a container,
/// process ancestry chain (PID/PPID), or host proximity window.
#[derive(Debug, Clone)]
pub struct Incident {
    pub incident_id: String,
    pub host: String,
    pub max_severity: Severity,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub container_ids: BTreeSet<String>,
    pub rule_ids: BTreeSet<String>,
    pub mitre_techniques: BTreeSet<String>,
    pub pids: BTreeSet<u32>,
    pub alerts: Vec<Alert>,
}

/// Correlates alerts into incidents by shared container ID or overlapping PID/PPID ancestry
/// within `window_secs`.
pub fn correlate_alerts(alerts: &[Alert], events: &[Event], window_secs: i64) -> Vec<Incident> {
    let mut sorted = alerts.to_vec();
    sorted.sort_by_key(|a| a.timestamp);

    let pid_lineage = build_pid_parent_map(events);
    let mut incidents: Vec<Incident> = Vec::new();
    let window = Duration::seconds(window_secs.max(60));

    for alert in sorted {
        let alert_ancestry = collect_ancestry(alert.pid, &pid_lineage);

        let matched_idx = incidents.iter().position(|inc| {
            if inc.host != alert.host {
                return false;
            }
            if alert.timestamp - inc.end_time > window {
                return false;
            }
            // Same container ID correlation
            if let Some(ref cid) = alert.container_id {
                if inc.container_ids.contains(cid) {
                    return true;
                }
            }
            // Overlapping process tree (PID/PPID) correlation
            if alert_ancestry.iter().any(|p| inc.pids.contains(p)) {
                return true;
            }
            // Host-level alerts without container ID correlate when on same host within short window
            alert.container_id.is_none()
                && inc.container_ids.is_empty()
                && (alert.timestamp - inc.end_time <= window)
        });

        if let Some(idx) = matched_idx {
            let inc = &mut incidents[idx];
            if alert.severity > inc.max_severity {
                inc.max_severity = alert.severity;
            }
            if alert.timestamp > inc.end_time {
                inc.end_time = alert.timestamp;
            }
            if let Some(ref cid) = alert.container_id {
                inc.container_ids.insert(cid.clone());
            }
            inc.rule_ids.insert(alert.rule_id.clone());
            inc.mitre_techniques.insert(alert.mitre.technique.clone());
            for p in alert_ancestry {
                inc.pids.insert(p);
            }
            inc.alerts.push(alert);
        } else {
            let mut container_ids = BTreeSet::new();
            if let Some(ref cid) = alert.container_id {
                container_ids.insert(cid.clone());
            }
            let mut rule_ids = BTreeSet::new();
            rule_ids.insert(alert.rule_id.clone());
            let mut mitre_techniques = BTreeSet::new();
            mitre_techniques.insert(alert.mitre.technique.clone());
            let mut pids = BTreeSet::new();
            for p in alert_ancestry {
                pids.insert(p);
            }

            let num = incidents.len() + 1;
            incidents.push(Incident {
                incident_id: format!("INC-{num:03}"),
                host: alert.host.clone(),
                max_severity: alert.severity,
                start_time: alert.timestamp,
                end_time: alert.timestamp,
                container_ids,
                rule_ids,
                mitre_techniques,
                pids,
                alerts: vec![alert],
            });
        }
    }

    incidents
}

/// Finds the incident containing `target_alert_id` and returns all relevant events from `events`.
pub fn collect_related_events<'a>(
    incident: &Incident,
    events: &'a [Event],
    pad_secs: i64,
) -> Vec<&'a Event> {
    let direct_ids: HashSet<Uuid> = incident
        .alerts
        .iter()
        .flat_map(|a| a.event_ids.iter().copied())
        .collect();
    let pad = Duration::seconds(pad_secs);
    let win_start = incident.start_time - pad;
    let win_end = incident.end_time + pad;

    let mut matched: Vec<&Event> = events
        .iter()
        .filter(|ev| {
            if direct_ids.contains(&ev.event_id) {
                return true;
            }
            if ev.host != incident.host || ev.timestamp < win_start || ev.timestamp > win_end {
                return false;
            }
            if let Some(ref cid) = ev.container.container_id {
                if incident.container_ids.contains(cid) {
                    return true;
                }
            }
            if let Some(pid) = ev.process.pid {
                if incident.pids.contains(&pid) {
                    return true;
                }
            }
            if let Some(ppid) = ev.process.ppid {
                if incident.pids.contains(&ppid) {
                    return true;
                }
            }
            false
        })
        .collect();

    matched.sort_by_key(|e| e.timestamp);
    matched
}

fn build_pid_parent_map(events: &[Event]) -> std::collections::HashMap<u32, u32> {
    let mut map = std::collections::HashMap::new();
    for ev in events {
        if let (Some(pid), Some(ppid)) = (ev.process.pid, ev.process.ppid) {
            if ppid > 0 && ppid != pid {
                map.insert(pid, ppid);
            }
        }
    }
    map
}

fn collect_ancestry(
    start_pid: Option<u32>,
    parent_map: &std::collections::HashMap<u32, u32>,
) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut cur = start_pid;
    let mut depth = 0;
    while let Some(pid) = cur {
        if pid <= 1 || depth >= 16 || chain.contains(&pid) {
            break;
        }
        chain.push(pid);
        cur = parent_map.get(&pid).copied();
        depth += 1;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use edr_common::MitreInfo;

    fn mk_alert(rule: &str, cid: Option<&str>, pid: Option<u32>, offset_s: i64) -> Alert {
        Alert {
            alert_id: Uuid::new_v4(),
            timestamp: Utc::now() + Duration::seconds(offset_s),
            rule_id: rule.to_string(),
            title: format!("Title {rule}"),
            severity: Severity::High,
            notify: true,
            cooldown_secs: 300,
            mitre: MitreInfo {
                tactic: "Execution".to_string(),
                technique: "T1059".to_string(),
            },
            host: "vds-01".to_string(),
            service_tag: "livekit".to_string(),
            event_ids: vec![Uuid::new_v4()],
            container_id: cid.map(ToString::to_string),
            pid,
            summary: "summary".to_string(),
        }
    }

    #[test]
    fn groups_alerts_in_same_container_into_single_incident() {
        let a1 = mk_alert("EDR-001", Some("a1b2c3d4e5f6"), Some(4120), 0);
        let a2 = mk_alert("EDR-005", Some("a1b2c3d4e5f6"), Some(4125), 60);
        let a3 = mk_alert("EDR-001", Some("ffffffffffff"), Some(9000), 70);

        let incidents = correlate_alerts(&[a1, a2, a3], &[], 600);
        assert_eq!(incidents.len(), 2);
        assert_eq!(incidents[0].alerts.len(), 2);
        assert!(incidents[0].rule_ids.contains("EDR-001"));
        assert!(incidents[0].rule_ids.contains("EDR-005"));
        assert_eq!(incidents[1].alerts.len(), 1);
    }
}

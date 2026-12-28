use crate::incident::{collect_related_events, Incident};
use edr_common::{redact_sensitive, Event};
use std::collections::{BTreeMap, BTreeSet};

/// Renders an analyst-ready Markdown Incident Timeline Report for a correlated incident,
/// including an ASCII process ancestry tree, MITRE ATT&CK summary, chronological log table,
/// and manual Observe-First containment guidance.
pub fn render_incident_markdown(
    incident: &Incident,
    events: &[Event],
    focus_alert_id: Option<&str>,
) -> String {
    let related = collect_related_events(incident, events, 300);
    let mut out = String::new();

    out.push_str(&format!(
        "# Incident Report: {} ({})\n\n",
        incident.incident_id,
        incident.max_severity.as_upper()
    ));

    out.push_str("## 1. Executive Summary\n\n");
    out.push_str(&format!("- **Host:** `{}`\n", incident.host));
    out.push_str(&format!(
        "- **Max Severity:** `{}`\n",
        incident.max_severity.as_upper()
    ));
    out.push_str(&format!(
        "- **Time Window (UTC):** `{}` → `{}`\n",
        incident.start_time.format("%Y-%m-%d %H:%M:%SZ"),
        incident.end_time.format("%Y-%m-%d %H:%M:%SZ")
    ));
    if let Some(aid) = focus_alert_id {
        out.push_str(&format!("- **Requested Alert ID:** `{aid}`\n"));
    }
    let containers = if incident.container_ids.is_empty() {
        "host-only".to_string()
    } else {
        incident
            .container_ids
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    out.push_str(&format!("- **Container Scope:** `{containers}`\n"));
    out.push_str(&format!(
        "- **Triggered Rules:** {}\n",
        incident
            .rule_ids
            .iter()
            .map(|r| format!("`{r}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **MITRE ATT&CK Techniques:** {}\n",
        incident
            .mitre_techniques
            .iter()
            .map(|t| format!("`{t}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str("- **Response Mode:** Observe-First (no automated kill/block executed)\n\n");

    out.push_str("## 2. Correlated Alerts\n\n");
    out.push_str("| Time (UTC) | Severity | Rule | MITRE | Service | Summary |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for alert in &incident.alerts {
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
            alert.timestamp.format("%Y-%m-%d %H:%M:%SZ"),
            alert.severity.as_upper(),
            alert.rule_id,
            alert.mitre.technique,
            alert.service_tag,
            redact_sensitive(&alert.summary).replace('|', "\\|")
        ));
    }
    out.push('\n');

    out.push_str("## 3. Process Ancestry Tree\n\n");
    out.push_str("```text\n");
    out.push_str(&render_process_tree(&related));
    out.push_str("```\n\n");

    out.push_str("## 4. Chronological Telemetry Timeline\n\n");
    if related.is_empty() {
        out.push_str("_No matching raw telemetry events found in the provided events JSONL._\n\n");
    } else {
        out.push_str(
            "| Time (UTC) | Source | Event Type | PID/PPID | Executable | Target | Container |\n",
        );
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for ev in &related {
            let pid_str = format!(
                "{}/{}",
                ev.process
                    .pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ev.process
                    .ppid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            let exe = ev
                .process
                .exe
                .as_deref()
                .map(redact_sensitive)
                .unwrap_or_else(|| "-".to_string());
            let target = describe_target(ev);
            let cid = ev.container.container_id.as_deref().unwrap_or("host");
            out.push_str(&format!(
                "| `{}` | `{:?}` | `{:?}` | `{}` | `{}` | {} | `{}` |\n",
                ev.timestamp.format("%H:%M:%SZ"),
                ev.source,
                ev.event_type,
                pid_str,
                exe.replace('|', "\\|"),
                target.replace('|', "\\|"),
                cid
            ));
        }
        out.push('\n');
    }

    out.push_str("## 5. Recommended Analyst Triage & Containment (Manual)\n\n");
    out.push_str("1. Verify whether activity corresponds to planned maintenance or deployment.\n");
    out.push_str("2. Preserve `/var/log/edr/events.jsonl` and `/var/log/edr/alerts.jsonl` evidence before remediation.\n");
    if !incident.container_ids.is_empty() {
        out.push_str("3. Inspect affected container filesystem diff (`docker diff <container_id>`) and redeploy from an immutable image if unauthorized.\n");
    } else {
        out.push_str("3. Audit SSH `authorized_keys`, `systemd` unit files, `cron`, and `/etc/ld.so.preload` for persistence artifacts.\n");
    }
    out.push_str("4. Rotate exposed credentials/keys and update baseline profiles or rules in Git if false positive.\n");

    out
}

fn describe_target(ev: &Event) -> String {
    if let Some(ref p) = ev.target.path {
        return format!("`{}`", redact_sensitive(p));
    }
    if let Some(ref ip) = ev.target.dst_ip {
        let port = ev.target.dst_port.unwrap_or(0);
        let dom = ev
            .target
            .dns_domain
            .as_deref()
            .map(|d| format!(" ({})", redact_sensitive(d)))
            .unwrap_or_default();
        return format!("`{ip}:{port}`{dom}");
    }
    if let Some(ref src) = ev.target.src_ip {
        let user = ev.target.user.as_deref().unwrap_or("-");
        return format!("src=`{src}` user=`{}`", redact_sensitive(user));
    }
    if let Some(audit_type) = ev.raw.get("audit_type").and_then(|v| v.as_str()) {
        return format!("audit=`{audit_type}`");
    }
    "-".to_string()
}

fn render_process_tree(events: &[&Event]) -> String {
    let mut labels: BTreeMap<u32, String> = BTreeMap::new();
    let mut children: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut all_pids: BTreeSet<u32> = BTreeSet::new();
    let mut has_parent: BTreeSet<u32> = BTreeSet::new();

    for ev in events {
        let Some(pid) = ev.process.pid else {
            continue;
        };
        all_pids.insert(pid);
        let exe = ev.process.exe.as_deref().unwrap_or("unknown");
        let cmd = ev
            .process
            .cmdline
            .as_deref()
            .map(|c| format!(" [{}]", redact_sensitive(c)))
            .unwrap_or_default();
        let uid_str = format!(
            "uid={:?}/euid={:?}",
            ev.process.uid.unwrap_or(0),
            ev.process.euid.unwrap_or(0)
        );
        labels
            .entry(pid)
            .or_insert_with(|| format!("PID {pid} ({uid_str}) {exe}{cmd}"));

        if let Some(ppid) = ev.process.ppid {
            if ppid > 0 && ppid != pid {
                children.entry(ppid).or_default().insert(pid);
                has_parent.insert(pid);
                labels
                    .entry(ppid)
                    .or_insert_with(|| format!("PID {ppid} (parent)"));
            }
        }
    }

    if labels.is_empty() {
        return "(no process telemetry in scope)\n".to_string();
    }

    let roots: Vec<u32> = labels
        .keys()
        .copied()
        .filter(|pid| !has_parent.contains(pid))
        .collect();

    let mut out = String::new();
    let mut visited = BTreeSet::new();
    for root in roots {
        render_node(root, "", true, &labels, &children, &mut visited, &mut out);
    }
    out
}

fn render_node(
    pid: u32,
    prefix: &str,
    is_last: bool,
    labels: &BTreeMap<u32, String>,
    children: &BTreeMap<u32, BTreeSet<u32>>,
    visited: &mut BTreeSet<u32>,
    out: &mut String,
) {
    if !visited.insert(pid) {
        return;
    }
    let connector = if prefix.is_empty() {
        ""
    } else if is_last {
        "└── "
    } else {
        "├── "
    };
    let label = labels.get(&pid).map(String::as_str).unwrap_or("PID");
    out.push_str(&format!("{prefix}{connector}{label}\n"));

    if let Some(kids) = children.get(&pid) {
        let kid_list: Vec<u32> = kids.iter().copied().collect();
        let next_prefix = if prefix.is_empty() {
            "  ".to_string()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}│   ")
        };
        for (i, kid) in kid_list.iter().enumerate() {
            render_node(
                *kid,
                &next_prefix,
                i + 1 == kid_list.len(),
                labels,
                children,
                visited,
                out,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incident::correlate_alerts;
    use chrono::Utc;
    use edr_common::{
        Alert, ContainerInfo, EventSource, EventType, MitreInfo, ProcessInfo, Severity, TargetInfo,
    };
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn renders_markdown_report_with_process_tree() {
        let ev = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-01",
            ProcessInfo {
                pid: Some(4120),
                ppid: Some(1024),
                exe: Some("/bin/sh".to_string()),
                cmdline: Some("/bin/sh -c whoami".to_string()),
                uid: Some(0),
                euid: Some(0),
                start_time: Some(Utc::now()),
            },
            ContainerInfo {
                in_container: true,
                container_id: Some("a1b2c3d4e5f6".to_string()),
                service_tag: "livekit".to_string(),
                ..Default::default()
            },
            TargetInfo::default(),
            json!({}),
        );

        let alert = Alert {
            alert_id: Uuid::new_v4(),
            timestamp: ev.timestamp,
            rule_id: "EDR-001".to_string(),
            title: "Container Shell".to_string(),
            severity: Severity::High,
            notify: true,
            cooldown_secs: 300,
            mitre: MitreInfo {
                tactic: "Execution".to_string(),
                technique: "T1059.004".to_string(),
            },
            host: "vds-01".to_string(),
            service_tag: "livekit".to_string(),
            event_ids: vec![ev.event_id],
            container_id: Some("a1b2c3d4e5f6".to_string()),
            pid: Some(4120),
            summary: "Shell inside livekit container".to_string(),
        };

        let incidents =
            correlate_alerts(std::slice::from_ref(&alert), std::slice::from_ref(&ev), 600);
        let md = render_incident_markdown(&incidents[0], &[ev], Some(&alert.alert_id.to_string()));

        assert!(md.contains("# Incident Report: INC-001 (HIGH)"));
        assert!(md.contains("PID 1024 (parent)"));
        assert!(md.contains("PID 4120"));
        assert!(md.contains("T1059.004"));
        assert!(md.contains("Observe-First"));
    }
}

use edr_common::{DetectionRule, EventType, RuleStatus, Severity};
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct SigmaRule {
    pub title: String,
    pub id: String,
    pub status: &'static str,
    pub description: String,
    pub author: &'static str,
    pub date: &'static str,
    pub tags: Vec<String>,
    pub logsource: SigmaLogSource,
    pub detection: BTreeMap<String, serde_yaml_ng::Value>,
    pub falsepositives: Vec<String>,
    pub level: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SigmaLogSource {
    pub product: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<&'static str>,
}

/// Converts an HL-EDR native YAML rule into a standard Sigma YAML specification.
pub fn convert_to_sigma(rule: &DetectionRule) -> SigmaRule {
    let deterministic_id = Uuid::new_v5(&Uuid::NAMESPACE_DNS, rule.id.as_bytes()).to_string();

    let tactic_tag = format!(
        "attack.{}",
        rule.mitre.tactic.to_ascii_lowercase().replace(' ', "_")
    );
    let technique_tag = format!("attack.{}", rule.mitre.technique.to_ascii_lowercase());

    let logsource = match rule.logsource.event_type {
        EventType::ProcessExec | EventType::PrivEsc | EventType::FilelessExec => SigmaLogSource {
            product: "linux",
            category: Some("process_creation"),
            service: Some("auditd"),
        },
        EventType::FileModify => SigmaLogSource {
            product: "linux",
            category: Some("file_event"),
            service: Some("auditd"),
        },
        EventType::AuthEvent => SigmaLogSource {
            product: "linux",
            category: None,
            service: Some("sshd"),
        },
        EventType::NetworkConnect => SigmaLogSource {
            product: "linux",
            category: Some("network_connection"),
            service: None,
        },
        EventType::HealthAlert => SigmaLogSource {
            product: "linux",
            category: None,
            service: Some("auditd"),
        },
    };

    let mut selection = serde_yaml_ng::Mapping::new();
    let cond = &rule.detection.condition;

    if let Some(in_c) = cond.container_in_container {
        selection.insert(
            serde_yaml_ng::Value::String("container.in_container".to_string()),
            serde_yaml_ng::Value::Bool(in_c),
        );
    }
    if !cond.process_exe_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("Image".to_string()),
            to_yaml_seq(&cond.process_exe_in),
        );
    }
    if let Some(euid) = cond.process_euid {
        selection.insert(
            serde_yaml_ng::Value::String("euid".to_string()),
            serde_yaml_ng::Value::Number(euid.into()),
        );
    }
    if !cond.target_path_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("TargetFilename".to_string()),
            to_yaml_seq(&cond.target_path_in),
        );
    }
    if !cond.target_path_prefix_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("TargetFilename|startswith".to_string()),
            to_yaml_seq(&cond.target_path_prefix_in),
        );
    }
    if !cond.target_protocol_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("Protocol".to_string()),
            to_yaml_seq(&cond.target_protocol_in),
        );
    }
    if !cond.raw_auth_outcome_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("auth.outcome".to_string()),
            to_yaml_seq(&cond.raw_auth_outcome_in),
        );
    }
    if !cond.raw_audit_type_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("type".to_string()),
            to_yaml_seq(&cond.raw_audit_type_in),
        );
    }
    if !cond.raw_syscall_in.is_empty() {
        selection.insert(
            serde_yaml_ng::Value::String("syscall".to_string()),
            to_yaml_seq(&cond.raw_syscall_in),
        );
    }

    let mut detection = BTreeMap::new();
    detection.insert(
        "selection".to_string(),
        serde_yaml_ng::Value::Mapping(selection),
    );

    let mut has_filter = false;
    if let Some(ref ex) = rule.detection.exclude {
        let mut filter = serde_yaml_ng::Mapping::new();
        if !ex.process_exe_in.is_empty() {
            filter.insert(
                serde_yaml_ng::Value::String("Image".to_string()),
                to_yaml_seq(&ex.process_exe_in),
            );
            has_filter = true;
        }
        if !ex.process_cmdline_regex_in.is_empty() {
            filter.insert(
                serde_yaml_ng::Value::String("CommandLine|re".to_string()),
                to_yaml_seq(&ex.process_cmdline_regex_in),
            );
            has_filter = true;
        }
        if !ex.target_dst_port_in.is_empty() {
            let ports: Vec<serde_yaml_ng::Value> = ex
                .target_dst_port_in
                .iter()
                .map(|&p| serde_yaml_ng::Value::Number(p.into()))
                .collect();
            filter.insert(
                serde_yaml_ng::Value::String("DestinationPort".to_string()),
                serde_yaml_ng::Value::Sequence(ports),
            );
            has_filter = true;
        }
        if has_filter {
            detection.insert(
                "filter_exclusions".to_string(),
                serde_yaml_ng::Value::Mapping(filter),
            );
        }
    }

    let condition_expr = if let Some(ref th) = rule.detection.threshold {
        format!(
            "selection | count() by {} >= {} (timeframe: {}s)",
            th.group_by, th.count, th.window_secs
        )
    } else if let Some(ref b) = rule.detection.beacon {
        let base = if has_filter {
            "selection and not filter_exclusions"
        } else {
            "selection"
        };
        format!(
            "{base} | beacon_periodicity(min={}, window={}s, max_cv={:.2})",
            b.min_connections, b.window_secs, b.max_jitter_cv
        )
    } else if has_filter {
        "selection and not filter_exclusions".to_string()
    } else {
        "selection".to_string()
    };

    detection.insert(
        "condition".to_string(),
        serde_yaml_ng::Value::String(condition_expr),
    );

    SigmaRule {
        title: format!("[{}] {}", rule.id, rule.title),
        id: deterministic_id,
        status: match rule.status {
            RuleStatus::Active => "stable",
            RuleStatus::Testing => "test",
            RuleStatus::Disabled => "deprecated",
        },
        description: rule.description.trim().to_string(),
        author: "HL-EDR Detection-as-Code",
        date: "2026-12-28",
        tags: vec![tactic_tag, technique_tag],
        logsource,
        detection,
        falsepositives: if rule.false_positives.is_empty() {
            vec!["Unknown".to_string()]
        } else {
            rule.false_positives.clone()
        },
        level: match rule.severity {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        },
    }
}

fn to_yaml_seq(items: &[String]) -> serde_yaml_ng::Value {
    serde_yaml_ng::Value::Sequence(
        items
            .iter()
            .map(|s| serde_yaml_ng::Value::String(s.clone()))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_edr_rule_to_valid_sigma_yaml() {
        let yaml = r#"
id: EDR-001
title: Container Shell
status: active
severity: high
mitre:
  tactic: Execution
  technique: T1059.004
description: Detects shell inside container
logsource:
  event_type: process_exec
detection:
  condition:
    container.in_container: true
    process.exe_in:
      - /bin/sh
      - /bin/bash
false_positives:
  - Manual maintenance
"#;
        let rule: DetectionRule = serde_yaml_ng::from_str(yaml).unwrap();
        let sigma = convert_to_sigma(&rule);
        let rendered = serde_yaml_ng::to_string(&sigma).unwrap();

        assert!(rendered.contains("product: linux"));
        assert!(rendered.contains("category: process_creation"));
        assert!(rendered.contains("attack.execution"));
        assert!(rendered.contains("attack.t1059.004"));
        assert!(rendered.contains("level: high"));
        assert!(rendered.contains("/bin/sh"));
    }
}

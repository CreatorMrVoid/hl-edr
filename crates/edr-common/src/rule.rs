use crate::alert::{MitreInfo, Severity};
use crate::event::{EventSource, EventType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleStatus {
    Active,
    Testing,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSource {
    pub event_type: EventType,
    #[serde(default)]
    pub source: Option<EventSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConditionSpec {
    #[serde(rename = "container.in_container", default)]
    pub container_in_container: Option<bool>,
    #[serde(rename = "container.service_tag_in", default)]
    pub container_service_tag_in: Vec<String>,
    #[serde(rename = "process.exe_in", default)]
    pub process_exe_in: Vec<String>,
    #[serde(rename = "process.exe_regex", default)]
    pub process_exe_regex: Option<String>,
    #[serde(rename = "process.cmdline_regex", default)]
    pub process_cmdline_regex: Option<String>,
    #[serde(rename = "process.euid", default)]
    pub process_euid: Option<u32>,
    #[serde(rename = "process.uid_ne", default)]
    pub process_uid_ne: Option<u32>,
    #[serde(rename = "target.path_in", default)]
    pub target_path_in: Vec<String>,
    #[serde(rename = "target.path_prefix_in", default)]
    pub target_path_prefix_in: Vec<String>,
    #[serde(rename = "target.protocol_in", default)]
    pub target_protocol_in: Vec<String>,
    #[serde(rename = "target.dst_port_in", default)]
    pub target_dst_port_in: Vec<u16>,
    #[serde(rename = "raw.auth_outcome_in", default)]
    pub raw_auth_outcome_in: Vec<String>,
    #[serde(rename = "raw.audit_type_in", default)]
    pub raw_audit_type_in: Vec<String>,
    #[serde(rename = "raw.syscall_in", default)]
    pub raw_syscall_in: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExcludeSpec {
    #[serde(default)]
    pub baseline_match: Option<bool>,
    #[serde(rename = "process.exe_in", default)]
    pub process_exe_in: Vec<String>,
    #[serde(rename = "process.cmdline_regex_in", default)]
    pub process_cmdline_regex_in: Vec<String>,
    #[serde(rename = "container.service_tag_in", default)]
    pub container_service_tag_in: Vec<String>,
    #[serde(rename = "target.dst_port_in", default)]
    pub target_dst_port_in: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeaconSpec {
    /// Minimum outbound connection samples required before computing periodicity.
    pub min_connections: usize,
    /// Sliding observation window in seconds.
    pub window_secs: u64,
    /// Minimum average interval between connections in seconds (ignores sub-second bursts).
    pub min_interval_secs: f64,
    /// Maximum allowed Coefficient of Variation (stddev / mean) to classify as periodic beacon.
    pub max_jitter_cv: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdSpec {
    /// Group key for time-window aggregation: `"target.src_ip"`, `"host"`, `"container.container_id"`.
    pub group_by: String,
    /// Minimum matching events within `window_secs` before emitting an alert.
    pub count: usize,
    /// Sliding time window in seconds.
    pub window_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionSpec {
    pub condition: ConditionSpec,
    #[serde(default)]
    pub exclude: Option<ExcludeSpec>,
    #[serde(default)]
    pub threshold: Option<ThresholdSpec>,
    #[serde(default)]
    pub beacon: Option<BeaconSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    pub status: RuleStatus,
    pub severity: Severity,
    #[serde(default = "default_notify")]
    pub notify: bool,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
    pub mitre: MitreInfo,
    pub description: String,
    pub logsource: LogSource,
    pub detection: DetectionSpec,
    #[serde(default)]
    pub false_positives: Vec<String>,
}

fn default_notify() -> bool {
    true
}

fn default_cooldown() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ServiceBaseline {
    #[serde(default)]
    pub expected_executables: Vec<String>,
    #[serde(default)]
    pub expected_shell_allowed: bool,
    #[serde(default)]
    pub allowed_cron_users: Vec<String>,
    #[serde(default)]
    pub allowed_priv_esc_exes: Vec<String>,
    #[serde(default)]
    pub allowed_egress_ports: Vec<u16>,
    #[serde(default)]
    pub allowed_egress_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BaselineProfile {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub services: HashMap<String, ServiceBaseline>,
}

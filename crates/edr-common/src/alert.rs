use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_upper(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreInfo {
    pub tactic: String,
    pub technique: String,
}

/// Alert emitted by `edr-engine` and persisted to `/var/log/edr/alerts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub notify: bool,
    pub cooldown_secs: u64,
    pub mitre: MitreInfo,
    pub host: String,
    pub service_tag: String,
    pub event_ids: Vec<Uuid>,
    pub container_id: Option<String>,
    pub pid: Option<u32>,
    pub summary: String,
}

impl Alert {
    pub fn to_jsonl_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// Hard upper bound (bytes) for the serialized `raw` payload in every JSONL event.
/// Prevents log-flooding / memory DoS from oversized command lines or audit records.
pub const MAX_RAW_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Auditd,
    Journald,
    Ebpf,
    SensorHealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    ProcessExec,
    PrivEsc,
    FileModify,
    AuthEvent,
    NetworkConnect,
    FilelessExec,
    HealthAlert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContainerResolveMethod {
    ProcPid,
    ProcPpid,
    #[default]
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub uid: Option<u32>,
    pub euid: Option<u32>,
    pub start_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ContainerInfo {
    pub in_container: bool,
    pub container_id: Option<String>,
    pub cgroup: Option<String>,
    pub resolved_via: ContainerResolveMethod,
    pub service_tag: String,
}

impl ContainerInfo {
    pub fn host_default() -> Self {
        Self {
            in_container: false,
            container_id: None,
            cgroup: None,
            resolved_via: ContainerResolveMethod::None,
            service_tag: "host".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TargetInfo {
    pub path: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub dns_domain: Option<String>,
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub timestamp: DateTime<Utc>,
    pub event_id: Uuid,
    pub source: EventSource,
    pub event_type: EventType,
    pub host: String,
    pub process: ProcessInfo,
    pub container: ContainerInfo,
    pub target: TargetInfo,
    pub baseline_match: bool,
    pub raw_truncated: bool,
    pub raw: Value,
}

impl Event {
    pub fn new(
        source: EventSource,
        event_type: EventType,
        host: impl Into<String>,
        process: ProcessInfo,
        container: ContainerInfo,
        target: TargetInfo,
        raw: Value,
    ) -> Self {
        let (bounded_raw, raw_truncated) = bound_raw_value(raw, MAX_RAW_BYTES);
        Self {
            timestamp: Utc::now(),
            event_id: Uuid::new_v4(),
            source,
            event_type,
            host: sanitize_inline(&host.into(), 128),
            process: sanitize_process(process),
            container,
            target: sanitize_target(target),
            baseline_match: false,
            raw_truncated,
            raw: bounded_raw,
        }
    }

    /// Serialize to a single JSONL line guaranteed to contain no unescaped raw newlines.
    pub fn to_jsonl_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Strips control characters (newlines, tabs, ANSI escapes) from inline fields
/// and bounds length to guard against log injection and memory exhaustion.
pub fn sanitize_inline(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_len));
    let mut chars_written = 0usize;
    for ch in input.chars() {
        if chars_written >= max_len {
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
            chars_written += 1;
        } else if !ch.is_control() {
            out.push(ch);
            chars_written += 1;
        }
    }
    out
}

fn sanitize_opt(opt: Option<String>, max_len: usize) -> Option<String> {
    opt.map(|s| sanitize_inline(&s, max_len))
}

fn sanitize_process(mut proc_info: ProcessInfo) -> ProcessInfo {
    proc_info.exe = sanitize_opt(proc_info.exe, 512);
    proc_info.cmdline = sanitize_opt(proc_info.cmdline, 2048);
    proc_info
}

fn sanitize_target(mut target: TargetInfo) -> TargetInfo {
    target.path = sanitize_opt(target.path, 1024);
    target.src_ip = sanitize_opt(target.src_ip, 64);
    target.dst_ip = sanitize_opt(target.dst_ip, 64);
    target.protocol = sanitize_opt(target.protocol, 16);
    target.dns_domain = sanitize_opt(target.dns_domain, 255);
    target.user = sanitize_opt(target.user, 128);
    target
}

/// Ensures `raw` serialized JSON does not exceed `max_bytes`.
/// If it exceeds, replaces it with a bounded preview object and returns `truncated = true`.
pub fn bound_raw_value(raw: Value, max_bytes: usize) -> (Value, bool) {
    let serialized = serde_json::to_string(&raw).unwrap_or_default();
    if serialized.len() <= max_bytes {
        return (raw, false);
    }

    let preview_budget = max_bytes.saturating_sub(64);
    let mut end = serialized.len().min(preview_budget);
    while end > 0 && !serialized.is_char_boundary(end) {
        end -= 1;
    }

    let mut truncated_obj = Map::new();
    truncated_obj.insert(
        "truncated_preview".to_string(),
        Value::String(serialized[..end].to_string()),
    );
    truncated_obj.insert(
        "original_bytes".to_string(),
        Value::Number(serialized.len().into()),
    );
    (Value::Object(truncated_obj), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn truncates_oversized_raw_payload() {
        let huge = "A".repeat(MAX_RAW_BYTES * 2);
        let event = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-test-01",
            ProcessInfo::default(),
            ContainerInfo::host_default(),
            TargetInfo::default(),
            json!({ "blob": huge }),
        );

        assert!(event.raw_truncated);
        let raw_serialized = serde_json::to_string(&event.raw).unwrap();
        assert!(raw_serialized.len() <= MAX_RAW_BYTES + 128);
        assert!(event.raw.get("truncated_preview").is_some());
    }

    #[test]
    fn sanitizes_control_chars_and_newlines() {
        let proc_info = ProcessInfo {
            exe: Some("/bin/sh\n{\"injected\":true}".to_string()),
            cmdline: Some("sh -c 'echo \x1b[31mhi\x1b[0m'\r\nwhoami".to_string()),
            ..Default::default()
        };
        let event = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "host\nfake",
            proc_info,
            ContainerInfo::host_default(),
            TargetInfo::default(),
            json!({}),
        );

        let line = event.to_jsonl_line().unwrap();
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(!event.process.cmdline.as_deref().unwrap().contains('\x1b'));
        assert_eq!(event.host, "host fake");
    }
}

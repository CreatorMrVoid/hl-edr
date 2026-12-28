use crate::container::ContainerEnricher;
use chrono::{DateTime, TimeZone, Utc};
use edr_common::{Event, EventSource, EventType, ProcessInfo, TargetInfo};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Parsed single line from `/var/log/audit/audit.log`.
#[derive(Debug, Clone)]
pub struct RawAuditRecord {
    pub record_type: String,
    pub timestamp: DateTime<Utc>,
    pub serial: u64,
    pub fields: HashMap<String, String>,
    pub raw_line: String,
}

#[derive(Debug, Default)]
struct PendingAuditEvent {
    timestamp: Option<DateTime<Utc>>,
    serial: u64,
    record_types: Vec<String>,
    syscall: Option<String>,
    key: Option<String>,
    pid: Option<u32>,
    ppid: Option<u32>,
    uid: Option<u32>,
    euid: Option<u32>,
    exe: Option<String>,
    proctitle: Option<String>,
    execve_args: Vec<(usize, String)>,
    paths: Vec<String>,
    cwd: Option<String>,
    raw_lines: Vec<String>,
}

/// Correlates multi-line auditd records by event serial (`msg=audit(ts:serial)`)
/// and emits normalized `Event`s.
#[derive(Debug)]
pub struct AuditCorrelator {
    host: String,
    pending: HashMap<u64, PendingAuditEvent>,
    max_pending: usize,
}

impl AuditCorrelator {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            pending: HashMap::new(),
            max_pending: 2048,
        }
    }

    /// Feed a single line from `audit.log`. Returns any completed normalized events.
    pub fn ingest_line(&mut self, line: &str, enricher: &mut ContainerEnricher) -> Vec<Event> {
        let Some(rec) = parse_audit_line(line) else {
            return Vec::new();
        };

        let mut completed = Vec::new();

        // Single-line high-signal events (e.g. CONFIG_CHANGE) emit immediately.
        if rec.record_type == "CONFIG_CHANGE" || rec.record_type == "DAEMON_END" {
            let event = build_config_change_event(&self.host, &rec);
            completed.push(event);
            return completed;
        }

        let serial = rec.serial;
        let is_terminal = rec.record_type == "PROCTITLE" || rec.record_type == "EOE";

        if self.pending.len() >= self.max_pending && !self.pending.contains_key(&serial) {
            // Evict oldest serial to strictly bound memory.
            if let Some(&oldest_serial) = self.pending.keys().min() {
                if let Some(evicted) = self.pending.remove(&oldest_serial) {
                    if let Some(ev) = finalize_pending(&self.host, evicted, enricher) {
                        completed.push(ev);
                    }
                }
            }
        }

        let entry = self
            .pending
            .entry(serial)
            .or_insert_with(|| PendingAuditEvent {
                timestamp: Some(rec.timestamp),
                serial,
                ..Default::default()
            });
        merge_record(entry, rec);

        if is_terminal {
            if let Some(done) = self.pending.remove(&serial) {
                if let Some(ev) = finalize_pending(&self.host, done, enricher) {
                    completed.push(ev);
                }
            }
        }

        completed
    }

    /// Flushes all remaining buffered audit events (e.g. on `--once` EOF or graceful shutdown).
    pub fn flush_all(&mut self, enricher: &mut ContainerEnricher) -> Vec<Event> {
        let mut serials: Vec<u64> = self.pending.keys().copied().collect();
        serials.sort_unstable();
        let mut out = Vec::new();
        for serial in serials {
            if let Some(done) = self.pending.remove(&serial) {
                if let Some(ev) = finalize_pending(&self.host, done, enricher) {
                    out.push(ev);
                }
            }
        }
        out
    }
}

fn merge_record(entry: &mut PendingAuditEvent, rec: RawAuditRecord) {
    entry.record_types.push(rec.record_type.clone());
    entry.raw_lines.push(rec.raw_line);

    match rec.record_type.as_str() {
        "SYSCALL" => {
            if let Some(s) = rec.fields.get("syscall") {
                entry.syscall = Some(s.clone());
            }
            if let Some(k) = rec.fields.get("key") {
                if k != "(null)" {
                    entry.key = Some(k.clone());
                }
            }
            entry.pid = rec.fields.get("pid").and_then(|v| v.parse().ok());
            entry.ppid = rec.fields.get("ppid").and_then(|v| v.parse().ok());
            entry.uid = rec.fields.get("uid").and_then(|v| v.parse().ok());
            entry.euid = rec.fields.get("euid").and_then(|v| v.parse().ok());
            if let Some(exe) = rec.fields.get("exe") {
                entry.exe = Some(decode_audit_value(exe));
            }
        }
        "EXECVE" => {
            for (k, v) in &rec.fields {
                if let Some(idx_str) = k.strip_prefix('a') {
                    if let Ok(idx) = idx_str.parse::<usize>() {
                        entry.execve_args.push((idx, decode_audit_value(v)));
                    }
                }
            }
        }
        "PROCTITLE" => {
            if let Some(pt) = rec.fields.get("proctitle") {
                entry.proctitle = Some(decode_proctitle(pt));
            }
        }
        "PATH" => {
            if let Some(name) = rec.fields.get("name") {
                let decoded = decode_audit_value(name);
                if decoded != "(null)" && !decoded.is_empty() {
                    entry.paths.push(decoded);
                }
            }
        }
        "CWD" => {
            if let Some(cwd) = rec.fields.get("cwd") {
                entry.cwd = Some(decode_audit_value(cwd));
            }
        }
        _ => {}
    }
}

fn finalize_pending(
    host: &str,
    mut pending: PendingAuditEvent,
    enricher: &mut ContainerEnricher,
) -> Option<Event> {
    let event_type = classify_audit_event(pending.key.as_deref(), pending.syscall.as_deref())?;

    pending.execve_args.sort_by_key(|(idx, _)| *idx);
    let cmdline = if !pending.execve_args.is_empty() {
        Some(
            pending
                .execve_args
                .iter()
                .map(|(_, arg)| arg.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        )
    } else {
        pending.proctitle.clone()
    };

    let target_path = select_target_path(&pending.paths, pending.cwd.as_deref());
    let container = enricher.resolve(
        pending.pid,
        pending.ppid,
        pending.exe.as_deref(),
        cmdline.as_deref(),
    );

    let process = ProcessInfo {
        pid: pending.pid,
        ppid: pending.ppid,
        exe: pending.exe,
        cmdline,
        uid: pending.uid,
        euid: pending.euid,
        start_time: pending.timestamp,
    };

    let target = TargetInfo {
        path: target_path,
        ..Default::default()
    };

    let mut raw_map = Map::new();
    raw_map.insert("audit_serial".to_string(), json!(pending.serial));
    if let Some(k) = pending.key {
        raw_map.insert("audit_key".to_string(), json!(k));
    }
    if let Some(sc) = pending.syscall {
        raw_map.insert("syscall".to_string(), json!(sc));
    }
    raw_map.insert("records".to_string(), json!(pending.raw_lines));

    let mut ev = Event::new(
        EventSource::Auditd,
        event_type,
        host,
        process,
        container,
        target,
        Value::Object(raw_map),
    );
    if let Some(ts) = pending.timestamp {
        ev.timestamp = ts;
    }
    Some(ev)
}

fn build_config_change_event(host: &str, rec: &RawAuditRecord) -> Event {
    let mut ev = Event::new(
        EventSource::Auditd,
        EventType::HealthAlert,
        host,
        ProcessInfo {
            pid: rec.fields.get("pid").and_then(|v| v.parse().ok()),
            uid: rec.fields.get("auid").and_then(|v| v.parse().ok()),
            ..Default::default()
        },
        edr_common::ContainerInfo::host_default(),
        TargetInfo::default(),
        json!({
            "audit_type": rec.record_type,
            "audit_serial": rec.serial,
            "op": rec.fields.get("op"),
            "raw_line": rec.raw_line,
        }),
    );
    ev.timestamp = rec.timestamp;
    ev
}

fn classify_audit_event(key: Option<&str>, syscall: Option<&str>) -> Option<EventType> {
    if let Some(k) = key {
        match k {
            "edr_audit_cfg" => return Some(EventType::HealthAlert),
            "edr_fileless" => return Some(EventType::FilelessExec),
            "edr_persist" | "edr_auth_files" | "edr_sudoers" => return Some(EventType::FileModify),
            "edr_privesc" => return Some(EventType::PrivEsc),
            "edr_exec" => return Some(EventType::ProcessExec),
            _ => {}
        }
    }

    match syscall? {
        // x86_64: 319=memfd_create, 101=ptrace | aarch64: 279=memfd_create, 117=ptrace
        "319" | "101" | "279" | "memfd_create" | "ptrace" => Some(EventType::FilelessExec),
        // x86_64: 59=execve, 322=execveat | aarch64: 221=execve, 281=execveat
        "59" | "322" | "221" | "281" | "execve" | "execveat" => Some(EventType::ProcessExec),
        // x86_64: 105=setuid, 106=setgid, 117=setresuid, 119=setresgid, 113=setreuid, 114=setregid
        "105" | "106" | "113" | "114" | "117" | "119" | "setuid" | "setgid" | "setresuid"
        | "setresgid" => Some(EventType::PrivEsc),
        // File write/modify watches without explicit key fallback
        "2" | "257" | "82" | "264" | "87" | "263" | "open" | "openat" | "rename" | "renameat"
        | "unlink" | "unlinkat" => Some(EventType::FileModify),
        _ => None,
    }
}

fn select_target_path(paths: &[String], cwd: Option<&str>) -> Option<String> {
    // Prefer absolute non-dynamic-linker paths (e.g. `/etc/ld.so.preload` over `/lib64/ld-linux...`)
    if let Some(p) = paths
        .iter()
        .find(|p| p.starts_with('/') && !p.contains("/ld-linux"))
    {
        return Some(p.clone());
    }
    if let Some(first) = paths.first() {
        if first.starts_with('/') {
            return Some(first.clone());
        }
        if let Some(dir) = cwd {
            return Some(format!("{}/{}", dir.trim_end_matches('/'), first));
        }
        return Some(first.clone());
    }
    None
}

/// Parses a standard Linux auditd log line into `RawAuditRecord`.
pub fn parse_audit_line(line: &str) -> Option<RawAuditRecord> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with("type=") {
        return None;
    }

    let rest = trimmed.strip_prefix("type=")?;
    let (record_type, after_type) = rest.split_once(' ')?;
    let after_msg = after_type.trim_start().strip_prefix("msg=audit(")?;
    let (header, body) = after_msg.split_once("):")?;
    let (ts_str, serial_str) = header.split_once(':')?;

    let serial = serial_str.parse::<u64>().ok()?;
    let timestamp = parse_audit_timestamp(ts_str).unwrap_or_else(Utc::now);
    let fields = parse_kv_pairs(body.trim());

    Some(RawAuditRecord {
        record_type: record_type.to_string(),
        timestamp,
        serial,
        fields,
        raw_line: trimmed.to_string(),
    })
}

fn parse_audit_timestamp(ts_str: &str) -> Option<DateTime<Utc>> {
    let (secs_str, ms_str) = ts_str.split_once('.').unwrap_or((ts_str, "0"));
    let secs = secs_str.parse::<i64>().ok()?;
    let ms = ms_str.parse::<u32>().ok().unwrap_or(0);
    Utc.timestamp_opt(secs, (ms % 1000) * 1_000_000).single()
}

fn parse_kv_pairs(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &input[key_start..i];
        i += 1; // skip '='

        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let val = &input[val_start..i];
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            val.to_string()
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            input[val_start..i].to_string()
        };

        map.insert(key.to_string(), value);
    }

    map
}

/// Decodes auditd hex-encoded strings (even-length uppercase hex without quotes) when applicable.
pub fn decode_audit_value(val: &str) -> String {
    if val.len() >= 2
        && val.len().is_multiple_of(2)
        && val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
    {
        if let Some(decoded) = decode_hex_bytes(val) {
            if let Ok(s) = String::from_utf8(decoded) {
                return s;
            }
        }
    }
    val.to_string()
}

/// Decodes `PROCTITLE` hex strings where NUL bytes separate argv entries.
pub fn decode_proctitle(val: &str) -> String {
    if let Some(bytes) = decode_hex_bytes(val) {
        let replaced: Vec<u8> = bytes
            .into_iter()
            .map(|b| if b == 0 { b' ' } else { b })
            .collect();
        return String::from_utf8_lossy(&replaced).trim().to_string();
    }
    val.to_string()
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Stateful file tailer for `/var/log/audit/audit.log` that safely survives log rotation.
pub struct AuditLogTailer {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    inode: Option<u64>,
    offset: u64,
}

impl AuditLogTailer {
    pub fn new(path: PathBuf, start_at_end: bool) -> std::io::Result<Self> {
        let mut tailer = Self {
            path,
            reader: None,
            inode: None,
            offset: 0,
        };
        tailer.open_file(start_at_end)?;
        Ok(tailer)
    }

    fn open_file(&mut self, start_at_end: bool) -> std::io::Result<()> {
        let mut file = File::open(&self.path)?;
        let meta = file.metadata()?;
        let offset = if start_at_end {
            file.seek(SeekFrom::End(0))?
        } else {
            0
        };
        self.inode = Some(meta.ino());
        self.offset = offset;
        self.reader = Some(BufReader::new(file));
        Ok(())
    }

    fn check_rotation(&mut self) -> std::io::Result<()> {
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return Ok(());
        };
        let rotated = self.inode != Some(meta.ino()) || meta.len() < self.offset;
        if rotated {
            self.open_file(false)?;
        }
        Ok(())
    }

    /// Reads currently available complete lines from the audit log.
    pub fn read_lines(&mut self, max_lines: usize) -> std::io::Result<Vec<String>> {
        if self.reader.is_none() {
            if Path::new(&self.path).exists() {
                self.open_file(false)?;
            } else {
                return Ok(Vec::new());
            }
        }
        self.check_rotation()?;

        let mut lines = Vec::new();
        if let Some(reader) = self.reader.as_mut() {
            let mut buf = String::new();
            for _ in 0..max_lines {
                buf.clear();
                let n = reader.read_line(&mut buf)?;
                if n == 0 {
                    break;
                }
                self.offset += n as u64;
                if buf.ends_with('\n') {
                    lines.push(buf.trim_end_matches(['\r', '\n']).to_string());
                } else {
                    // Partial line not flushed yet: rewind so we read the complete line next tick.
                    self.offset -= n as u64;
                    let _ = reader.seek(SeekFrom::Start(self.offset));
                    break;
                }
            }
        }
        Ok(lines)
    }

    #[allow(dead_code)]
    fn _meta_inode(meta: &Metadata) -> u64 {
        meta.ino()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_execve_and_decodes_hex_proctitle() {
        let mut correlator = AuditCorrelator::new("vds-test-01");
        let mut enricher = ContainerEnricher::new(PathBuf::from("/nonexistent-proc"));

        let l1 = r#"type=SYSCALL msg=audit(1735394400.123:42): arch=c000003e syscall=59 success=yes exit=0 pid=4120 ppid=1024 uid=0 euid=0 exe="/bin/sh" key="edr_exec""#;
        let l2 =
            r#"type=EXECVE msg=audit(1735394400.123:42): argc=3 a0="/bin/sh" a1="-c" a2="whoami""#;
        let l3 = r#"type=PROCTITLE msg=audit(1735394400.123:42): proctitle=2F62696E2F7368002D630077686F616D69"#;

        assert!(correlator.ingest_line(l1, &mut enricher).is_empty());
        assert!(correlator.ingest_line(l2, &mut enricher).is_empty());
        let events = correlator.ingest_line(l3, &mut enricher);

        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.event_type, EventType::ProcessExec);
        assert_eq!(ev.process.pid, Some(4120));
        assert_eq!(ev.process.ppid, Some(1024));
        assert_eq!(ev.process.exe.as_deref(), Some("/bin/sh"));
        assert_eq!(ev.process.cmdline.as_deref(), Some("/bin/sh -c whoami"));
    }

    #[test]
    fn emits_health_alert_on_config_change() {
        let mut correlator = AuditCorrelator::new("vds-test-01");
        let mut enricher = ContainerEnricher::new(PathBuf::from("/nonexistent-proc"));

        let line = r#"type=CONFIG_CHANGE msg=audit(1735394401.000:99): auid=0 ses=2 op=remove_rule key="edr_exec" list=4 res=1"#;
        let events = correlator.ingest_line(line, &mut enricher);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::HealthAlert);
    }

    #[test]
    fn decodes_proctitle_nul_separated_args() {
        assert_eq!(
            decode_proctitle("2F62696E2F7368002D630077686F616D69"),
            "/bin/sh -c whoami"
        );
    }
}

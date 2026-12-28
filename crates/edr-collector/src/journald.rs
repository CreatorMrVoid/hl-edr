use chrono::{DateTime, TimeZone, Utc};
use edr_common::{ContainerInfo, Event, EventSource, EventType, ProcessInfo, TargetInfo};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;

/// Parses a single JSON line from `journalctl -o json` for SSH / auth telemetry.
pub fn parse_journald_json_line(host: &str, line: &str) -> Option<Event> {
    let val: Value = serde_json::from_str(line).ok()?;
    let message = val.get("MESSAGE")?.as_str()?;

    let outcome = classify_ssh_message(message)?;
    let (user, src_ip, dst_port) = extract_ssh_details(message);

    let pid = val
        .get("_PID")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u32>().ok());
    let uid = val
        .get("_UID")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u32>().ok());
    let exe = val
        .get("_EXE")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let cmdline = val
        .get("_CMDLINE")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let unit = val
        .get("_SYSTEMD_UNIT")
        .and_then(|v| v.as_str())
        .unwrap_or("sshd");

    let timestamp = val
        .get("__REALTIME_TIMESTAMP")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(micros_to_datetime)
        .unwrap_or_else(Utc::now);

    let mut ev = Event::new(
        EventSource::Journald,
        EventType::AuthEvent,
        host,
        ProcessInfo {
            pid,
            ppid: None,
            exe,
            cmdline,
            uid,
            euid: uid,
            start_time: Some(timestamp),
        },
        ContainerInfo {
            in_container: false,
            container_id: None,
            cgroup: None,
            resolved_via: edr_common::ContainerResolveMethod::None,
            service_tag: unit.to_string(),
        },
        TargetInfo {
            path: None,
            src_ip,
            dst_ip: None,
            dst_port,
            user,
            ..Default::default()
        },
        json!({
            "auth_outcome": outcome,
            "systemd_unit": unit,
            "message": message,
        }),
    );
    ev.timestamp = timestamp;
    Some(ev)
}

fn micros_to_datetime(micros: i64) -> Option<DateTime<Utc>> {
    let secs = micros.div_euclid(1_000_000);
    let nanos = (micros.rem_euclid(1_000_000) as u32) * 1000;
    Utc.timestamp_opt(secs, nanos).single()
}

fn classify_ssh_message(msg: &str) -> Option<&'static str> {
    if msg.contains("Failed password") || msg.contains("Failed publickey") {
        Some("auth_failed")
    } else if msg.contains("Invalid user") {
        Some("invalid_user")
    } else if msg.contains("Accepted publickey") || msg.contains("Accepted password") {
        Some("auth_success")
    } else if msg.contains("session opened for user") {
        Some("session_opened")
    } else if msg.contains("Maximum authentication attempts exceeded") {
        Some("auth_max_attempts")
    } else {
        None
    }
}

/// Extracts `(user, src_ip, dst_port)` from standard OpenSSH log formats without regex bloat.
fn extract_ssh_details(msg: &str) -> (Option<String>, Option<String>, Option<u16>) {
    let tokens: Vec<&str> = msg.split_whitespace().collect();
    let mut user = None;
    let mut src_ip = None;
    let mut port = None;

    for (i, &tok) in tokens.iter().enumerate() {
        if tok == "for" && user.is_none() {
            if tokens.get(i + 1) == Some(&"invalid") && tokens.get(i + 2) == Some(&"user") {
                user = tokens.get(i + 3).map(|s| (*s).to_string());
            } else if tokens.get(i + 1) == Some(&"user") {
                user = tokens
                    .get(i + 2)
                    .map(|s| s.split('(').next().unwrap_or(s).to_string());
            } else {
                user = tokens.get(i + 1).map(|s| (*s).to_string());
            }
        } else if tok == "Invalid" && tokens.get(i + 1) == Some(&"user") && user.is_none() {
            user = tokens.get(i + 2).map(|s| (*s).to_string());
        } else if tok == "from" && src_ip.is_none() {
            src_ip = tokens.get(i + 1).map(|s| (*s).to_string());
        } else if tok == "port" && port.is_none() {
            port = tokens.get(i + 1).and_then(|s| s.parse::<u16>().ok());
        }
    }

    (user, src_ip, port)
}

/// Spawns a lightweight background `journalctl -f -o json` reader sending parsed events
/// over a bounded channel so memory usage remains capped under SSH brute-force storms.
pub struct JournaldStream {
    pub rx: Receiver<Event>,
    child: Option<Child>,
}

impl JournaldStream {
    pub fn spawn(host: String, shutdown: Arc<AtomicBool>) -> std::io::Result<Self> {
        let mut child = Command::new("journalctl")
            .args([
                "-u",
                "ssh",
                "-u",
                "sshd",
                "-t",
                "sshd",
                "-o",
                "json",
                "-f",
                "-n",
                "0",
                "--no-pager",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("failed to capture journalctl stdout"))?;

        let (tx, rx) = mpsc::sync_channel::<Event>(512);

        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line_res in reader.lines() {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(line) = line_res else {
                    break;
                };
                if let Some(ev) = parse_journald_json_line(&host, &line) {
                    // Drop silently if channel is full to protect collector memory.
                    let _ = tx.try_send(ev);
                }
            }
        });

        Ok(Self {
            rx,
            child: Some(child),
        })
    }
}

impl Drop for JournaldStream {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_failed_and_accepted_ssh_journal_events() {
        let failed = r#"{"__REALTIME_TIMESTAMP":"1735394400123000","_PID":"2201","_UID":"0","_EXE":"/usr/sbin/sshd","_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Failed password for invalid user admin from 203.0.113.42 port 51234 ssh2"}"#;
        let ev = parse_journald_json_line("vds-test-01", failed).unwrap();
        assert_eq!(ev.source, EventSource::Journald);
        assert_eq!(ev.event_type, EventType::AuthEvent);
        assert_eq!(ev.target.user.as_deref(), Some("admin"));
        assert_eq!(ev.target.src_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(ev.target.dst_port, Some(51234));
        assert_eq!(ev.raw["auth_outcome"], "auth_failed");

        let accepted = r#"{"__REALTIME_TIMESTAMP":"1735394410000000","_PID":"2205","_UID":"0","_EXE":"/usr/sbin/sshd","_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Accepted publickey for deploy from 198.51.100.7 port 44312 ssh2: ED25519 SHA256:xxxx"}"#;
        let ev2 = parse_journald_json_line("vds-test-01", accepted).unwrap();
        assert_eq!(ev2.target.user.as_deref(), Some("deploy"));
        assert_eq!(ev2.target.src_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(ev2.raw["auth_outcome"], "auth_success");
    }
}

use crate::alert::Alert;
use crate::event::sanitize_inline;
use crate::health::SensorHealthReport;
use regex::Regex;
use std::sync::OnceLock;

/// Redacts secrets, credentials, bearer/bot tokens, and private key markers so they
/// can NEVER leak into out-of-band Telegram notifications (defense-in-depth).
pub fn redact_sensitive(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            // Private key PEM headers
            (
                Regex::new(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
                "[REDACTED_KEY]",
            ),
            // Telegram bot token shape: 8-12 digits : 30+ base64url chars
            (
                Regex::new(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b").unwrap(),
                "[REDACTED_BOT_TOKEN]",
            ),
            // GitHub / common API tokens
            (
                Regex::new(r"\b(ghp|gho|ghu|ghs|github_pat|sk|xoxb|xoxp)_[A-Za-z0-9_-]{12,}\b")
                    .unwrap(),
                "[REDACTED_TOKEN]",
            ),
            // Bearer authorization headers
            (
                Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").unwrap(),
                "Bearer [REDACTED]",
            ),
            // key=value / password=value / token=value / secret=value
            (
                Regex::new(
                    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?key|private[_-]?key)\s*[:=]\s*\S+",
                )
                .unwrap(),
                "$1=[REDACTED]",
            ),
            // Email addresses (basic PII mask)
            (
                Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
                "[REDACTED_EMAIL]",
            ),
        ]
    });

    let mut sanitized = sanitize_inline(input, 320);
    for (re, replacement) in patterns {
        sanitized = re.replace_all(&sanitized, *replacement).into_owned();
    }
    sanitized
}

/// Formats a strictly allowlisted, sanitized plain-text Telegram alert summary.
/// Never includes raw event logs, environment variables, or unredacted command lines.
pub fn format_telegram_alert(alert: &Alert) -> String {
    let sev_tag = match alert.severity {
        crate::Severity::Critical => "[CRITICAL]",
        crate::Severity::High => "[HIGH]",
        crate::Severity::Medium => "[MEDIUM]",
        crate::Severity::Low => "[LOW]",
    };

    let safe_title = redact_sensitive(&alert.title);
    let safe_host = redact_sensitive(&alert.host);
    let safe_service = redact_sensitive(&alert.service_tag);
    let safe_summary = redact_sensitive(&alert.summary);

    let mut msg = format!(
        "{sev_tag} {rule_id}: {safe_title}\n\
         Host: {safe_host} | Service: {safe_service}\n\
         MITRE: {tactic} ({technique})\n\
         Time: {ts}\n\
         Alert ID: {aid}\n\
         Summary: {safe_summary}",
        rule_id = alert.rule_id,
        tactic = alert.mitre.tactic,
        technique = alert.mitre.technique,
        ts = alert.timestamp.format("%Y-%m-%d %H:%M:%SZ"),
        aid = alert.alert_id,
    );

    if let Some(ref cid) = alert.container_id {
        msg.push_str(&format!("\nContainer: {}", redact_sensitive(cid)));
    }
    msg.push_str("\nAction: Observe-Only (inspect locally via edr-cli / WireGuard)");
    msg
}

/// Formats a compact Dead-Man's Switch heartbeat message from the latest sensor health snapshot.
pub fn format_telegram_heartbeat(report: &SensorHealthReport) -> String {
    let status_label = if report.healthy { "OK" } else { "DEGRADED" };
    let audit_summary = match &report.audit_status {
        Some(st) => format!(
            "enabled={} lost={} backlog={}/{}",
            st.enabled, st.lost, st.backlog, st.backlog_limit
        ),
        None => "auditctl=unavailable".to_string(),
    };

    let mut msg = format!(
        "[HEARTBEAT:{status_label}] Host: {host}\n\
         Uptime: {uptime}s | Events: {events} | RSS: {rss_mb} MB\n\
         Disk: {disk:.1}% ({avail} MB free) | ENOENT: {enoent:.1}%\n\
         Audit: {audit_summary}\n\
         Time: {ts}",
        host = redact_sensitive(&report.host),
        uptime = report.uptime_secs,
        events = report.events_emitted,
        rss_mb = report.rss_kb / 1024,
        disk = report.disk_used_pct,
        avail = report.disk_avail_mb,
        enoent = report.enoent_rate_pct,
        ts = report.timestamp.format("%Y-%m-%d %H:%M:%SZ"),
    );

    if !report.warnings.is_empty() {
        let joined = report
            .warnings
            .iter()
            .take(3)
            .map(|w| redact_sensitive(w))
            .collect::<Vec<_>>()
            .join("; ");
        msg.push_str(&format!("\nWarnings: {joined}"));
    }

    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MitreInfo, Severity};
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn redacts_tokens_passwords_keys_and_emails_in_telegram_alerts() {
        let alert = Alert {
            alert_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            rule_id: "EDR-001".to_string(),
            title: "Container Shell".to_string(),
            severity: Severity::High,
            notify: true,
            cooldown_secs: 300,
            mitre: MitreInfo {
                tactic: "Execution".to_string(),
                technique: "T1059.004".to_string(),
            },
            host: "vds-prod-01".to_string(),
            service_tag: "livekit".to_string(),
            event_ids: vec![Uuid::new_v4()],
            container_id: Some("a1b2c3d4e5f6".to_string()),
            pid: Some(4120),
            summary: concat!(
                "cmd leaked password=SuperSecret123 ",
                "token=ghp_1234567890abcdef123456 ",
                "bot=123456789:AAH_abcdefghijklmnopqrstuvwxyz123456 ",
                "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ",
                "user@example.com ",
                "-----BEGIN OPENSSH PRIVATE KEY-----"
            )
            .to_string(),
        };

        let formatted = format_telegram_alert(&alert);
        assert!(!formatted.contains("SuperSecret123"));
        assert!(!formatted.contains("ghp_1234567890abcdef123456"));
        assert!(!formatted.contains("123456789:AAH_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(!formatted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!formatted.contains("user@example.com"));
        assert!(!formatted.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(formatted.contains("[HIGH] EDR-001"));
        assert!(formatted.contains("Observe-Only"));
    }
}

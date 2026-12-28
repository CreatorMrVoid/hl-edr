use chrono::Utc;
use edr_common::{
    format_telegram_alert, format_telegram_heartbeat, redact_sensitive, Alert, SensorHealthReport,
    Severity,
};
use edr_notifier::policy::NotificationPolicy;
use edr_notifier::telegram::{TelegramClient, TelegramCredentials};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Config {
    alerts_input: PathBuf,
    health_input: PathBuf,
    min_severity: Severity,
    max_per_minute: usize,
    heartbeat_interval_secs: u64,
    stale_health_secs: i64,
    start_at_end: bool,
    once: bool,
    dry_run: bool,
    test_message: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            alerts_input: PathBuf::from("/var/log/edr/alerts.jsonl"),
            health_input: PathBuf::from("/var/log/edr/health.json"),
            min_severity: Severity::High,
            max_per_minute: 10,
            heartbeat_interval_secs: 21600, // 6 hours
            stale_health_secs: 300,         // 5 minutes
            start_at_end: true,
            once: false,
            dry_run: false,
            test_message: false,
        }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--alerts-input" => cfg.alerts_input = PathBuf::from(next_val(&mut args, &arg)?),
            "--health-input" => cfg.health_input = PathBuf::from(next_val(&mut args, &arg)?),
            "--min-severity" => {
                let s = next_val(&mut args, &arg)?.to_ascii_lowercase();
                cfg.min_severity = match s.as_str() {
                    "low" => Severity::Low,
                    "medium" => Severity::Medium,
                    "high" => Severity::High,
                    "critical" => Severity::Critical,
                    _ => return Err(format!("invalid --min-severity: {s}")),
                };
            }
            "--max-per-minute" => {
                cfg.max_per_minute = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --max-per-minute")?;
            }
            "--heartbeat-interval-secs" => {
                cfg.heartbeat_interval_secs = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --heartbeat-interval-secs")?;
            }
            "--from-beginning" => cfg.start_at_end = false,
            "--once" => {
                cfg.once = true;
                cfg.start_at_end = false;
            }
            "--dry-run" => cfg.dry_run = true,
            "--test-message" => cfg.test_message = true,
            "-h" | "--help" => {
                print_help();
                process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn next_val(args: &mut impl Iterator<Item = String>, flag_name: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag_name}"))
}

fn print_help() {
    println!(
        "edr-notifier - Push-Only Sanitized Telegram Bot Notifier & Heartbeat Daemon (Phase 2)\n\n\
         OPTIONS:\n\
           --alerts-input <PATH>          Alerts JSONL path (default: /var/log/edr/alerts.jsonl)\n\
           --health-input <PATH>          Health JSON path (default: /var/log/edr/health.json)\n\
           --min-severity <LEVEL>         low|medium|high|critical (default: high)\n\
           --max-per-minute <N>           Global rate limit (default: 10)\n\
           --heartbeat-interval-secs <S>  Dead-man's switch heartbeat interval (default: 21600)\n\
           --from-beginning               Process existing alerts from offset 0\n\
           --once                         Process existing alerts once and exit\n\
           --dry-run                      Print sanitized Telegram messages to stdout without HTTP\n\
           --test-message                 Send a single sanitized connectivity check and exit"
    );
}

struct SimpleTailer {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    inode: Option<u64>,
    offset: u64,
}

impl SimpleTailer {
    fn new(path: PathBuf, start_at_end: bool) -> std::io::Result<Self> {
        let mut t = Self {
            path,
            reader: None,
            inode: None,
            offset: 0,
        };
        t.open(start_at_end)?;
        Ok(t)
    }

    fn open(&mut self, start_at_end: bool) -> std::io::Result<()> {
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

    fn read_lines(&mut self, max_lines: usize) -> std::io::Result<Vec<String>> {
        if self.reader.is_none() {
            if Path::new(&self.path).exists() {
                self.open(false)?;
            } else {
                return Ok(Vec::new());
            }
        }
        if let Ok(meta) = fs::metadata(&self.path) {
            if self.inode != Some(meta.ino()) || meta.len() < self.offset {
                self.open(false)?;
            }
        }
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
                    self.offset -= n as u64;
                    let _ = reader.seek(SeekFrom::Start(self.offset));
                    break;
                }
            }
        }
        Ok(lines)
    }
}

fn build_heartbeat_message(health_path: &Path, stale_threshold_secs: i64) -> String {
    match fs::read_to_string(health_path) {
        Ok(content) => match serde_json::from_str::<SensorHealthReport>(&content) {
            Ok(report) => {
                let age_secs = (Utc::now() - report.timestamp).num_seconds();
                let mut msg = format_telegram_heartbeat(&report);
                if age_secs > stale_threshold_secs {
                    msg.push_str(&format!(
                        "\nALERT: Health snapshot is STALE ({age_secs}s old) — collector may be stopped!"
                    ));
                }
                msg
            }
            Err(_) => "[HEARTBEAT:ERROR] Failed to parse collector health.json".to_string(),
        },
        Err(_) => format!(
            "[HEARTBEAT:MISSING] Health snapshot {} not found — collector may not be running!",
            redact_sensitive(&health_path.display().to_string())
        ),
    }
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(2);
        }
    };

    let creds = if cfg.dry_run {
        None
    } else {
        match TelegramCredentials::load() {
            Ok(c) => Some(c),
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    };

    let client = TelegramClient::new(creds, cfg.dry_run);

    if cfg.test_message {
        let msg = format!(
            "[HL-EDR TEST] Push-only Telegram notifier connectivity verified.\nTime: {}\nMode: Observe-Only (inbound commands disabled)",
            Utc::now().format("%Y-%m-%d %H:%M:%SZ")
        );
        match client.send_text(&msg) {
            Ok(()) => {
                println!("OK: test notification sent");
                process::exit(0);
            }
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let _ = flag::register(SIGINT, Arc::clone(&shutdown));
    let _ = flag::register(SIGTERM, Arc::clone(&shutdown));

    let mut policy = NotificationPolicy::new(cfg.min_severity, cfg.max_per_minute);
    let mut tailer = match SimpleTailer::new(cfg.alerts_input.clone(), cfg.start_at_end) {
        Ok(t) => Some(t),
        Err(err) => {
            eprintln!(
                "warn: alerts input {} not ready yet ({err}); waiting",
                cfg.alerts_input.display()
            );
            None
        }
    };

    let heartbeat_interval = Duration::from_secs(cfg.heartbeat_interval_secs.max(60));
    let mut last_heartbeat = Instant::now();

    loop {
        if tailer.is_none() && cfg.alerts_input.exists() {
            if let Ok(t) = SimpleTailer::new(cfg.alerts_input.clone(), cfg.start_at_end) {
                tailer = Some(t);
            }
        }

        let mut processed_any = false;
        if let Some(ref mut t) = tailer {
            if let Ok(lines) = t.read_lines(128) {
                if !lines.is_empty() {
                    processed_any = true;
                }
                for line in lines {
                    let Ok(alert) = serde_json::from_str::<Alert>(&line) else {
                        continue;
                    };
                    if policy.should_send(&alert, Instant::now()) {
                        let msg = format_telegram_alert(&alert);
                        if let Err(err) = client.send_text(&msg) {
                            eprintln!("warn: failed to send Telegram alert: {err}");
                        }
                    }
                }
            }
        }

        if cfg.once {
            if cfg.health_input.exists() {
                let hb = build_heartbeat_message(&cfg.health_input, cfg.stale_health_secs);
                let _ = client.send_text(&hb);
            }
            break;
        }

        if last_heartbeat.elapsed() >= heartbeat_interval {
            last_heartbeat = Instant::now();
            let hb = build_heartbeat_message(&cfg.health_input, cfg.stale_health_secs);
            if let Err(err) = client.send_text(&hb) {
                eprintln!("warn: failed to send Telegram heartbeat: {err}");
            }
        }

        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        if !processed_any {
            thread::sleep(Duration::from_millis(200));
        }
    }
}

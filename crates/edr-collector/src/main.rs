use chrono::{DateTime, Utc};
use edr_collector::auditd::{AuditCorrelator, AuditLogTailer};
use edr_collector::container::ContainerEnricher;
use edr_collector::health::HealthMonitor;
use edr_collector::journald::{parse_journald_json_line, JournaldStream};
use edr_collector::writer::{BufferedJsonlWriter, RateLimiter};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Config {
    audit_log: PathBuf,
    output: PathBuf,
    health_output: PathBuf,
    audit_status_file: Option<PathBuf>,
    journal_input: Option<PathBuf>,
    enable_journald: bool,
    host_tag: String,
    proc_root: PathBuf,
    max_events_per_sec: u64,
    flush_interval_ms: u64,
    health_interval_secs: u64,
    start_at_end: bool,
    once: bool,
    health_check_only: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            audit_log: PathBuf::from("/var/log/audit/audit.log"),
            output: PathBuf::from("/var/log/edr/events.jsonl"),
            health_output: PathBuf::from("/var/log/edr/health.json"),
            audit_status_file: None,
            journal_input: None,
            enable_journald: false,
            host_tag: default_host_tag(),
            proc_root: PathBuf::from("/proc"),
            max_events_per_sec: 500,
            flush_interval_ms: 1000,
            health_interval_secs: 60,
            start_at_end: true,
            once: false,
            health_check_only: false,
        }
    }
}

fn default_host_tag() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "vds-host".to_string())
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--audit-log" => cfg.audit_log = PathBuf::from(next_val(&mut args, &arg)?),
            "--output" => cfg.output = PathBuf::from(next_val(&mut args, &arg)?),
            "--health-output" => cfg.health_output = PathBuf::from(next_val(&mut args, &arg)?),
            "--audit-status-file" => {
                cfg.audit_status_file = Some(PathBuf::from(next_val(&mut args, &arg)?));
            }
            "--journal-input" => {
                cfg.journal_input = Some(PathBuf::from(next_val(&mut args, &arg)?));
            }
            "--enable-journald" => cfg.enable_journald = true,
            "--host-tag" => cfg.host_tag = next_val(&mut args, &arg)?,
            "--proc-root" => cfg.proc_root = PathBuf::from(next_val(&mut args, &arg)?),
            "--max-events-per-sec" => {
                cfg.max_events_per_sec = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --max-events-per-sec")?;
            }
            "--flush-interval-ms" => {
                cfg.flush_interval_ms = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --flush-interval-ms")?;
            }
            "--health-interval-secs" => {
                cfg.health_interval_secs = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --health-interval-secs")?;
            }
            "--from-beginning" => cfg.start_at_end = false,
            "--once" => {
                cfg.once = true;
                cfg.start_at_end = false;
            }
            "--health-check" => cfg.health_check_only = true,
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
        "edr-collector - Lightweight Rust Host-Level EDR Telemetry Collector (Phase 1)\n\n\
         OPTIONS:\n\
           --audit-log <PATH>            Path to auditd log (default: /var/log/audit/audit.log)\n\
           --output <PATH>               Output JSONL path (default: /var/log/edr/events.jsonl)\n\
           --health-output <PATH>        Health JSON snapshot path (default: /var/log/edr/health.json)\n\
           --audit-status-file <PATH>    Read auditctl -s snapshot file (keeps PrivateNetwork=yes)\n\
           --enable-journald             Stream live SSH/auth events from journalctl\n\
           --journal-input <PATH>        Read offline journalctl -o json file (for tests/replay)\n\
           --host-tag <NAME>             Host identifier tag\n\
           --proc-root <PATH>            Override /proc path (for testing)\n\
           --max-events-per-sec <N>      Rate limit per second (default: 500, 0=unlimited)\n\
           --flush-interval-ms <MS>      Buffered write flush interval (default: 1000)\n\
           --health-interval-secs <S>    Self-monitoring interval (default: 60)\n\
           --from-beginning              Read existing audit log from offset 0\n\
           --once                        Process existing inputs once and exit\n\
           --health-check                Print current sensor health JSON and exit"
    );
}

fn write_health_snapshot(path: &Path, report: &edr_common::SensorHealthReport) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Ok(json_str) = serde_json::to_string_pretty(report) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, json_str).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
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

    let mut health_monitor =
        HealthMonitor::new(&cfg.host_tag).with_audit_status_file(cfg.audit_status_file.clone());

    if cfg.health_check_only {
        let (report, _) = health_monitor.sample(&cfg.output, None, 0, 0, 0, 0, 0);
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
        process::exit(if report.healthy { 0 } else { 1 });
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let reopen_flag = Arc::new(AtomicBool::new(false));
    let _ = flag::register(SIGINT, Arc::clone(&shutdown));
    let _ = flag::register(SIGTERM, Arc::clone(&shutdown));
    let _ = flag::register(SIGHUP, Arc::clone(&reopen_flag));

    let mut writer = match BufferedJsonlWriter::open(
        cfg.output.clone(),
        64,
        Duration::from_millis(cfg.flush_interval_ms),
    ) {
        Ok(w) => w,
        Err(err) => {
            eprintln!(
                "error: failed to open output {}: {err}",
                cfg.output.display()
            );
            process::exit(1);
        }
    };

    let mut rate_limiter = RateLimiter::new(cfg.max_events_per_sec);
    let mut enricher = ContainerEnricher::new(cfg.proc_root.clone());
    let mut correlator = AuditCorrelator::new(&cfg.host_tag);
    let mut last_event_time: Option<DateTime<Utc>> = None;

    let mut audit_tailer = match AuditLogTailer::new(cfg.audit_log.clone(), cfg.start_at_end) {
        Ok(t) => Some(t),
        Err(err) => {
            eprintln!(
                "warn: audit log {} not ready yet ({err}); will retry",
                cfg.audit_log.display()
            );
            None
        }
    };

    // Offline journal input (for deterministic --once testing/replay).
    if let Some(ref journal_path) = cfg.journal_input {
        if let Ok(file) = File::open(journal_path) {
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if let Some(ev) = parse_journald_json_line(&cfg.host_tag, &line) {
                    if rate_limiter.allow() {
                        last_event_time = Some(ev.timestamp);
                        let _ = writer.write_event(&ev);
                    }
                }
            }
        }
    }

    let journal_stream = if cfg.enable_journald && !cfg.once {
        match JournaldStream::spawn(cfg.host_tag.clone(), Arc::clone(&shutdown)) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!("warn: failed to start journalctl stream: {err}");
                None
            }
        }
    } else {
        None
    };

    let health_interval = Duration::from_secs(cfg.health_interval_secs.max(5));
    let mut last_health = Instant::now();

    loop {
        if reopen_flag.swap(false, Ordering::Relaxed) {
            let _ = writer.reopen();
        }

        if audit_tailer.is_none() && cfg.audit_log.exists() {
            if let Ok(t) = AuditLogTailer::new(cfg.audit_log.clone(), cfg.start_at_end) {
                audit_tailer = Some(t);
            }
        }

        let mut processed_any = false;

        if let Some(ref mut tailer) = audit_tailer {
            if let Ok(lines) = tailer.read_lines(256) {
                if !lines.is_empty() {
                    processed_any = true;
                }
                for line in lines {
                    for ev in correlator.ingest_line(&line, &mut enricher) {
                        if rate_limiter.allow() {
                            last_event_time = Some(ev.timestamp);
                            if let Err(err) = writer.write_event(&ev) {
                                eprintln!("warn: write_event failed: {err}");
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref js) = journal_stream {
            while let Ok(ev) = js.rx.try_recv() {
                processed_any = true;
                if rate_limiter.allow() {
                    last_event_time = Some(ev.timestamp);
                    if let Err(err) = writer.write_event(&ev) {
                        eprintln!("warn: write_event failed: {err}");
                    }
                }
            }
        }

        if cfg.once {
            for ev in correlator.flush_all(&mut enricher) {
                if rate_limiter.allow() {
                    last_event_time = Some(ev.timestamp);
                    let _ = writer.write_event(&ev);
                }
            }
            let (report, alert_opt) = health_monitor.sample(
                &cfg.output,
                last_event_time,
                writer.total_written,
                rate_limiter.dropped_total,
                enricher.lookups,
                enricher.enoent_count,
                enricher.unresolved_count,
            );
            if let Some(alert) = alert_opt {
                let _ = writer.write_event(&alert);
            }
            write_health_snapshot(&cfg.health_output, &report);
            let _ = writer.flush();
            break;
        }

        if last_health.elapsed() >= health_interval {
            last_health = Instant::now();
            let (report, alert_opt) = health_monitor.sample(
                &cfg.output,
                last_event_time,
                writer.total_written,
                rate_limiter.dropped_total,
                enricher.lookups,
                enricher.enoent_count,
                enricher.unresolved_count,
            );
            if let Some(alert) = alert_opt {
                let _ = writer.write_event(&alert);
            }
            write_health_snapshot(&cfg.health_output, &report);
        }

        let _ = writer.flush();

        if shutdown.load(Ordering::Relaxed) {
            for ev in correlator.flush_all(&mut enricher) {
                let _ = writer.write_event(&ev);
            }
            let _ = writer.flush();
            break;
        }

        if !processed_any {
            thread::sleep(Duration::from_millis(15));
        }
    }
}

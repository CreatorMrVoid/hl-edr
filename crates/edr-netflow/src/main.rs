use edr_collector::container::ContainerEnricher;
use edr_collector::writer::{BufferedJsonlWriter, RateLimiter};
use edr_netflow::dns::DnsCache;
use edr_netflow::ebpf_ingest::ingest_ebpf_flow_line;
use edr_netflow::filter::MediaTrafficFilter;
use edr_netflow::procnet::ProcNetScanner;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct Config {
    output: PathBuf,
    ebpf_input: Option<PathBuf>,
    proc_root: PathBuf,
    host_tag: String,
    poll_interval_ms: u64,
    max_events_per_sec: u64,
    once: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            output: PathBuf::from("/var/log/edr/events.jsonl"),
            ebpf_input: None,
            proc_root: PathBuf::from("/proc"),
            host_tag: default_host_tag(),
            poll_interval_ms: 1000,
            max_events_per_sec: 300,
            once: false,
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
            "--output" => cfg.output = PathBuf::from(next_val(&mut args, &arg)?),
            "--ebpf-input" => cfg.ebpf_input = Some(PathBuf::from(next_val(&mut args, &arg)?)),
            "--proc-root" => cfg.proc_root = PathBuf::from(next_val(&mut args, &arg)?),
            "--host-tag" => cfg.host_tag = next_val(&mut args, &arg)?,
            "--poll-interval-ms" => {
                cfg.poll_interval_ms = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --poll-interval-ms")?;
            }
            "--max-events-per-sec" => {
                cfg.max_events_per_sec = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --max-events-per-sec")?;
            }
            "--once" => cfg.once = true,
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
        "edr-netflow - Selective Network & DNS Flow Telemetry Collector (Phase 3)\n\n\
         OPTIONS:\n\
           --output <PATH>           Output events JSONL (default: /var/log/edr/events.jsonl)\n\
           --ebpf-input <PATH>       Ingest CO-RE eBPF flow JSONL stream (offline or FIFO)\n\
           --proc-root <PATH>        Override /proc root (default: /proc)\n\
           --host-tag <NAME>         Host identifier tag\n\
           --poll-interval-ms <MS>   Procfs fallback poll interval (default: 1000)\n\
           --max-events-per-sec <N>  Rate limit per second (default: 300)\n\
           --once                    Process once and exit"
    );
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(2);
        }
    };

    let mut writer = match BufferedJsonlWriter::open(cfg.output.clone(), 32, Duration::from_secs(1))
    {
        Ok(w) => w,
        Err(err) => {
            eprintln!(
                "error: failed to open output {}: {err}",
                cfg.output.display()
            );
            process::exit(1);
        }
    };

    let mut filter = MediaTrafficFilter::default();
    let mut dns_cache = DnsCache::default();
    let mut enricher = ContainerEnricher::new(cfg.proc_root.clone());
    let mut rate_limiter = RateLimiter::new(cfg.max_events_per_sec);

    if let Some(ref ebpf_path) = cfg.ebpf_input {
        let file = match File::open(ebpf_path) {
            Ok(f) => f,
            Err(err) => {
                eprintln!(
                    "error: failed to open eBPF input {}: {err}",
                    ebpf_path.display()
                );
                process::exit(1);
            }
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Some(ev) = ingest_ebpf_flow_line(
                &cfg.host_tag,
                &line,
                &mut filter,
                &mut dns_cache,
                &mut enricher,
            ) {
                if rate_limiter.allow() {
                    let _ = writer.write_event(&ev);
                }
            }
        }
        let _ = writer.flush();
        return;
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let reopen_flag = Arc::new(AtomicBool::new(false));
    let _ = flag::register(SIGINT, Arc::clone(&shutdown));
    let _ = flag::register(SIGTERM, Arc::clone(&shutdown));
    let _ = flag::register(SIGHUP, Arc::clone(&reopen_flag));

    let mut scanner = ProcNetScanner::new(cfg.proc_root.clone());
    let poll_interval = Duration::from_millis(cfg.poll_interval_ms.max(250));

    loop {
        if reopen_flag.swap(false, Ordering::Relaxed) {
            let _ = writer.reopen();
        }

        for ev in scanner.poll(&cfg.host_tag, &mut filter, &dns_cache, &mut enricher) {
            if rate_limiter.allow() {
                let _ = writer.write_event(&ev);
            }
        }
        let _ = writer.flush();

        if cfg.once || shutdown.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(poll_interval);
    }
}

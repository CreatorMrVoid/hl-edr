use edr_common::Event;
use edr_engine::baseline::BaselineMatcher;
use edr_engine::evaluator::DetectionEngine;
use edr_engine::io::{AlertWriter, JsonlTailer};
use edr_engine::rules::load_rules_from_dir;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct Config {
    rules_dir: PathBuf,
    baseline: Option<PathBuf>,
    input: PathBuf,
    output: PathBuf,
    start_at_end: bool,
    once: bool,
    validate_rules: bool,
    replay_benign: Option<PathBuf>,
    replay_malicious: Option<PathBuf>,
    min_tp_pct: f64,
    max_fp_pct: f64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rules_dir: PathBuf::from("/etc/edr/rules"),
            baseline: None,
            input: PathBuf::from("/var/log/edr/events.jsonl"),
            output: PathBuf::from("/var/log/edr/alerts.jsonl"),
            start_at_end: true,
            once: false,
            validate_rules: false,
            replay_benign: None,
            replay_malicious: None,
            min_tp_pct: 95.0,
            max_fp_pct: 2.0,
        }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules-dir" => cfg.rules_dir = PathBuf::from(next_val(&mut args, &arg)?),
            "--baseline" => cfg.baseline = Some(PathBuf::from(next_val(&mut args, &arg)?)),
            "--input" => cfg.input = PathBuf::from(next_val(&mut args, &arg)?),
            "--output" => cfg.output = PathBuf::from(next_val(&mut args, &arg)?),
            "--from-beginning" => cfg.start_at_end = false,
            "--once" => {
                cfg.once = true;
                cfg.start_at_end = false;
            }
            "--validate-rules" => cfg.validate_rules = true,
            "--replay-benign" => {
                cfg.replay_benign = Some(PathBuf::from(next_val(&mut args, &arg)?));
            }
            "--replay-malicious" => {
                cfg.replay_malicious = Some(PathBuf::from(next_val(&mut args, &arg)?));
            }
            "--min-tp" => {
                cfg.min_tp_pct = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --min-tp")?;
            }
            "--max-fp" => {
                cfg.max_fp_pct = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --max-fp")?;
            }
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
        "edr-engine - Lightweight Rust Detection-as-Code Engine (Phase 2)\n\n\
         OPTIONS:\n\
           --rules-dir <DIR>            Directory containing YAML rules\n\
           --baseline <PATH>            Optional baseline YAML profile\n\
           --input <PATH>               Input events JSONL (default: /var/log/edr/events.jsonl)\n\
           --output <PATH>              Output alerts JSONL (default: /var/log/edr/alerts.jsonl)\n\
           --from-beginning             Read existing events from offset 0\n\
           --once                       Process existing events once and exit\n\
           --validate-rules             Validate YAML rules schema & regexes and exit\n\
           --replay-benign <PATH>       Replay benign fixture JSONL for FP measurement\n\
           --replay-malicious <PATH>    Replay malicious fixture JSONL for TP measurement\n\
           --min-tp <PCT>               Minimum required TP%% for CI gate (default: 95.0)\n\
           --max-fp <PCT>               Maximum allowed FP%% for CI gate (default: 2.0)"
    );
}

fn load_jsonl_events(path: &Path) -> Result<Vec<Event>, String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open fixture {}: {e}", path.display()))?;
    let mut events = Vec::new();
    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line = line_res.map_err(|e| format!("read error at line {}: {e}", idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: Event = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSONL event at {}:{}: {e}", path.display(), idx + 1))?;
        events.push(ev);
    }
    Ok(events)
}

fn run_replay(
    rules_dir: &Path,
    baseline_path: Option<&Path>,
    benign_path: &Path,
    malicious_path: &Path,
    min_tp_pct: f64,
    max_fp_pct: f64,
) -> Result<(), String> {
    let rules_benign = load_rules_from_dir(rules_dir)?;
    let rules_malicious = load_rules_from_dir(rules_dir)?;
    let base_b = match baseline_path {
        Some(p) => BaselineMatcher::from_file(p)?,
        None => BaselineMatcher::default(),
    };
    let base_m = match baseline_path {
        Some(p) => BaselineMatcher::from_file(p)?,
        None => BaselineMatcher::default(),
    };

    let mut benign_engine = DetectionEngine::new(rules_benign, base_b, false);
    let mut malicious_engine = DetectionEngine::new(rules_malicious, base_m, false);

    let benign_events = load_jsonl_events(benign_path)?;
    let malicious_events = load_jsonl_events(malicious_path)?;

    let mut fp_events = 0usize;
    let mut fp_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &benign_events {
        let alerts = benign_engine.evaluate(ev);
        if !alerts.is_empty() {
            fp_events += 1;
            for a in alerts {
                *fp_by_rule.entry(a.rule_id).or_insert(0) += 1;
            }
        }
    }

    // Group malicious events by optional `raw.scenario_id` (falling back to event_id)
    // so multi-event threshold scenarios (e.g. SSH brute-force) count as one scenario.
    let mut all_scenarios: BTreeSet<String> = BTreeSet::new();
    let mut detected_scenarios: BTreeSet<String> = BTreeSet::new();
    let mut tp_by_rule: BTreeMap<String, usize> = BTreeMap::new();

    for ev in &malicious_events {
        let scenario_id = ev
            .raw
            .get("scenario_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| ev.event_id.to_string());
        all_scenarios.insert(scenario_id.clone());

        let alerts = malicious_engine.evaluate(ev);
        if !alerts.is_empty() {
            detected_scenarios.insert(scenario_id);
            for a in alerts {
                *tp_by_rule.entry(a.rule_id).or_insert(0) += 1;
            }
        }
    }

    let fp_rate = if benign_events.is_empty() {
        0.0
    } else {
        (fp_events as f64 / benign_events.len() as f64) * 100.0
    };
    let tp_rate = if all_scenarios.is_empty() {
        0.0
    } else {
        (detected_scenarios.len() as f64 / all_scenarios.len() as f64) * 100.0
    };

    println!("=== HL-EDR Detection-as-Code Replay Report ===");
    println!("Rules loaded       : {}", benign_engine.rule_count());
    println!(
        "Benign events      : {} (FP: {}, FP Rate: {:.2}%, Max Allowed: {:.2}%)",
        benign_events.len(),
        fp_events,
        fp_rate,
        max_fp_pct
    );
    println!(
        "Malicious scenarios: {} (TP: {}, TP Rate: {:.2}%, Min Required: {:.2}%)",
        all_scenarios.len(),
        detected_scenarios.len(),
        tp_rate,
        min_tp_pct
    );
    println!("TP alerts by rule  : {:?}", tp_by_rule);
    println!("FP alerts by rule  : {:?}", fp_by_rule);

    let missed: Vec<&String> = all_scenarios.difference(&detected_scenarios).collect();
    if !missed.is_empty() {
        println!("Missed scenarios   : {:?}", missed);
    }

    if tp_rate < min_tp_pct {
        return Err(format!(
            "CI gate failed: TP rate {tp_rate:.2}% < required {min_tp_pct:.2}%"
        ));
    }
    if fp_rate > max_fp_pct {
        return Err(format!(
            "CI gate failed: FP rate {fp_rate:.2}% > allowed {max_fp_pct:.2}%"
        ));
    }

    println!("Result: PASS");
    Ok(())
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(2);
        }
    };

    if cfg.validate_rules {
        match load_rules_from_dir(&cfg.rules_dir) {
            Ok(rules) => {
                println!(
                    "OK: validated {} active/testing detection rules in {}",
                    rules.len(),
                    cfg.rules_dir.display()
                );
                process::exit(0);
            }
            Err(err) => {
                eprintln!("rule validation failed: {err}");
                process::exit(1);
            }
        }
    }

    if let (Some(ref benign), Some(ref malicious)) = (&cfg.replay_benign, &cfg.replay_malicious) {
        match run_replay(
            &cfg.rules_dir,
            cfg.baseline.as_deref(),
            benign,
            malicious,
            cfg.min_tp_pct,
            cfg.max_fp_pct,
        ) {
            Ok(()) => process::exit(0),
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    }

    let rules = match load_rules_from_dir(&cfg.rules_dir) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    let baseline = match cfg.baseline.as_deref() {
        Some(p) => match BaselineMatcher::from_file(p) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        },
        None => BaselineMatcher::default(),
    };

    let mut engine = DetectionEngine::new(rules, baseline, true);
    let mut alert_writer = match AlertWriter::open(cfg.output.clone()) {
        Ok(w) => w,
        Err(err) => {
            eprintln!(
                "error: failed to open alerts output {}: {err}",
                cfg.output.display()
            );
            process::exit(1);
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let reopen_flag = Arc::new(AtomicBool::new(false));
    let _ = flag::register(SIGINT, Arc::clone(&shutdown));
    let _ = flag::register(SIGTERM, Arc::clone(&shutdown));
    let _ = flag::register(SIGHUP, Arc::clone(&reopen_flag));

    let mut tailer = match JsonlTailer::new(cfg.input.clone(), cfg.start_at_end) {
        Ok(t) => Some(t),
        Err(err) => {
            eprintln!(
                "warn: input {} not ready yet ({err}); waiting",
                cfg.input.display()
            );
            None
        }
    };

    loop {
        if reopen_flag.swap(false, Ordering::Relaxed) {
            let _ = alert_writer.reopen();
        }

        if tailer.is_none() && cfg.input.exists() {
            if let Ok(t) = JsonlTailer::new(cfg.input.clone(), cfg.start_at_end) {
                tailer = Some(t);
            }
        }

        let mut processed_any = false;
        if let Some(ref mut t) = tailer {
            if let Ok(lines) = t.read_lines(256) {
                if !lines.is_empty() {
                    processed_any = true;
                }
                for line in lines {
                    let Ok(ev) = serde_json::from_str::<Event>(&line) else {
                        continue;
                    };
                    for alert in engine.evaluate(&ev) {
                        if let Err(err) = alert_writer.write_alert(&alert) {
                            eprintln!("warn: failed to write alert: {err}");
                        }
                    }
                }
            }
        }

        if cfg.once || shutdown.load(Ordering::Relaxed) {
            break;
        }

        if !processed_any {
            thread::sleep(Duration::from_millis(100));
        }
    }
}

use edr_cli::incident::correlate_alerts;
use edr_cli::sigma::convert_to_sigma;
use edr_cli::timeline::render_incident_markdown;
use edr_common::{Alert, DetectionRule, Event, Severity};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    let mut args = env::args().skip(1);
    let Some(subcmd) = args.next() else {
        print_help();
        process::exit(0);
    };

    let result = match subcmd.as_str() {
        "list-alerts" => cmd_list_alerts(args),
        "correlate" => cmd_correlate(args),
        "timeline" => cmd_timeline(args),
        "export-sigma" => cmd_export_sigma(args),
        "-h" | "--help" => {
            print_help();
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn print_help() {
    println!(
        "edr-cli - Incident Triage, Timeline Generator & Sigma Bridge (Phase 4)\n\n\
         SUBCOMMANDS:\n\
           list-alerts   List alerts from alerts.jsonl (filtered by severity)\n\
           correlate     Group related alerts into correlated incidents\n\
           timeline      Generate a Markdown incident timeline & process tree for an alert ID\n\
           export-sigma  Convert HL-EDR YAML detection rules into standard Sigma YAML format\n\n\
         EXAMPLES:\n\
           edr-cli list-alerts --alerts /var/log/edr/alerts.jsonl --min-severity high\n\
           edr-cli correlate --alerts /var/log/edr/alerts.jsonl --events /var/log/edr/events.jsonl\n\
           edr-cli timeline --alert-id <UUID> --alerts alerts.jsonl --events events.jsonl --output report.md\n\
           edr-cli export-sigma --rules-dir rules --output-dir rules/sigma"
    );
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    match s.to_ascii_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err(format!("invalid severity: {s}")),
    }
}

fn load_alerts(path: &Path) -> Result<Vec<Alert>, String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open alerts {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(a) = serde_json::from_str::<Alert>(&line) {
            out.push(a);
        }
    }
    Ok(out)
}

fn load_events(path: &Path) -> Result<Vec<Event>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file =
        File::open(path).map_err(|e| format!("failed to open events {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<Event>(&line) {
            out.push(e);
        }
    }
    Ok(out)
}

fn cmd_list_alerts(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut alerts_path = PathBuf::from("/var/log/edr/alerts.jsonl");
    let mut min_sev = Severity::Low;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--alerts" => alerts_path = PathBuf::from(next_val(&mut args, &arg)?),
            "--min-severity" => min_sev = parse_severity(&next_val(&mut args, &arg)?)?,
            other => return Err(format!("unknown option: {other}")),
        }
    }

    let alerts = load_alerts(&alerts_path)?;
    println!(
        "{:<36}  {:<20}  {:<8}  {:<8}  {:<10}  SUMMARY",
        "ALERT_ID", "TIME_UTC", "SEV", "RULE", "SERVICE"
    );
    for a in alerts.into_iter().filter(|a| a.severity >= min_sev) {
        println!(
            "{:<36}  {:<20}  {:<8}  {:<8}  {:<10}  {}",
            a.alert_id,
            a.timestamp.format("%Y-%m-%d %H:%M:%SZ"),
            a.severity.as_upper(),
            a.rule_id,
            a.service_tag,
            a.summary
        );
    }
    Ok(())
}

fn cmd_correlate(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut alerts_path = PathBuf::from("/var/log/edr/alerts.jsonl");
    let mut events_path = PathBuf::from("/var/log/edr/events.jsonl");
    let mut window_secs = 600i64;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--alerts" => alerts_path = PathBuf::from(next_val(&mut args, &arg)?),
            "--events" => events_path = PathBuf::from(next_val(&mut args, &arg)?),
            "--window-secs" => {
                window_secs = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --window-secs")?;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }

    let alerts = load_alerts(&alerts_path)?;
    let events = load_events(&events_path)?;
    let incidents = correlate_alerts(&alerts, &events, window_secs);

    println!(
        "Correlated {} alerts into {} incidents:",
        alerts.len(),
        incidents.len()
    );
    for inc in incidents {
        println!(
            "- {} [{}] host={} alerts={} rules={:?} mitre={:?} ({} -> {})",
            inc.incident_id,
            inc.max_severity.as_upper(),
            inc.host,
            inc.alerts.len(),
            inc.rule_ids,
            inc.mitre_techniques,
            inc.start_time.format("%H:%M:%SZ"),
            inc.end_time.format("%H:%M:%SZ")
        );
    }
    Ok(())
}

fn cmd_timeline(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut alerts_path = PathBuf::from("/var/log/edr/alerts.jsonl");
    let mut events_path = PathBuf::from("/var/log/edr/events.jsonl");
    let mut alert_id: Option<String> = None;
    let mut latest = false;
    let mut output_path: Option<PathBuf> = None;
    let mut window_secs = 600i64;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--alerts" => alerts_path = PathBuf::from(next_val(&mut args, &arg)?),
            "--events" => events_path = PathBuf::from(next_val(&mut args, &arg)?),
            "--alert-id" => alert_id = Some(next_val(&mut args, &arg)?),
            "--latest" => latest = true,
            "--output" => output_path = Some(PathBuf::from(next_val(&mut args, &arg)?)),
            "--window-secs" => {
                window_secs = next_val(&mut args, &arg)?
                    .parse()
                    .map_err(|_| "invalid --window-secs")?;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }

    let alerts = load_alerts(&alerts_path)?;
    if alerts.is_empty() {
        return Err("no alerts found in input file".to_string());
    }
    let events = load_events(&events_path)?;

    let target_id = if let Some(id) = alert_id {
        id
    } else if latest {
        alerts.last().unwrap().alert_id.to_string()
    } else {
        return Err("provide --alert-id <UUID> or --latest".to_string());
    };

    let incidents = correlate_alerts(&alerts, &events, window_secs);
    let inc = incidents
        .iter()
        .find(|inc| {
            inc.alerts
                .iter()
                .any(|a| a.alert_id.to_string() == target_id)
        })
        .ok_or_else(|| {
            format!(
                "alert_id '{target_id}' not found in {}",
                alerts_path.display()
            )
        })?;

    let markdown = render_incident_markdown(inc, &events, Some(&target_id));

    if let Some(out) = output_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
            }
        }
        fs::write(&out, &markdown)
            .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
        println!("OK: wrote incident timeline to {}", out.display());
    } else {
        print!("{markdown}");
    }
    Ok(())
}

fn cmd_export_sigma(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut rules_dir = PathBuf::from("rules");
    let mut output_dir = PathBuf::from("rules/sigma");

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules-dir" => rules_dir = PathBuf::from(next_val(&mut args, &arg)?),
            "--output-dir" => output_dir = PathBuf::from(next_val(&mut args, &arg)?),
            other => return Err(format!("unknown option: {other}")),
        }
    }

    fs::create_dir_all(&output_dir)
        .map_err(|e| format!("failed to create {}: {e}", output_dir.display()))?;

    let mut rule_paths: Vec<PathBuf> = fs::read_dir(&rules_dir)
        .map_err(|e| format!("failed to read {}: {e}", rules_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e == "yml" || e == "yaml")
        })
        .collect();
    rule_paths.sort();

    let mut count = 0usize;
    for path in rule_paths {
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let rule: DetectionRule = serde_yaml_ng::from_str(&content)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        let sigma = convert_to_sigma(&rule);
        let sigma_yaml = serde_yaml_ng::to_string(&sigma)
            .map_err(|e| format!("failed to serialize Sigma for {}: {e}", rule.id))?;

        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&rule.id);
        let out_file = output_dir.join(format!("{stem}.sigma.yml"));
        fs::write(&out_file, sigma_yaml)
            .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;
        count += 1;
    }

    println!(
        "OK: exported {count} Sigma rules to {}",
        output_dir.display()
    );
    Ok(())
}

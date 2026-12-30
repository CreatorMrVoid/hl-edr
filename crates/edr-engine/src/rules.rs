use edr_common::{DetectionRule, RuleStatus};
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// A validated detection rule with pre-compiled linear-time regex matchers.
#[derive(Debug)]
pub struct CompiledRule {
    pub rule: DetectionRule,
    pub exe_regex: Option<Regex>,
    pub cmdline_regex: Option<Regex>,
    pub exclude_cmdline_regexes: Vec<Regex>,
}

/// Loads and strictly validates all `*.yml` / `*.yaml` rules from `dir`.
pub fn load_rules_from_dir(dir: &Path) -> Result<Vec<CompiledRule>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read rules dir {}: {e}", dir.display()))?;

    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading dir entry: {e}"))?;
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if ext == "yml" || ext == "yaml" {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();

    if paths.is_empty() {
        return Err(format!("no YAML rule files found in {}", dir.display()));
    }

    let mut seen_ids = HashSet::new();
    let mut compiled = Vec::with_capacity(paths.len());

    for path in paths {
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read rule {}: {e}", path.display()))?;
        let rule: DetectionRule = serde_yaml_ng::from_str(&content)
            .map_err(|e| format!("YAML parse error in {}: {e}", path.display()))?;

        validate_rule(&rule, &path)?;
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!(
                "duplicate rule id '{}' found in {}",
                rule.id,
                path.display()
            ));
        }

        let exe_regex = compile_opt_regex(
            rule.detection.condition.process_exe_regex.as_deref(),
            &rule.id,
            "process.exe_regex",
        )?;
        let cmdline_regex = compile_opt_regex(
            rule.detection.condition.process_cmdline_regex.as_deref(),
            &rule.id,
            "process.cmdline_regex",
        )?;
        let mut exclude_cmdline_regexes = Vec::new();
        if let Some(ref ex) = rule.detection.exclude {
            for pat in &ex.process_cmdline_regex_in {
                let re = Regex::new(pat).map_err(|e| {
                    format!(
                        "invalid regex in {} (exclude.process.cmdline_regex_in): {e}",
                        rule.id
                    )
                })?;
                exclude_cmdline_regexes.push(re);
            }
        }

        if rule.status != RuleStatus::Disabled {
            compiled.push(CompiledRule {
                rule,
                exe_regex,
                cmdline_regex,
                exclude_cmdline_regexes,
            });
        }
    }

    Ok(compiled)
}

fn compile_opt_regex(
    pattern: Option<&str>,
    rule_id: &str,
    field: &str,
) -> Result<Option<Regex>, String> {
    match pattern {
        Some(pat) => Regex::new(pat)
            .map(Some)
            .map_err(|e| format!("invalid regex in {rule_id} ({field}): {e}")),
        None => Ok(None),
    }
}

fn validate_rule(rule: &DetectionRule, path: &Path) -> Result<(), String> {
    if rule.id.trim().is_empty() {
        return Err(format!("empty rule id in {}", path.display()));
    }
    if rule.title.trim().is_empty() {
        return Err(format!("empty title in {}", path.display()));
    }
    if rule.mitre.tactic.trim().is_empty() || rule.mitre.technique.trim().is_empty() {
        return Err(format!(
            "missing MITRE ATT&CK tactic/technique in {} ({})",
            rule.id,
            path.display()
        ));
    }
    if let Some(ref th) = rule.detection.threshold {
        if th.count == 0 || th.window_secs == 0 {
            return Err(format!(
                "invalid threshold (count/window must be > 0) in {}",
                rule.id
            ));
        }
        if !matches!(
            th.group_by.as_str(),
            "target.src_ip" | "host" | "container.container_id" | "process.exe"
        ) {
            return Err(format!(
                "unsupported threshold.group_by '{}' in {}",
                th.group_by, rule.id
            ));
        }
    }
    if let Some(ref b) = rule.detection.beacon {
        if b.min_connections < 3 || b.window_secs == 0 {
            return Err(format!(
                "invalid beacon spec (min_connections >= 3, window_secs > 0) in {}",
                rule.id
            ));
        }
        if b.min_interval_secs <= 0.0 || b.max_jitter_cv <= 0.0 || b.max_jitter_cv > 1.0 {
            return Err(format!(
                "invalid beacon parameters (min_interval_secs > 0, 0 < max_jitter_cv <= 1) in {}",
                rule.id
            ));
        }
    }
    Ok(())
}

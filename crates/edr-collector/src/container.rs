use edr_common::{ContainerInfo, ContainerResolveMethod};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Enriches events with container metadata by reading `/proc/<pid>/cgroup` (cgroup v2 & v1)
/// with automatic fallback to `/proc/<ppid>/cgroup` when short-lived processes have already exited.
#[derive(Debug)]
pub struct ContainerEnricher {
    proc_root: PathBuf,
    pub lookups: u64,
    pub enoent_count: u64,
    pub unresolved_count: u64,
}

impl Default for ContainerEnricher {
    fn default() -> Self {
        Self::new(PathBuf::from("/proc"))
    }
}

impl ContainerEnricher {
    pub fn new(proc_root: PathBuf) -> Self {
        Self {
            proc_root,
            lookups: 0,
            enoent_count: 0,
            unresolved_count: 0,
        }
    }

    pub fn enoent_rate_pct(&self) -> f64 {
        if self.lookups == 0 {
            return 0.0;
        }
        (self.enoent_count as f64 / self.lookups as f64) * 100.0
    }

    pub fn resolve(
        &mut self,
        pid: Option<u32>,
        ppid: Option<u32>,
        exe: Option<&str>,
        cmdline: Option<&str>,
    ) -> ContainerInfo {
        let Some(pid_val) = pid else {
            return ContainerInfo::host_default();
        };

        self.lookups += 1;

        match read_cgroup_file(&self.proc_root, pid_val) {
            Ok(content) => {
                return build_container_info(
                    &content,
                    ContainerResolveMethod::ProcPid,
                    exe,
                    cmdline,
                );
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.enoent_count += 1;
                // Fallback to parent PID for short-lived child processes (e.g., `/bin/sh -c id`).
                if let Some(ppid_val) = ppid.filter(|&p| p > 1 && p != pid_val) {
                    if let Ok(parent_content) = read_cgroup_file(&self.proc_root, ppid_val) {
                        return build_container_info(
                            &parent_content,
                            ContainerResolveMethod::ProcPpid,
                            exe,
                            cmdline,
                        );
                    }
                }
                self.unresolved_count += 1;
            }
            Err(_) => {
                self.unresolved_count += 1;
            }
        }

        ContainerInfo::host_default()
    }
}

fn read_cgroup_file(proc_root: &Path, pid: u32) -> std::io::Result<String> {
    let path = proc_root.join(pid.to_string()).join("cgroup");
    fs::read_to_string(path)
}

fn build_container_info(
    cgroup_content: &str,
    method: ContainerResolveMethod,
    exe: Option<&str>,
    cmdline: Option<&str>,
) -> ContainerInfo {
    let primary_line = cgroup_content
        .lines()
        .find(|line| line.starts_with("0::"))
        .or_else(|| cgroup_content.lines().next())
        .map(str::trim);

    let Some(line) = primary_line else {
        return ContainerInfo::host_default();
    };

    if let Some(container_id) = extract_container_id(cgroup_content) {
        let service_tag = infer_service_tag(line, exe, cmdline);
        ContainerInfo {
            in_container: true,
            container_id: Some(container_id),
            cgroup: Some(line.to_string()),
            resolved_via: method,
            service_tag,
        }
    } else {
        ContainerInfo {
            in_container: false,
            container_id: None,
            cgroup: Some(line.to_string()),
            resolved_via: method,
            service_tag: infer_host_service_tag(line, exe),
        }
    }
}

/// Extracts a 12-char short container ID from cgroup v2 or v1 paths:
/// - `0::/system.slice/docker-<64hex>.scope`
/// - `0::/docker/<64hex>`
/// - `0::/system.slice/containerd-<64hex>.scope`
/// - `0::/user.slice/.../libpod-<64hex>.scope`
/// - `0::/kubepods.slice/.../cri-containerd-<64hex>.scope`
pub fn extract_container_id(cgroup_content: &str) -> Option<String> {
    for line in cgroup_content.lines() {
        let path_part = line.splitn(3, ':').nth(2).unwrap_or(line).trim();
        for segment in path_part.split('/') {
            let trimmed = segment.strip_suffix(".scope").unwrap_or(segment);
            for prefix in [
                "docker-",
                "cri-containerd-",
                "containerd-",
                "libpod-",
                "crio-",
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    if is_hex_id(rest) {
                        return Some(rest[..12].to_string());
                    }
                }
            }
            if is_hex_id(trimmed)
                && (path_part.contains("/docker/")
                    || path_part.contains("/containerd/")
                    || path_part.contains("/kubepods")
                    || path_part.contains("/lxc/"))
            {
                return Some(trimmed[..12].to_string());
            }
        }
    }
    None
}

fn is_hex_id(s: &str) -> bool {
    s.len() >= 12 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn infer_service_tag(cgroup_line: &str, exe: Option<&str>, cmdline: Option<&str>) -> String {
    let combined = format!(
        "{} {} {}",
        cgroup_line.to_ascii_lowercase(),
        exe.unwrap_or_default().to_ascii_lowercase(),
        cmdline.unwrap_or_default().to_ascii_lowercase()
    );
    if combined.contains("livekit") {
        "livekit".to_string()
    } else if combined.contains("caddy") {
        "caddy".to_string()
    } else {
        "unknown".to_string()
    }
}

fn infer_host_service_tag(cgroup_line: &str, exe: Option<&str>) -> String {
    let lower_cg = cgroup_line.to_ascii_lowercase();
    let lower_exe = exe.unwrap_or_default().to_ascii_lowercase();
    if lower_cg.contains("livekit") || lower_exe.contains("livekit") {
        "livekit".to_string()
    } else if lower_cg.contains("caddy") || lower_exe.contains("caddy") {
        "caddy".to_string()
    } else if lower_cg.contains("ssh.service") || lower_cg.contains("sshd") {
        "sshd".to_string()
    } else {
        "host".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn extracts_cgroup_v2_docker_scope_id() {
        let content =
            "0::/system.slice/docker-a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890.scope\n";
        assert_eq!(
            extract_container_id(content).as_deref(),
            Some("a1b2c3d4e5f6")
        );
    }

    #[test]
    fn falls_back_to_ppid_on_short_lived_process_enoent() {
        let dir = tempdir().unwrap();
        let parent_dir = dir.path().join("1024");
        fs::create_dir_all(&parent_dir).unwrap();
        fs::write(
            parent_dir.join("cgroup"),
            "0::/system.slice/docker-deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678.scope\n",
        )
        .unwrap();

        let mut enricher = ContainerEnricher::new(dir.path().to_path_buf());
        // PID 4120 does not exist (already exited), PPID 1024 is inside a Docker container.
        let info = enricher.resolve(
            Some(4120),
            Some(1024),
            Some("/bin/sh"),
            Some("/bin/sh -c id"),
        );

        assert!(info.in_container);
        assert_eq!(info.container_id.as_deref(), Some("deadbeef1234"));
        assert_eq!(info.resolved_via, ContainerResolveMethod::ProcPpid);
        assert_eq!(enricher.lookups, 1);
        assert_eq!(enricher.enoent_count, 1);
        assert!((enricher.enoent_rate_pct() - 100.0).abs() < 0.01);
    }

    #[test]
    fn identifies_host_process_without_container_id() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("500");
        fs::create_dir_all(&proc_dir).unwrap();
        fs::write(proc_dir.join("cgroup"), "0::/system.slice/ssh.service\n").unwrap();

        let mut enricher = ContainerEnricher::new(dir.path().to_path_buf());
        let info = enricher.resolve(Some(500), Some(1), Some("/usr/sbin/sshd"), None);

        assert!(!info.in_container);
        assert!(info.container_id.is_none());
        assert_eq!(info.resolved_via, ContainerResolveMethod::ProcPid);
        assert_eq!(info.service_tag, "sshd");
    }
}

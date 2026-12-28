use edr_common::{BaselineProfile, Event, EventType};
use std::fs;
use std::path::Path;

/// Evaluates whether an event matches a known-good service baseline profile.
#[derive(Debug, Default)]
pub struct BaselineMatcher {
    profile: BaselineProfile,
}

impl BaselineMatcher {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
        let profile: BaselineProfile = serde_yaml_ng::from_str(&content)
            .map_err(|e| format!("invalid baseline YAML {}: {e}", path.display()))?;
        Ok(Self { profile })
    }

    pub fn from_profile(profile: BaselineProfile) -> Self {
        Self { profile }
    }

    /// Returns `true` if the event conforms to expected benign behavior for its service tag.
    pub fn is_baseline_match(&self, event: &Event) -> bool {
        if event.baseline_match {
            return true;
        }

        let Some(svc) = self.profile.services.get(&event.container.service_tag) else {
            return false;
        };

        match event.event_type {
            EventType::ProcessExec => {
                if let Some(ref exe) = event.process.exe {
                    if svc
                        .expected_executables
                        .iter()
                        .any(|allowed| allowed == exe)
                    {
                        return true;
                    }
                }
                false
            }
            EventType::PrivEsc => {
                if let Some(ref exe) = event.process.exe {
                    if svc
                        .allowed_priv_esc_exes
                        .iter()
                        .any(|allowed| allowed == exe)
                    {
                        return true;
                    }
                }
                false
            }
            EventType::NetworkConnect => {
                if let Some(port) = event.target.dst_port {
                    if svc.allowed_egress_ports.contains(&port) {
                        return true;
                    }
                }
                if let Some(ref domain) = event.target.dns_domain {
                    if svc
                        .allowed_egress_domains
                        .iter()
                        .any(|d| domain == d || domain.ends_with(&format!(".{d}")))
                    {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edr_common::{ContainerInfo, EventSource, ProcessInfo, TargetInfo};
    use serde_json::json;

    #[test]
    fn matches_expected_livekit_executable() {
        let yaml = r#"
version: 1
services:
  livekit:
    expected_executables:
      - /livekit-server
    expected_shell_allowed: false
"#;
        let profile: BaselineProfile = serde_yaml_ng::from_str(yaml).unwrap();
        let matcher = BaselineMatcher::from_profile(profile);

        let benign_ev = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-01",
            ProcessInfo {
                exe: Some("/livekit-server".to_string()),
                ..Default::default()
            },
            ContainerInfo {
                in_container: true,
                container_id: Some("a1b2c3d4e5f6".to_string()),
                service_tag: "livekit".to_string(),
                ..Default::default()
            },
            TargetInfo::default(),
            json!({}),
        );
        assert!(matcher.is_baseline_match(&benign_ev));

        let shell_ev = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-01",
            ProcessInfo {
                exe: Some("/bin/sh".to_string()),
                ..Default::default()
            },
            ContainerInfo {
                in_container: true,
                container_id: Some("a1b2c3d4e5f6".to_string()),
                service_tag: "livekit".to_string(),
                ..Default::default()
            },
            TargetInfo::default(),
            json!({}),
        );
        assert!(!matcher.is_baseline_match(&shell_ev));
    }
}

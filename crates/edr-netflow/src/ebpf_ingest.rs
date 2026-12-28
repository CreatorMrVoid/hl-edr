use crate::dns::DnsCache;
use crate::filter::MediaTrafficFilter;
use chrono::{DateTime, Utc};
use edr_collector::container::ContainerEnricher;
use edr_common::{Event, EventSource, EventType, ProcessInfo, TargetInfo};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Compact JSON record emitted by the CO-RE eBPF netflow probe (`deploy/ebpf/edr_netflow.bpf.c`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfFlowRecord {
    #[serde(default)]
    pub timestamp: Option<DateTime<Utc>>,
    pub protocol: String,
    pub pid: u32,
    #[serde(default)]
    pub ppid: Option<u32>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub exe: Option<String>,
    #[serde(default)]
    pub src_ip: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(default)]
    pub dns_domain: Option<String>,
}

/// Parses a single eBPF flow JSON line, applies WebRTC media filtering and DNS/container enrichment.
pub fn ingest_ebpf_flow_line(
    host: &str,
    line: &str,
    filter: &mut MediaTrafficFilter,
    dns_cache: &mut DnsCache,
    enricher: &mut ContainerEnricher,
) -> Option<Event> {
    let rec: EbpfFlowRecord = serde_json::from_str(line).ok()?;

    if let Some(ref domain) = rec.dns_domain {
        if !domain.is_empty() {
            dns_cache.insert(rec.dst_ip.clone(), domain.clone());
        }
    }

    if !filter.should_observe(&rec.protocol, &rec.dst_ip, rec.dst_port) {
        return None;
    }

    let resolved_domain = rec
        .dns_domain
        .clone()
        .or_else(|| dns_cache.lookup(&rec.dst_ip));

    let container = enricher.resolve(Some(rec.pid), rec.ppid, rec.exe.as_deref(), None);

    let mut ev = Event::new(
        EventSource::Ebpf,
        EventType::NetworkConnect,
        host,
        ProcessInfo {
            pid: Some(rec.pid),
            ppid: rec.ppid,
            exe: rec.exe,
            cmdline: None,
            uid: rec.uid,
            euid: rec.uid,
            start_time: rec.timestamp,
        },
        container,
        TargetInfo {
            path: None,
            src_ip: rec.src_ip,
            dst_ip: Some(rec.dst_ip),
            dst_port: Some(rec.dst_port),
            protocol: Some(rec.protocol.to_ascii_lowercase()),
            dns_domain: resolved_domain,
            user: None,
        },
        json!({ "backend": "ebpf_core" }),
    );
    if let Some(ts) = rec.timestamp {
        ev.timestamp = ts;
    }
    Some(ev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn enriches_tcp_flow_using_prior_dns_correlation_and_drops_webrtc_udp() {
        let mut filter = MediaTrafficFilter::default();
        let mut dns = DnsCache::default();
        let mut enricher = ContainerEnricher::new(PathBuf::from("/nonexistent-proc"));

        // 1. LiveKit WebRTC media UDP flow -> filtered out
        let media = r#"{"protocol":"udp","pid":900,"dst_ip":"198.51.100.50","dst_port":54321}"#;
        assert!(
            ingest_ebpf_flow_line("vds-01", media, &mut filter, &mut dns, &mut enricher).is_none()
        );
        assert_eq!(filter.filtered_media_count, 1);

        // 2. DNS event populates cache
        let dns_line = r#"{"protocol":"udp","pid":1200,"exe":"/tmp/implant","dst_ip":"203.0.113.77","dst_port":53,"dns_domain":"c2.example.invalid"}"#;
        let dns_ev =
            ingest_ebpf_flow_line("vds-01", dns_line, &mut filter, &mut dns, &mut enricher)
                .unwrap();
        assert_eq!(dns_ev.target.dst_port, Some(53));

        // 3. Subsequent TCP connection inherits resolved DNS domain from cache
        let tcp_line = r#"{"protocol":"tcp","pid":1200,"exe":"/tmp/implant","dst_ip":"203.0.113.77","dst_port":443}"#;
        let tcp_ev =
            ingest_ebpf_flow_line("vds-01", tcp_line, &mut filter, &mut dns, &mut enricher)
                .unwrap();
        assert_eq!(tcp_ev.event_type, EventType::NetworkConnect);
        assert_eq!(
            tcp_ev.target.dns_domain.as_deref(),
            Some("c2.example.invalid")
        );
    }
}

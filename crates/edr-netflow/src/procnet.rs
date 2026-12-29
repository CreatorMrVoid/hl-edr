use crate::dns::DnsCache;
use crate::filter::MediaTrafficFilter;
use edr_collector::container::ContainerEnricher;
use edr_common::{Event, EventSource, EventType, ProcessInfo, TargetInfo};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Parsed outbound socket row from `/proc/net/tcp` or `/proc/net/udp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetSocket {
    pub protocol: &'static str,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub inode: u64,
}

#[derive(Debug, Clone)]
struct SocketOwner {
    pid: u32,
    ppid: Option<u32>,
    exe: Option<String>,
    uid: Option<u32>,
}

/// Lightweight zero-eBPF fallback flow scanner reading `/proc/net/tcp` & `/proc/net/udp`
/// and mapping active outbound sockets to PID/PPID/cgroup via `/proc/<pid>/fd`.
pub struct ProcNetScanner {
    proc_root: PathBuf,
    seen_inodes: HashSet<u64>,
}

impl ProcNetScanner {
    pub fn new(proc_root: PathBuf) -> Self {
        Self {
            proc_root,
            seen_inodes: HashSet::new(),
        }
    }

    pub fn poll(
        &mut self,
        host: &str,
        filter: &mut MediaTrafficFilter,
        dns_cache: &DnsCache,
        enricher: &mut ContainerEnricher,
    ) -> Vec<Event> {
        let mut sockets = Vec::new();
        if let Ok(tcp) = fs::read_to_string(self.proc_root.join("net/tcp")) {
            sockets.extend(parse_proc_net_ipv4(&tcp, "tcp"));
        }
        if let Ok(tcp6) = fs::read_to_string(self.proc_root.join("net/tcp6")) {
            sockets.extend(parse_proc_net_ipv6(&tcp6, "tcp"));
        }
        if let Ok(udp) = fs::read_to_string(self.proc_root.join("net/udp")) {
            sockets.extend(parse_proc_net_ipv4(&udp, "udp"));
        }

        let current_inodes: HashSet<u64> = sockets.iter().map(|s| s.inode).collect();
        // Retain only still-open inodes so reused inodes are detected cleanly.
        self.seen_inodes.retain(|ino| current_inodes.contains(ino));

        let new_sockets: Vec<ProcNetSocket> = sockets
            .into_iter()
            .filter(|s| {
                !self.seen_inodes.contains(&s.inode)
                    && filter.should_observe(s.protocol, &s.dst_ip, s.dst_port)
            })
            .collect();

        if new_sockets.is_empty() {
            return Vec::new();
        }

        let wanted: HashSet<u64> = new_sockets.iter().map(|s| s.inode).collect();
        let owners = map_inodes_to_processes(&self.proc_root, &wanted);

        let mut events = Vec::with_capacity(new_sockets.len());
        for sock in new_sockets {
            self.seen_inodes.insert(sock.inode);
            let owner = owners.get(&sock.inode);
            let pid = owner.map(|o| o.pid);
            let ppid = owner.and_then(|o| o.ppid);
            let exe = owner.and_then(|o| o.exe.clone());
            let uid = owner.and_then(|o| o.uid);

            let container = enricher.resolve(pid, ppid, exe.as_deref(), None);
            let dns_domain = dns_cache.lookup(&sock.dst_ip);

            let ev = Event::new(
                EventSource::Ebpf,
                EventType::NetworkConnect,
                host,
                ProcessInfo {
                    pid,
                    ppid,
                    exe,
                    cmdline: None,
                    uid,
                    euid: uid,
                    start_time: None,
                },
                container,
                TargetInfo {
                    path: None,
                    src_ip: Some(sock.src_ip),
                    dst_ip: Some(sock.dst_ip),
                    dst_port: Some(sock.dst_port),
                    protocol: Some(sock.protocol.to_string()),
                    dns_domain,
                    user: None,
                },
                json!({
                    "backend": "procfs_flow",
                    "socket_inode": sock.inode
                }),
            );
            events.push(ev);
        }

        events
    }
}

/// Parses Linux `/proc/net/tcp` or `/proc/net/udp` IPv4 rows.
/// For TCP, selects active outbound states (`01` ESTABLISHED, `02` SYN_SENT).
/// For UDP, selects connected sockets with non-zero remote address.
pub fn parse_proc_net_ipv4(content: &str, protocol: &'static str) -> Vec<ProcNetSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = cols[3];
        if protocol == "tcp" && state != "01" && state != "02" {
            continue;
        }
        let Some((src_ip, _src_port)) = parse_hex_ip_port(cols[1]) else {
            continue;
        };
        let Some((dst_ip, dst_port)) = parse_hex_ip_port(cols[2]) else {
            continue;
        };
        if dst_port == 0 || dst_ip == "0.0.0.0" {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.push(ProcNetSocket {
            protocol,
            src_ip,
            dst_ip,
            dst_port,
            inode,
        });
    }
    out
}

/// Parses Linux `/proc/net/tcp6` IPv6 rows (including IPv4-mapped `::ffff:x.x.x.x`).
pub fn parse_proc_net_ipv6(content: &str, protocol: &'static str) -> Vec<ProcNetSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = cols[3];
        if protocol == "tcp" && state != "01" && state != "02" {
            continue;
        }
        let Some((src_ip, _src_port)) = parse_hex_ipv6_port(cols[1]) else {
            continue;
        };
        let Some((dst_ip, dst_port)) = parse_hex_ipv6_port(cols[2]) else {
            continue;
        };
        if dst_port == 0 || dst_ip == "::" || dst_ip == "0.0.0.0" {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.push(ProcNetSocket {
            protocol,
            src_ip,
            dst_ip,
            dst_port,
            inode,
        });
    }
    out
}

fn parse_hex_ipv6_port(token: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/tcp6 stores four 32-bit host-endian words.
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
        let bytes = word.to_ne_bytes();
        octets[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
    }
    let v6 = Ipv6Addr::from(octets);
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some((v4.to_string(), port))
    } else {
        Some((v6.to_string(), port))
    }
}

fn parse_hex_ip_port(token: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let raw_ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // Linux /proc/net/tcp encodes IPv4 addresses in little-endian host byte order on x86_64/aarch64.
    let ip = Ipv4Addr::from(u32::from_be(raw_ip));
    Some((ip.to_string(), port))
}

fn map_inodes_to_processes(proc_root: &Path, wanted: &HashSet<u64>) -> HashMap<u64, SocketOwner> {
    let mut result = HashMap::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return result;
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };

        let mut matched_inodes = Vec::new();
        for fd_entry in fds.flatten() {
            if let Ok(link) = fs::read_link(fd_entry.path()) {
                if let Some(s) = link.to_str() {
                    if let Some(inner) =
                        s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                    {
                        if let Ok(ino) = inner.parse::<u64>() {
                            if wanted.contains(&ino) {
                                matched_inodes.push(ino);
                            }
                        }
                    }
                }
            }
        }

        if !matched_inodes.is_empty() {
            let exe = fs::read_link(entry.path().join("exe"))
                .ok()
                .map(|p| p.display().to_string());
            let (ppid, uid) = read_ppid_and_uid(&entry.path().join("status"));
            let owner = SocketOwner {
                pid,
                ppid,
                exe,
                uid,
            };
            for ino in matched_inodes {
                result.insert(ino, owner.clone());
            }
            if result.len() == wanted.len() {
                break;
            }
        }
    }

    result
}

fn read_ppid_and_uid(status_path: &Path) -> (Option<u32>, Option<u32>) {
    let Ok(content) = fs::read_to_string(status_path) else {
        return (None, None);
    };
    let mut ppid = None;
    let mut uid = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    (ppid, uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_established_connections() {
        // 4D7100CB in little-endian = 203.0.113.77, port 01BB = 443
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 0 0
   1: 0A00020F:C350 4D7100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0 0 0
";
        let sockets = parse_proc_net_ipv4(sample, "tcp");
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].dst_ip, "203.0.113.77");
        assert_eq!(sockets[0].dst_port, 443);
        assert_eq!(sockets[0].inode, 98765);
    }

    #[test]
    fn parses_proc_net_tcp6_including_ipv4_mapped() {
        // IPv4-mapped ::ffff:203.0.113.77 -> 00000000 00000000 FFFF0000 4D7100CB on little-endian
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000A00020F:C350 0000000000000000FFFF00004D7100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0 0 0
";
        let sockets = parse_proc_net_ipv6(sample, "tcp");
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].dst_ip, "203.0.113.77");
        assert_eq!(sockets[0].dst_port, 443);
        assert_eq!(sockets[0].inode, 55555);
    }
}

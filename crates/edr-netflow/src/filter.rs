use std::net::IpAddr;

/// Filters out latency-sensitive WebRTC/LiveKit UDP media traffic and local loopback noise
/// before events ever reach the detection engine.
#[derive(Debug, Clone)]
pub struct MediaTrafficFilter {
    pub excluded_udp_ranges: Vec<(u16, u16)>,
    pub excluded_udp_ports: Vec<u16>,
    pub ignore_loopback: bool,
    pub udp_only_dns: bool,
    pub filtered_media_count: u64,
}

impl Default for MediaTrafficFilter {
    fn default() -> Self {
        Self {
            // Default LiveKit WebRTC ICE/RTP UDP media port range
            excluded_udp_ranges: vec![(50000, 60000)],
            // LiveKit RTC TCP/UDP + STUN/TURN ports
            excluded_udp_ports: vec![3478, 5349, 7881, 7882],
            ignore_loopback: true,
            // For UDP, only observe DNS (53/5353) by default to keep overhead near zero
            udp_only_dns: true,
            filtered_media_count: 0,
        }
    }
}

impl MediaTrafficFilter {
    /// Returns `true` if the outbound flow should be observed; `false` if it should be dropped.
    pub fn should_observe(&mut self, proto: &str, dst_ip: &str, dst_port: u16) -> bool {
        if self.ignore_loopback {
            if let Ok(ip) = dst_ip.parse::<IpAddr>() {
                if ip.is_loopback() || ip.is_unspecified() {
                    return false;
                }
            }
        }

        if proto.eq_ignore_ascii_case("udp") {
            // Never suppress DNS port 53
            if dst_port == 53 {
                return true;
            }
            if self.excluded_udp_ports.contains(&dst_port)
                || self
                    .excluded_udp_ranges
                    .iter()
                    .any(|&(lo, hi)| dst_port >= lo && dst_port <= hi)
            {
                self.filtered_media_count += 1;
                return false;
            }
            if self.udp_only_dns {
                self.filtered_media_count += 1;
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_webrtc_udp_media_and_preserves_dns_and_tcp() {
        let mut filter = MediaTrafficFilter::default();

        // LiveKit WebRTC media ports dropped
        assert!(!filter.should_observe("udp", "198.51.100.20", 52340));
        assert!(!filter.should_observe("udp", "198.51.100.20", 7882));
        assert!(!filter.should_observe("udp", "198.51.100.20", 3478));
        assert_eq!(filter.filtered_media_count, 3);

        // Loopback dropped
        assert!(!filter.should_observe("tcp", "127.0.0.1", 8080));

        // DNS UDP 53 preserved
        assert!(filter.should_observe("udp", "1.1.1.1", 53));

        // Outbound TCP beacon preserved
        assert!(filter.should_observe("tcp", "203.0.113.77", 443));
    }
}

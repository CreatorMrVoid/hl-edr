use std::collections::HashMap;
use std::time::{Duration, Instant};

const MAX_DNS_ENTRIES: usize = 2048;

/// Memory-bounded TTL cache correlating resolved DNS domains with destination IP addresses.
#[derive(Debug)]
pub struct DnsCache {
    ttl: Duration,
    entries: HashMap<String, (String, Instant)>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(1800))
    }
}

impl DnsCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    pub fn insert(&mut self, ip: String, domain: String) {
        let now = Instant::now();
        if self.entries.len() >= MAX_DNS_ENTRIES && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (_, ts)| now.duration_since(*ts) < self.ttl);
            if self.entries.len() >= MAX_DNS_ENTRIES {
                self.entries.clear();
            }
        }
        self.entries.insert(ip, (domain, now));
    }

    pub fn lookup(&self, ip: &str) -> Option<String> {
        let (domain, ts) = self.entries.get(ip)?;
        if ts.elapsed() <= self.ttl {
            Some(domain.clone())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_and_correlates_ip_to_domain() {
        let mut cache = DnsCache::default();
        cache.insert(
            "203.0.113.77".to_string(),
            "beacon.example.invalid".to_string(),
        );
        assert_eq!(
            cache.lookup("203.0.113.77").as_deref(),
            Some("beacon.example.invalid")
        );
        assert!(cache.lookup("192.0.2.1").is_none());
    }
}

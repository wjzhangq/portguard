//! In-memory sample store for monitor ports (PRD 4.4, 7.4). Data is lost
//! on restart by design.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::nflog::{Event, LogKind};
use crate::types::{Mac, Net};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub ip: Ipv4Addr,
    /// None when the packet had no MAC or came from a gateway MAC.
    pub mac: Option<Mac>,
    pub count: u64,
    pub blacklisted: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug)]
pub struct Samples {
    pub max_sources: usize,
    pub max_age: Duration,
    /// Gateway MACs (detected and configured); ignored when aggregating.
    pub gateways: Vec<Mac>,
    /// Docker bridge subnets whose sources are dropped from samples.
    pub ignored_nets: Vec<Net>,
    ports: BTreeMap<u16, HashMap<(Ipv4Addr, Option<Mac>), Source>>,
}

impl Samples {
    pub fn new(max_sources: usize, max_age: Duration) -> Self {
        Self {
            max_sources,
            max_age,
            gateways: Vec::new(),
            ignored_nets: Vec::new(),
            ports: BTreeMap::new(),
        }
    }

    pub fn record(&mut self, e: &Event, now: DateTime<Utc>) {
        if self.max_sources == 0 {
            return;
        }
        // Drop Docker-internal sources.
        if self.ignored_nets.iter().any(|n| n.contains(e.src)) {
            return;
        }
        let mac = e.mac.filter(|m| !self.gateways.contains(m));
        let port = self.ports.entry(e.port).or_default();
        let key = (e.src, mac);
        if !port.contains_key(&key) && port.len() >= self.max_sources {
            // LRU: evict the source seen least recently.
            if let Some(k) = port
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                port.remove(&k);
            }
        }
        let s = port.entry(key).or_insert(Source {
            ip: e.src,
            mac,
            count: 0,
            blacklisted: 0,
            first_seen: now,
            last_seen: now,
        });
        s.count += 1;
        s.blacklisted += (e.kind == LogKind::SampleBlacklist) as u64;
        s.last_seen = now;
    }

    /// Drop sources not seen within `max_age` or inside `ignored_nets`, and
    /// trim to `max_sources`.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let age = chrono::Duration::from_std(self.max_age).unwrap_or(chrono::Duration::MAX);
        let ignored = &self.ignored_nets;
        for port in self.ports.values_mut() {
            port.retain(|_, s| {
                now - s.last_seen <= age && !ignored.iter().any(|n| n.contains(s.ip))
            });
            while port.len() > self.max_sources {
                let k = *port.iter().min_by_key(|(_, s)| s.last_seen).unwrap().0;
                port.remove(&k);
            }
        }
        self.ports.retain(|_, p| !p.is_empty());
    }

    /// Clear one port or, with `None`, every port.
    pub fn clear(&mut self, port: Option<u16>) {
        match port {
            Some(p) => {
                self.ports.remove(&p);
            }
            None => self.ports.clear(),
        }
    }

    /// Sources per port, most active first.
    pub fn list(&self, port: Option<u16>) -> Vec<(u16, Source)> {
        let mut out = Vec::new();
        for (&p, m) in &self.ports {
            if port.is_some_and(|x| x != p) {
                continue;
            }
            let mut v: Vec<&Source> = m.values().collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then(a.ip.cmp(&b.ip)));
            out.extend(v.into_iter().map(|s| (p, s.clone())));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(port: u16, ip: [u8; 4], mac: Option<&str>) -> Event {
        Event {
            port,
            src: ip.into(),
            mac: mac.map(|m| m.parse().unwrap()),
            kind: LogKind::Sample,
        }
    }

    #[test]
    fn aggregate_lru_and_gateway() {
        let t0: DateTime<Utc> = "2026-12-09T00:00:00Z".parse().unwrap();
        let mut s = Samples::new(2, Duration::from_secs(3600));
        s.gateways = vec!["00:00:5e:00:01:01".parse().unwrap()];
        s.record(&ev(80, [10, 0, 0, 1], None), t0);
        s.record(
            &ev(80, [10, 0, 0, 1], None),
            t0 + chrono::Duration::seconds(5),
        );
        s.record(
            &ev(80, [8, 8, 8, 8], Some("00:00:5e:00:01:01")),
            t0 + chrono::Duration::seconds(1),
        );
        let l = s.list(Some(80));
        assert_eq!((l.len(), l[0].1.count), (2, 2));
        assert_eq!(l[1].1.mac, None);
        // Third source evicts the least recently seen one (8.8.8.8).
        s.record(
            &ev(80, [10, 0, 0, 3], None),
            t0 + chrono::Duration::seconds(6),
        );
        assert!(s
            .list(None)
            .iter()
            .all(|(_, x)| x.ip != Ipv4Addr::new(8, 8, 8, 8)));
        s.prune(t0 + chrono::Duration::hours(2));
        assert!(s.list(None).is_empty());
    }

    #[test]
    fn ignores_docker_nets() {
        let t0: DateTime<Utc> = "2026-12-09T00:00:00Z".parse().unwrap();
        let mut s = Samples::new(100, Duration::from_secs(3600));
        s.ignored_nets = vec!["172.17.0.0/16".parse().unwrap()];
        s.record(&ev(80, [172, 17, 0, 4], Some("7a:a0:e8:6c:c3:c4")), t0);
        s.record(&ev(80, [203, 0, 113, 5], None), t0);
        let list = s.list(Some(80));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].1.ip, Ipv4Addr::new(203, 0, 113, 5));

        // Entries recorded before a bridge was detected are removed by prune().
        let mut s = Samples::new(100, Duration::from_secs(3600));
        s.record(&ev(80, [172, 18, 0, 2], None), t0);
        s.ignored_nets = vec!["172.18.0.0/16".parse().unwrap()];
        s.prune(t0);
        assert!(s.list(None).is_empty());
    }
}

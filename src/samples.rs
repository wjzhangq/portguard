//! In-memory sample store for monitor ports (PRD 4.4, 7.4). Data is lost
//! on restart by design. While a remote session is live, deltas are also
//! kept for `samples_events` push (protocol.md) without clearing the
//! aggregate used by `pgctl samples`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::nflog::{Event, LogKind};
use crate::remote::msg::SampleEvent;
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

type Key = (Ipv4Addr, Option<Mac>);

#[derive(Debug)]
pub struct Samples {
    pub max_sources: usize,
    pub max_age: Duration,
    /// Gateway MACs (detected and configured); ignored when aggregating.
    pub gateways: Vec<Mac>,
    /// Docker bridge subnets whose sources are dropped from samples.
    pub ignored_nets: Vec<Net>,
    ports: BTreeMap<u16, HashMap<Key, Source>>,
    /// When false, pending deltas are not recorded (no remote session).
    live: bool,
    /// Deltas since the last drain, for `samples_events`.
    pending: BTreeMap<u16, HashMap<Key, Source>>,
    /// Pending keys rejected because the per-port cap was hit.
    pending_dropped: u64,
}

impl Samples {
    pub fn new(max_sources: usize, max_age: Duration) -> Self {
        Self {
            max_sources,
            max_age,
            gateways: Vec::new(),
            ignored_nets: Vec::new(),
            ports: BTreeMap::new(),
            live: false,
            pending: BTreeMap::new(),
            pending_dropped: 0,
        }
    }

    /// Start (or resume) recording deltas for a connected session.
    pub fn set_live(&mut self, live: bool) {
        if live != self.live {
            self.pending.clear();
            self.pending_dropped = 0;
        }
        self.live = live;
    }

    pub fn is_live(&self) -> bool {
        self.live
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
        let key = (e.src, mac);
        let blacklisted = (e.kind == LogKind::SampleBlacklist) as u64;

        {
            let port = self.ports.entry(e.port).or_default();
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
            s.blacklisted += blacklisted;
            s.last_seen = now;
        }

        if self.live {
            self.record_pending(e.port, key, e.src, mac, blacklisted, now);
        }
    }

    fn record_pending(
        &mut self,
        port: u16,
        key: Key,
        ip: Ipv4Addr,
        mac: Option<Mac>,
        blacklisted: u64,
        now: DateTime<Utc>,
    ) {
        let max = self.max_sources;
        let pending = self.pending.entry(port).or_default();
        if let Some(s) = pending.get_mut(&key) {
            s.count += 1;
            s.blacklisted += blacklisted;
            s.last_seen = now;
            return;
        }
        if pending.len() >= max {
            if let Some(k) = pending
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                pending.remove(&k);
                self.pending_dropped = self.pending_dropped.saturating_add(1);
            }
        }
        if pending.len() < max {
            pending.insert(
                key,
                Source {
                    ip,
                    mac,
                    count: 1,
                    blacklisted,
                    first_seen: now,
                    last_seen: now,
                },
            );
        } else {
            self.pending_dropped = self.pending_dropped.saturating_add(1);
        }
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

    /// Clear one port or, with `None`, every port of the main aggregate.
    /// Pending deltas for cleared ports are also dropped.
    pub fn clear(&mut self, port: Option<u16>) {
        match port {
            Some(p) => {
                self.ports.remove(&p);
                self.pending.remove(&p);
            }
            None => {
                self.ports.clear();
                self.pending.clear();
                self.pending_dropped = 0;
            }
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

    /// Drain pending deltas for `samples_events`. Does not clear the
    /// main aggregate used by `list`.
    pub fn take(&mut self) -> (u64, Vec<SampleEvent>) {
        let dropped = std::mem::take(&mut self.pending_dropped);
        let mut out = Vec::new();
        for (port, m) in std::mem::take(&mut self.pending) {
            let mut v: Vec<SampleEvent> = m
                .into_values()
                .map(|s| SampleEvent {
                    port,
                    ip: s.ip,
                    mac: s.mac,
                    count: s.count,
                    blacklisted: s.blacklisted,
                    first_seen: s.first_seen,
                    last_seen: s.last_seen,
                })
                .collect();
            v.sort_by(|a, b| (b.count, a.ip, a.mac).cmp(&(a.count, b.ip, b.mac)));
            out.extend(v);
        }
        out.sort_by(|a, b| (a.port, b.count, a.ip, a.mac).cmp(&(b.port, a.count, b.ip, b.mac)));
        (dropped, out)
    }

    /// Put back deltas that could not be sent.
    pub fn merge(&mut self, dropped: u64, events: Vec<SampleEvent>) {
        self.pending_dropped = self.pending_dropped.saturating_add(dropped);
        for e in events {
            let key = (e.ip, e.mac);
            let port = self.pending.entry(e.port).or_default();
            if let Some(s) = port.get_mut(&key) {
                s.count = s.count.saturating_add(e.count);
                s.blacklisted = s.blacklisted.saturating_add(e.blacklisted);
                if e.first_seen < s.first_seen {
                    s.first_seen = e.first_seen;
                }
                if e.last_seen > s.last_seen {
                    s.last_seen = e.last_seen;
                }
                continue;
            }
            if port.len() >= self.max_sources {
                if let Some(k) = port
                    .iter()
                    .min_by_key(|(_, s)| s.last_seen)
                    .map(|(k, _)| *k)
                {
                    port.remove(&k);
                    self.pending_dropped = self.pending_dropped.saturating_add(1);
                }
            }
            if port.len() < self.max_sources {
                port.insert(
                    key,
                    Source {
                        ip: e.ip,
                        mac: e.mac,
                        count: e.count,
                        blacklisted: e.blacklisted,
                        first_seen: e.first_seen,
                        last_seen: e.last_seen,
                    },
                );
            } else {
                self.pending_dropped = self.pending_dropped.saturating_add(1);
            }
        }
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

    #[test]
    fn take_merge_pending_leaves_aggregate() {
        let t0: DateTime<Utc> = "2026-12-09T00:00:00Z".parse().unwrap();
        let mut s = Samples::new(100, Duration::from_secs(3600));
        s.record(&ev(80, [1, 1, 1, 1], None), t0);
        assert_eq!(s.take(), (0, vec![])); // not live
        s.set_live(true);
        s.record(&ev(80, [1, 1, 1, 1], None), t0);
        s.record(
            &ev(80, [1, 1, 1, 1], None),
            t0 + chrono::Duration::seconds(1),
        );
        s.record(&ev(80, [2, 2, 2, 2], None), t0);
        let (dropped, events) = s.take();
        assert_eq!(dropped, 0);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].count, 2);
        // Aggregate still has the pre-live + live counts.
        assert_eq!(s.list(Some(80)).len(), 2);
        assert_eq!(
            s.list(Some(80))
                .iter()
                .find(|(_, x)| x.ip == Ipv4Addr::new(1, 1, 1, 1))
                .unwrap()
                .1
                .count,
            3
        );
        s.merge(dropped, events);
        let (d2, v2) = s.take();
        assert_eq!(d2, 0);
        assert_eq!(v2.len(), 2);
        s.set_live(false);
        assert_eq!(s.take(), (0, vec![]));
    }
}

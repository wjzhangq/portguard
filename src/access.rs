//! In-memory store of sampled access events (blacklist drop, whitelist
//! accept / miss) reported to the remote server (protocol.md 7.6).
//! Drained on every stats tick; data is lost on restart by design.

use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use crate::nflog::{Event, LogKind};
use crate::remote::msg::{AccessEvent, AccessKind};
use crate::types::{Mac, Net};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Agg {
    samples: u64,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

type Key = (AccessKind, Ipv4Addr, Option<Mac>);

#[derive(Debug)]
pub struct AccessLog {
    /// Max distinct (kind, ip, mac) keys per port between two drains.
    pub max_per_port: usize,
    /// Kernel log rate (packets/s) reported with each event.
    pub sample_rate: u32,
    /// Gateway MACs (detected and configured); reported as no MAC.
    pub gateways: Vec<Mac>,
    /// Docker bridge subnets whose sources are ignored.
    pub ignored_nets: Vec<Net>,
    /// New keys rejected because their port was full.
    dropped: u64,
    ports: BTreeMap<u16, HashMap<Key, Agg>>,
}

/// Access kind of a log kind; `None` for monitor samples.
pub fn access_kind(k: LogKind) -> Option<AccessKind> {
    match k {
        LogKind::BlacklistDrop => Some(AccessKind::BlacklistDrop),
        LogKind::WhitelistAccept => Some(AccessKind::WhitelistAccept),
        LogKind::WhitelistMiss => Some(AccessKind::WhitelistMiss),
        LogKind::Sample | LogKind::SampleBlacklist => None,
    }
}

impl AccessLog {
    pub fn new(max_per_port: usize, sample_rate: u32) -> Self {
        Self {
            max_per_port,
            sample_rate,
            gateways: Vec::new(),
            ignored_nets: Vec::new(),
            dropped: 0,
            ports: BTreeMap::new(),
        }
    }

    /// Count one event. Monitor samples and Docker-internal sources are ignored.
    pub fn record(&mut self, e: &Event, now: DateTime<Utc>) {
        let Some(kind) = access_kind(e.kind) else {
            return;
        };
        if self.ignored_nets.iter().any(|n| n.contains(e.src)) {
            return;
        }
        let mac = e.mac.filter(|m| !self.gateways.contains(m));
        let port = self.ports.entry(e.port).or_default();
        let key = (kind, e.src, mac);
        if let Some(a) = port.get_mut(&key) {
            a.samples += 1;
            a.last_seen = now;
        } else if port.len() < self.max_per_port {
            port.insert(
                key,
                Agg {
                    samples: 1,
                    first_seen: now,
                    last_seen: now,
                },
            );
        } else {
            self.dropped += 1;
        }
    }

    /// Drain all events and the dropped count. Events are sorted by port,
    /// then by samples descending.
    pub fn take(&mut self) -> (u64, Vec<AccessEvent>) {
        let dropped = std::mem::take(&mut self.dropped);
        let rate = self.sample_rate;
        let mut out = Vec::new();
        for (port, m) in std::mem::take(&mut self.ports) {
            let mut v: Vec<AccessEvent> = m
                .into_iter()
                .map(|((kind, ip, mac), a)| AccessEvent {
                    port,
                    kind,
                    ip,
                    mac,
                    samples: a.samples,
                    sample_rate: rate,
                    first_seen: a.first_seen,
                    last_seen: a.last_seen,
                })
                .collect();
            v.sort_by(|a, b| {
                (b.samples, a.kind, a.ip, a.mac).cmp(&(a.samples, b.kind, b.ip, b.mac))
            });
            out.extend(v);
        }
        (dropped, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    fn ev(port: u16, ip: [u8; 4], mac: Option<&str>, kind: LogKind) -> Event {
        Event {
            port,
            src: ip.into(),
            mac: mac.map(|m| m.parse().unwrap()),
            kind,
        }
    }

    #[test]
    fn aggregates_and_drains() {
        let mut log = AccessLog::new(100, 5);
        let later = t0() + chrono::Duration::seconds(3);
        log.record(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        log.record(&ev(80, [1, 1, 1, 2], None, LogKind::BlacklistDrop), t0());
        log.record(&ev(80, [1, 1, 1, 2], None, LogKind::BlacklistDrop), later);
        log.record(&ev(80, [1, 1, 1, 2], None, LogKind::WhitelistMiss), t0());
        log.record(&ev(22, [2, 2, 2, 2], None, LogKind::WhitelistAccept), t0());
        // Monitor samples belong to `Samples`.
        log.record(&ev(80, [3, 3, 3, 3], None, LogKind::Sample), t0());
        log.record(&ev(80, [3, 3, 3, 3], None, LogKind::SampleBlacklist), t0());

        let (dropped, v) = log.take();
        assert_eq!(dropped, 0);
        assert_eq!(v.len(), 4);
        assert_eq!((v[0].port, v[0].kind), (22, AccessKind::WhitelistAccept));
        assert_eq!((v[1].port, v[1].ip), (80, Ipv4Addr::new(1, 1, 1, 2)));
        assert_eq!(v[1].kind, AccessKind::BlacklistDrop);
        assert_eq!((v[1].samples, v[1].sample_rate), (2, 5));
        assert_eq!((v[1].first_seen, v[1].last_seen), (t0(), later));
        assert!(v[2..].iter().all(|e| e.samples == 1));

        // Draining empties the store.
        assert_eq!(log.take(), (0, vec![]));
    }

    #[test]
    fn gateway_and_docker_filters() {
        let mut log = AccessLog::new(100, 5);
        log.gateways = vec!["00:00:5e:00:01:01".parse().unwrap()];
        log.ignored_nets = vec!["172.17.0.0/16".parse().unwrap()];
        let gw = Some("00:00:5e:00:01:01");
        let host = Some("aa:bb:cc:dd:ee:ff");
        log.record(&ev(80, [8, 8, 8, 8], gw, LogKind::BlacklistDrop), t0());
        log.record(&ev(80, [9, 9, 9, 9], host, LogKind::BlacklistDrop), t0());
        log.record(&ev(80, [172, 17, 0, 4], None, LogKind::BlacklistDrop), t0());
        let (_, v) = log.take();
        assert_eq!(v.len(), 2);
        let mac_of = |ip: [u8; 4]| v.iter().find(|e| e.ip == Ipv4Addr::from(ip)).unwrap().mac;
        assert_eq!(mac_of([8, 8, 8, 8]), None);
        assert_eq!(mac_of([9, 9, 9, 9]), host.map(|m| m.parse().unwrap()));
    }

    #[test]
    fn per_port_cap_counts_dropped() {
        let mut log = AccessLog::new(2, 5);
        for last in 1..=4u8 {
            log.record(
                &ev(80, [10, 0, 0, last], None, LogKind::WhitelistMiss),
                t0(),
            );
        }
        // Existing keys keep counting when the port is full.
        log.record(&ev(80, [10, 0, 0, 1], None, LogKind::WhitelistMiss), t0());
        // The cap is per port.
        log.record(&ev(81, [10, 0, 0, 9], None, LogKind::WhitelistMiss), t0());
        let (dropped, v) = log.take();
        assert_eq!(dropped, 2);
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].ip, v[0].samples), (Ipv4Addr::new(10, 0, 0, 1), 2));
        // The dropped counter resets on take.
        assert_eq!(log.take().0, 0);
    }
}

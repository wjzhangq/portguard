//! In-memory store of sampled access events (blacklist drop, whitelist
//! accept / miss) reported to the remote server (protocol.md 7.6).
//! Events are recorded only while a remote session is live; drained on
//! every stats tick. Data is lost on restart and while disconnected.
//!
//! Independently of the remote session, the latest access (time and source
//! IP) per port is kept for `ports_report` (protocol.md 7.1); it is never
//! drained.

use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use crate::nflog::{Event, LogKind};
use crate::remote::msg::{AccessEvent, AccessKind};
use crate::types::{Mac, Net};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Agg {
    samples: u64,
    sample_rate: u32,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

type Key = (AccessKind, Ipv4Addr, Option<Mac>);

#[derive(Debug)]
pub struct AccessLog {
    /// Max distinct (kind, ip, mac) keys per port between two drains.
    pub max_per_port: usize,
    /// Kernel log rate (packets/s per rule) stamped on new keys.
    pub sample_rate: u32,
    /// Gateway MACs (detected and configured); reported as no MAC.
    pub gateways: Vec<Mac>,
    /// Docker bridge subnets whose sources are ignored.
    pub ignored_nets: Vec<Net>,
    /// When false, [`AccessLog::record`] is a no-op (no remote session).
    live: bool,
    /// New keys rejected / NFLOG overruns since the last drain.
    dropped: u64,
    /// NFLOG socket overruns only (via [`AccessLog::add_dropped`]), for
    /// `sampling_health`; independent of key-eviction increments to `dropped`.
    overruns: u64,
    ports: BTreeMap<u16, HashMap<Key, Agg>>,
    /// Latest logged access per port (any kind, including monitor samples).
    last: BTreeMap<u16, (DateTime<Utc>, Ipv4Addr)>,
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
            live: false,
            dropped: 0,
            overruns: 0,
            ports: BTreeMap::new(),
            last: BTreeMap::new(),
        }
    }

    /// Remember `e` as the latest access to its port. Applies to every log
    /// kind and does not depend on the remote session; Docker-internal
    /// sources are skipped.
    pub fn touch(&mut self, e: &Event, now: DateTime<Utc>) {
        if self.ignored_nets.iter().any(|n| n.contains(e.src)) {
            return;
        }
        let v = self.last.entry(e.port).or_insert((now, e.src));
        if now >= v.0 {
            *v = (now, e.src);
        }
    }

    /// Latest access (time, source IP) to `port`, if any was logged.
    pub fn last_access(&self, port: u16) -> Option<(DateTime<Utc>, Ipv4Addr)> {
        self.last.get(&port).copied()
    }

    /// Forget latest-access entries for ports not accepted by `keep`.
    pub fn retain_last(&mut self, keep: impl Fn(u16) -> bool) {
        self.last.retain(|p, _| keep(*p));
    }

    /// Start (or resume) recording for a connected session. Clears any
    /// events accumulated while disconnected.
    pub fn set_live(&mut self, live: bool) {
        if live != self.live {
            self.clear();
        }
        self.live = live;
    }

    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Drop all events and the access-events dropped counter. Overruns for
    /// `sampling_health` are left for [`AccessLog::take_overruns`].
    pub fn clear(&mut self) {
        self.dropped = 0;
        self.ports.clear();
    }

    /// Count NFLOG socket overruns (or other unattributed losses).
    /// `overruns` always advances; `dropped` (for `access_events`) only
    /// while a remote session is live.
    pub fn add_dropped(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.overruns = self.overruns.saturating_add(n);
        if self.live {
            self.dropped = self.dropped.saturating_add(n);
        }
    }

    /// Drain NFLOG overrun count since the last call (for `sampling_health`).
    pub fn take_overruns(&mut self) -> u64 {
        std::mem::take(&mut self.overruns)
    }

    /// Count one event. No-op while disconnected, when `max_per_port` is 0,
    /// for monitor samples, or for Docker-internal sources.
    pub fn record(&mut self, e: &Event, now: DateTime<Utc>) {
        if !self.live || self.max_per_port == 0 {
            return;
        }
        let Some(kind) = access_kind(e.kind) else {
            return;
        };
        if self.ignored_nets.iter().any(|n| n.contains(e.src)) {
            return;
        }
        let mac = e.mac.filter(|m| !self.gateways.contains(m));
        let rate = self.sample_rate;
        let port = self.ports.entry(e.port).or_default();
        let key = (kind, e.src, mac);
        if let Some(a) = port.get_mut(&key) {
            a.samples += 1;
            a.last_seen = now;
            return;
        }
        if port.len() >= self.max_per_port {
            // LRU: evict the source seen least recently, like Samples.
            if let Some(k) = port
                .iter()
                .min_by_key(|(_, a)| a.last_seen)
                .map(|(k, _)| *k)
            {
                port.remove(&k);
            }
        }
        if port.len() < self.max_per_port {
            port.insert(
                key,
                Agg {
                    samples: 1,
                    sample_rate: rate,
                    first_seen: now,
                    last_seen: now,
                },
            );
        } else {
            self.dropped += 1;
        }
    }

    /// Put back events that could not be sent. Respects the per-port cap
    /// with LRU eviction; `dropped` is added to the counter.
    pub fn merge(&mut self, dropped: u64, events: Vec<AccessEvent>) {
        self.dropped = self.dropped.saturating_add(dropped);
        for e in events {
            let port = self.ports.entry(e.port).or_default();
            let key = (e.kind, e.ip, e.mac);
            if let Some(a) = port.get_mut(&key) {
                a.samples = a.samples.saturating_add(e.samples);
                if e.first_seen < a.first_seen {
                    a.first_seen = e.first_seen;
                }
                if e.last_seen > a.last_seen {
                    a.last_seen = e.last_seen;
                }
                continue;
            }
            if port.len() >= self.max_per_port {
                if let Some(k) = port
                    .iter()
                    .min_by_key(|(_, a)| a.last_seen)
                    .map(|(k, _)| *k)
                {
                    port.remove(&k);
                    self.dropped = self.dropped.saturating_add(1);
                }
            }
            if port.len() < self.max_per_port {
                port.insert(
                    key,
                    Agg {
                        samples: e.samples,
                        sample_rate: e.sample_rate,
                        first_seen: e.first_seen,
                        last_seen: e.last_seen,
                    },
                );
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
    }

    /// Drain all events and the dropped count. Events are sorted by port,
    /// then by samples descending.
    pub fn take(&mut self) -> (u64, Vec<AccessEvent>) {
        let dropped = std::mem::take(&mut self.dropped);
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
                    sample_rate: a.sample_rate,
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

    fn live_log(max: usize, rate: u32) -> AccessLog {
        let mut log = AccessLog::new(max, rate);
        log.set_live(true);
        log
    }

    #[test]
    fn aggregates_and_drains() {
        let mut log = live_log(100, 5);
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
        let mut log = live_log(100, 5);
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
    fn per_port_lru_when_full() {
        let mut log = live_log(2, 5);
        log.record(&ev(80, [10, 0, 0, 1], None, LogKind::WhitelistMiss), t0());
        log.record(
            &ev(80, [10, 0, 0, 2], None, LogKind::WhitelistMiss),
            t0() + chrono::Duration::seconds(1),
        );
        // Evicts the oldest (10.0.0.1) to make room.
        log.record(
            &ev(80, [10, 0, 0, 3], None, LogKind::WhitelistMiss),
            t0() + chrono::Duration::seconds(2),
        );
        // Existing keys keep counting.
        log.record(
            &ev(80, [10, 0, 0, 2], None, LogKind::WhitelistMiss),
            t0() + chrono::Duration::seconds(3),
        );
        // The cap is per port.
        log.record(&ev(81, [10, 0, 0, 9], None, LogKind::WhitelistMiss), t0());
        let (dropped, v) = log.take();
        assert_eq!(dropped, 0);
        assert_eq!(v.len(), 3);
        let ips: Vec<_> = v.iter().map(|e| e.ip).collect();
        assert!(ips.contains(&Ipv4Addr::new(10, 0, 0, 2)));
        assert!(ips.contains(&Ipv4Addr::new(10, 0, 0, 3)));
        assert!(ips.contains(&Ipv4Addr::new(10, 0, 0, 9)));
        assert!(!ips.contains(&Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            v.iter()
                .find(|e| e.ip == Ipv4Addr::new(10, 0, 0, 2))
                .unwrap()
                .samples,
            2
        );
    }

    #[test]
    fn offline_and_max_zero_are_noop() {
        let mut log = AccessLog::new(100, 5);
        log.record(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        assert_eq!(log.take(), (0, vec![]));
        let mut log = live_log(0, 5);
        log.record(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        assert_eq!(log.take(), (0, vec![]));
    }

    #[test]
    fn set_live_clears_and_merge_restores() {
        let mut log = live_log(100, 5);
        log.record(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        log.set_live(false);
        assert_eq!(log.take(), (0, vec![]));
        log.set_live(true);
        log.record(&ev(80, [1, 1, 1, 2], None, LogKind::BlacklistDrop), t0());
        let (dropped, events) = log.take();
        assert_eq!(events.len(), 1);
        log.merge(dropped, events);
        let (d2, v2) = log.take();
        assert_eq!(d2, 0);
        assert_eq!(v2.len(), 1);
        assert_eq!(v2[0].ip, Ipv4Addr::new(1, 1, 1, 2));
    }

    #[test]
    fn sample_rate_stamped_at_record() {
        let mut log = live_log(100, 5);
        log.record(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        log.sample_rate = 20;
        log.record(&ev(80, [1, 1, 1, 2], None, LogKind::BlacklistDrop), t0());
        let (_, v) = log.take();
        let r = |ip: [u8; 4]| {
            v.iter()
                .find(|e| e.ip == Ipv4Addr::from(ip))
                .unwrap()
                .sample_rate
        };
        assert_eq!(r([1, 1, 1, 1]), 5);
        assert_eq!(r([1, 1, 1, 2]), 20);
    }

    #[test]
    fn last_access_tracks_latest_regardless_of_session() {
        // Not live: events are not aggregated, but the latest access is kept.
        let mut log = AccessLog::new(100, 5);
        log.ignored_nets = vec!["172.17.0.0/16".parse().unwrap()];
        let later = t0() + chrono::Duration::seconds(5);
        assert_eq!(log.last_access(80), None);
        log.touch(&ev(80, [1, 1, 1, 1], None, LogKind::BlacklistDrop), t0());
        log.touch(&ev(80, [2, 2, 2, 2], None, LogKind::Sample), later);
        // Older events do not overwrite newer ones.
        log.touch(&ev(80, [3, 3, 3, 3], None, LogKind::WhitelistMiss), t0());
        // Docker-internal sources are ignored.
        log.touch(
            &ev(80, [172, 17, 0, 2], None, LogKind::BlacklistDrop),
            later + chrono::Duration::seconds(1),
        );
        log.touch(&ev(22, [4, 4, 4, 4], None, LogKind::WhitelistAccept), t0());
        assert_eq!(
            log.last_access(80),
            Some((later, Ipv4Addr::new(2, 2, 2, 2)))
        );
        // Draining access events keeps the latest access.
        log.set_live(true);
        log.clear();
        let _ = log.take();
        assert!(log.last_access(80).is_some());
        log.retain_last(|p| p == 22);
        assert_eq!(log.last_access(80), None);
        assert_eq!(log.last_access(22), Some((t0(), Ipv4Addr::new(4, 4, 4, 4))));
    }
}

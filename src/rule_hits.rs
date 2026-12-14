//! Whitelist rule hit times for remote `stats_report.rule_hits`.
//!
//! A snapshot of current whitelist targets is refreshed on each daemon tick;
//! NFLOG `WhitelistAccept` events match against that snapshot without locking
//! the config.

use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::nflog::{Event, LogKind};
use crate::proto::Target;
use crate::types::Mac;

/// One whitelist rule that accepted traffic since the last drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub port: u16,
    pub kind: &'static str,
    pub target: Target,
    pub last_hit: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub struct RuleHits {
    /// Port → whitelist targets (from the latest tick).
    rules: BTreeMap<u16, Vec<Target>>,
    /// Hits since the last [`RuleHits::take`].
    hits: BTreeMap<(u16, Target), DateTime<Utc>>,
}

impl RuleHits {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the whitelist snapshot used by [`RuleHits::record`].
    pub fn set_whitelist(&mut self, rules: BTreeMap<u16, Vec<Target>>) {
        self.rules = rules;
    }

    /// Match a whitelist-accept event against the snapshot and record hits.
    pub fn record(&mut self, e: &Event, now: DateTime<Utc>) {
        if e.kind != LogKind::WhitelistAccept {
            return;
        }
        let Some(list) = self.rules.get(&e.port) else {
            return;
        };
        for &t in list {
            if target_matches(t, e.src, e.mac) {
                self.hits.insert((e.port, t), now);
            }
        }
    }

    /// Drain hits since the last call, sorted by port then target.
    pub fn take(&mut self) -> Vec<RuleHit> {
        let hits = std::mem::take(&mut self.hits);
        hits.into_iter()
            .map(|((port, target), last_hit)| RuleHit {
                port,
                kind: "whitelist",
                target,
                last_hit,
            })
            .collect()
    }

    /// Put back hits that could not be sent. Keeps the later `last_hit` when
    /// the same `(port, target)` already exists.
    pub fn merge(&mut self, hits: Vec<RuleHit>) {
        for h in hits {
            self.hits
                .entry((h.port, h.target))
                .and_modify(|t| {
                    if h.last_hit > *t {
                        *t = h.last_hit;
                    }
                })
                .or_insert(h.last_hit);
        }
    }
}

fn target_matches(t: Target, ip: Ipv4Addr, mac: Option<Mac>) -> bool {
    match t {
        Target::Ip(n) => n.contains(ip),
        Target::Mac(m) => mac == Some(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Net;

    fn t0() -> DateTime<Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    fn ev(port: u16, ip: [u8; 4], mac: Option<&str>) -> Event {
        Event {
            port,
            src: ip.into(),
            mac: mac.map(|m| m.parse().unwrap()),
            kind: LogKind::WhitelistAccept,
        }
    }

    #[test]
    fn matches_ip_and_mac_rules() {
        let mut h = RuleHits::new();
        let ip: Net = "10.0.0.0/24".parse().unwrap();
        let mac: Mac = "aa:bb:cc:dd:ee:ff".parse().unwrap();
        h.set_whitelist(BTreeMap::from([(
            22,
            vec![Target::Ip(ip), Target::Mac(mac)],
        )]));
        h.record(&ev(22, [10, 0, 0, 5], Some("aa:bb:cc:dd:ee:ff")), t0());
        h.record(
            &ev(22, [10, 0, 0, 6], None),
            t0() + chrono::Duration::seconds(1),
        );
        h.record(&ev(22, [11, 0, 0, 1], None), t0()); // no match
        let v = h.take();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].target, Target::Ip(ip));
        assert_eq!(v[0].last_hit, t0() + chrono::Duration::seconds(1));
        assert_eq!(v[1].target, Target::Mac(mac));
        assert_eq!(v[1].kind, "whitelist");
        assert!(h.take().is_empty());
    }

    #[test]
    fn ignores_non_accept() {
        let mut h = RuleHits::new();
        h.set_whitelist(BTreeMap::from([(
            80,
            vec![Target::Ip("1.2.3.4".parse().unwrap())],
        )]));
        let mut e = ev(80, [1, 2, 3, 4], None);
        e.kind = LogKind::WhitelistMiss;
        h.record(&e, t0());
        assert!(h.take().is_empty());
    }

    #[test]
    fn merge_keeps_later_hit() {
        let ip: Net = "10.0.0.1".parse().unwrap();
        let mut h = RuleHits::new();
        h.merge(vec![RuleHit {
            port: 22,
            kind: "whitelist",
            target: Target::Ip(ip),
            last_hit: t0(),
        }]);
        h.merge(vec![RuleHit {
            port: 22,
            kind: "whitelist",
            target: Target::Ip(ip),
            last_hit: t0() + chrono::Duration::seconds(5),
        }]);
        let v = h.take();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].last_hit, t0() + chrono::Duration::seconds(5));
    }
}

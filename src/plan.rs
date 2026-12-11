//! Desired nftables state computed from the config. Pure data, no I/O, so
//! policy logic is testable without a kernel.

use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

use crate::types::{Config, Mac, Mode, Net, Rule};

/// One set element. Only expiry matters to the kernel; comments stay in the config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortPlan {
    pub mode: Mode,
    pub mac_only: bool,
    /// Whitelist entries in `deny` mode, blacklist entries otherwise.
    pub ips: BTreeMap<Net, Entry>,
    pub macs: BTreeMap<Mac, Entry>,
    /// NFLOG sampling in `monitor` mode: `Some(rate)` per second, 0 means
    /// unlimited; `None` means no log rules.
    pub sample: Option<u32>,
    /// Access event logging rate (packets/s) for x/w/m prefixes. `None` when
    /// disabled (no NFLOG group, no server, or rate is 0).
    pub access_rate: Option<u32>,
}

impl PortPlan {
    /// The IP rule is left out of the chain when only MAC rules count.
    pub fn has_ip_rule(&self) -> bool {
        !(self.mode == Mode::Deny && self.mac_only)
    }
}

/// First NFLOG group tried for samples; see `nflog::Listener::bind_any`.
pub const DEFAULT_NFLOG_GROUP: u16 = 100;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub ports: BTreeMap<u16, PortPlan>,
    /// NFLOG group the sampling log rules send to.
    pub nflog_group: u16,
}

impl Plan {
    /// Managed ports are configured, protected and currently listening ports.
    /// Entries already expired at `now` are left out.
    pub fn build(cfg: &Config, listening: &[u16], now: DateTime<Utc>) -> Result<Plan> {
        let mut ports = BTreeMap::new();
        let all = cfg
            .ports
            .keys()
            .chain(&cfg.protected_ports)
            .chain(listening);
        for &port in all {
            if port == 0 || ports.contains_key(&port) {
                continue;
            }
            let mode = cfg.port_mode(port);
            let pc = cfg.ports.get(&port);
            let rules: &[Rule] = match pc {
                Some(p) if mode == Mode::Deny => &p.whitelist,
                Some(p) => &p.blacklist,
                None => &[],
            };
            let mac_only = mode == Mode::Deny && pc.is_some_and(|p| p.mac_only);
            let mut pp = PortPlan {
                mode,
                mac_only,
                ips: BTreeMap::new(),
                macs: BTreeMap::new(),
                sample: (mode == Mode::Monitor).then_some(cfg.sample.rate),
                access_rate: None,
            };
            for r in rules {
                if r.expires_at.is_some_and(|t| t <= now) {
                    continue;
                }
                let e = Entry {
                    expires_at: r.expires_at,
                };
                if let Some(ip) = r.ip {
                    if let Some(other) = pp.ips.keys().find(|o| o.overlaps(&ip)) {
                        bail!("ports.{port}: {ip} overlaps {other}, nftables interval sets do not allow overlaps");
                    }
                    pp.ips.insert(ip, e);
                } else if let Some(mac) = r.mac {
                    pp.macs.insert(mac, e);
                }
            }
            ports.insert(port, pp);
        }
        Ok(Plan {
            ports,
            nflog_group: DEFAULT_NFLOG_GROUP,
        })
    }

    /// Same ports with the same mode / mac_only: chains are identical and
    /// only set elements differ.
    pub fn same_shape(&self, other: &Plan) -> bool {
        self.nflog_group == other.nflog_group
            && self.ports.len() == other.ports.len()
            && self
                .ports
                .iter()
                .zip(&other.ports)
                .all(|((pa, a), (pb, b))| {
                    pa == pb
                        && a.mode == b.mode
                        && a.mac_only == b.mac_only
                        && a.sample == b.sample
                        && a.access_rate == b.access_rate
                })
    }

    /// Drop entries that expired by `now` (the kernel already removed them).
    pub fn without_expired(&self, now: DateTime<Utc>) -> Plan {
        let mut p = self.clone();
        for pp in p.ports.values_mut() {
            pp.ips.retain(|_, e| e.expires_at.map_or(true, |t| t > now));
            pp.macs
                .retain(|_, e| e.expires_at.map_or(true, |t| t > now));
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    fn now() -> DateTime<Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    const CFG: &str = r#"
default_mode: monitor
ports:
  3306:
    mode: deny
    whitelist: [{ ip: 10.0.0.0/24 }, { mac: aa:bb:cc:dd:ee:ff }]
  5900:
    mode: deny
    mac_only: true
    whitelist: [{ mac: 11:22:33:44:55:66 }]
  8080:
    blacklist:
      - { ip: 203.0.113.7, expires_at: 2026-12-10T00:00:00Z }
      - { ip: 203.0.113.9 }
"#;

    #[test]
    fn build_ports_and_modes() {
        let (c, _) = parse(CFG, now()).unwrap();
        let p = Plan::build(&c, &[80, 3306, 0], now()).unwrap();
        assert_eq!(
            p.ports.keys().copied().collect::<Vec<_>>(),
            vec![22, 80, 3306, 5900, 8080]
        );
        assert_eq!(p.ports[&22].mode, Mode::Allow);
        assert_eq!(p.ports[&80].mode, Mode::Monitor);
        assert_eq!(
            (p.ports[&3306].ips.len(), p.ports[&3306].macs.len()),
            (1, 1)
        );
        assert!(p.ports[&3306].has_ip_rule());
        assert!(!p.ports[&5900].has_ip_rule());
        assert_eq!(p.ports[&8080].ips.len(), 2);
    }

    #[test]
    fn expiry_and_shape() {
        let (c, _) = parse(CFG, now()).unwrap();
        let p = Plan::build(&c, &[], now()).unwrap();
        let later: DateTime<Utc> = "2026-12-11T00:00:00Z".parse().unwrap();
        assert_eq!(
            Plan::build(&c, &[], later).unwrap().ports[&8080].ips.len(),
            1
        );
        let pruned = p.without_expired(later);
        assert_eq!(pruned.ports[&8080].ips.len(), 1);
        assert!(p.same_shape(&pruned));
        assert!(!p.same_shape(&Plan::build(&c, &[443], now()).unwrap()));
        let mut c2 = c.clone();
        c2.ports.get_mut(&3306).unwrap().mode = Some(Mode::Allow);
        c2.ports.get_mut(&3306).unwrap().whitelist.clear();
        assert!(!p.same_shape(&Plan::build(&c2, &[], now()).unwrap()));
    }

    #[test]
    fn overlap_rejected() {
        let y = "ports: {80: {mode: deny, whitelist: [{ip: 10.0.0.0/24}, {ip: 10.0.0.5}]}}";
        let (c, _) = parse(y, now()).unwrap();
        let e = Plan::build(&c, &[], now()).unwrap_err().to_string();
        assert!(e.contains("overlaps"), "{e}");
    }
}

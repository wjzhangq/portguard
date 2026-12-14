//! Conversion between the local config and the protocol `Policy`.
//!
//! - `policy_of`: local Config (+ pgctl sampling overrides) -> Policy, for
//!   `snapshot` / `reload` ops.
//! - `apply_sync`: a full Policy from `sync` -> local Config, committed
//!   atomically through `State::commit`.

use super::msg::{Policy, PolicyPort, PolicyRule, PolicySample, PolicySampling};
use crate::backend::Backend;
use crate::ops::{any_match, Core, Sys};
use crate::proto::{coded, ErrorCode};
use crate::types::{Config, Mac, Mode, PortConfig, Rule, SampleCtl};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

/// Longest rule comment accepted from the server, in bytes.
pub const MAX_COMMENT: usize = 256;
/// Most rules accepted per list of one port.
pub const MAX_RULES: usize = 10000;

/// Build the Policy the daemon currently enforces. Runtime pgctl sampling
/// overrides win over `ports.N.sampling`, as in `build_plan`.
pub fn policy_of(config: &Config, sampling: &BTreeMap<u16, SampleCtl>) -> Policy {
    let mut ports: BTreeMap<u16, PolicyPort> = config
        .ports
        .iter()
        .map(|(port, pc)| {
            let p = PolicyPort {
                port: *port,
                mode: pc.mode,
                mac_only: pc.mac_only,
                whitelist: pc.whitelist.iter().map(to_policy_rule).collect(),
                blacklist: pc.blacklist.iter().map(to_policy_rule).collect(),
                sampling: pc.sampling.map(to_policy_sampling),
            };
            (*port, p)
        })
        .collect();
    for (port, ctl) in sampling {
        ports
            .entry(*port)
            .or_insert_with(|| PolicyPort {
                port: *port,
                mode: None,
                mac_only: false,
                whitelist: vec![],
                blacklist: vec![],
                sampling: None,
            })
            .sampling = Some(to_policy_sampling(*ctl));
    }
    Policy {
        default_mode: config.default_mode,
        gateway_macs: config.gateway_macs.clone(),
        sample: PolicySample {
            max_sources_per_port: config.sample.max_sources_per_port,
            max_age: config.sample.max_age.to_string(),
            rate: config.sample.rate,
            access_rate: config.sample.access_rate,
        },
        ports: ports.into_values().collect(),
    }
}

fn to_policy_sampling(s: SampleCtl) -> PolicySampling {
    PolicySampling {
        enabled: s.enabled,
        rate: s.rate,
    }
}

fn to_sample_ctl(s: PolicySampling) -> SampleCtl {
    SampleCtl {
        enabled: s.enabled,
        rate: s.rate,
    }
}

fn to_policy_rule(r: &Rule) -> PolicyRule {
    PolicyRule {
        ip: r.ip,
        mac: r.mac,
        comment: r.comment.clone(),
        expires_at: r.expires_at,
    }
}

fn to_rule(r: &PolicyRule) -> Rule {
    Rule {
        ip: r.ip,
        mac: r.mac,
        comment: r.comment.clone(),
        expires_at: r.expires_at,
    }
}

fn invalid(msg: String) -> anyhow::Error {
    coded(ErrorCode::InvalidArgument, msg)
}

/// Check one rule list from the server: size, comment length, gateway MACs.
fn check_list(port: u16, kind: &str, list: &[PolicyRule], gw: &BTreeSet<Mac>) -> Result<()> {
    if list.len() > MAX_RULES {
        return Err(invalid(format!(
            "port {port}: {kind} has {} rules, at most {MAX_RULES} allowed",
            list.len()
        )));
    }
    for r in list {
        if r.comment.as_ref().is_some_and(|c| c.len() > MAX_COMMENT) {
            return Err(invalid(format!(
                "port {port}: {kind} comment longer than {MAX_COMMENT} bytes"
            )));
        }
        if let Some(mac) = r.mac.filter(|m| gw.contains(m)) {
            return Err(invalid(format!(
                "port {port}: {kind} contains gateway MAC {mac}"
            )));
        }
    }
    Ok(())
}

/// Effective policy of one port, used to find ports whose policy changed.
fn effective(c: &Config, port: u16) -> (Mode, bool, &[Rule], &[Rule]) {
    let pc = c.ports.get(&port);
    (
        c.port_mode(port),
        pc.is_some_and(|p| p.mac_only),
        pc.map_or(&[][..], |p| &p.whitelist),
        pc.map_or(&[][..], |p| &p.blacklist),
    )
}

/// Apply a full Policy from `sync`. Local-only fields (server, socket,
/// groups, log_level, protected_ports) are kept; everything else is replaced.
/// The commit goes through `State::commit`, so it is atomic and gets the
/// load-time checks. Unless `keep_established`, connections the new policy
/// rejects are cut on every port whose policy changed.
/// Returns (warnings, messages).
pub fn apply_sync<B: Backend, S: Sys>(
    core: &mut Core<B, S>,
    policy: Policy,
    keep_established: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut gw: BTreeSet<Mac> = core.gateways().into_iter().collect();
    gw.extend(policy.gateway_macs.iter().copied());
    for p in &policy.ports {
        check_list(p.port, "whitelist", &p.whitelist, &gw)?;
        check_list(p.port, "blacklist", &p.blacklist, &gw)?;
    }
    let max_age: humantime::Duration = policy.sample.max_age.parse().map_err(|e| {
        invalid(format!(
            "invalid sample.max_age {:?}: {e}",
            policy.sample.max_age
        ))
    })?;

    let old = (!keep_established).then(|| core.state.config.clone());
    let ports: BTreeMap<u16, PortConfig> = policy
        .ports
        .iter()
        .map(|p| {
            let pc = PortConfig {
                mode: p.mode,
                mac_only: p.mac_only,
                whitelist: p.whitelist.iter().map(to_rule).collect(),
                blacklist: p.blacklist.iter().map(to_rule).collect(),
                sampling: p.sampling.map(to_sample_ctl),
            };
            (p.port, pc)
        })
        .collect();
    let synced: Vec<u16> = ports
        .iter()
        .filter(|(_, p)| p.sampling.is_some())
        .map(|(k, _)| *k)
        .collect();

    let warnings = core.guarded(|s| {
        // Sampling from sync replaces pgctl runtime overrides on those ports.
        let backup: Vec<(u16, SampleCtl)> = synced
            .iter()
            .filter_map(|p| s.sampling.remove(p).map(|c| (*p, c)))
            .collect();
        let r = s.commit(|c| {
            c.default_mode = policy.default_mode;
            c.gateway_macs = policy.gateway_macs.clone();
            c.sample.max_sources_per_port = policy.sample.max_sources_per_port;
            c.sample.max_age = max_age;
            c.sample.rate = policy.sample.rate;
            c.sample.access_rate = policy.sample.access_rate;
            c.ports = ports;
            Ok(())
        });
        if r.is_err() {
            s.sampling.extend(backup);
        }
        r
    })?;

    let mut msgs = Vec::new();
    if let Some(old) = old {
        // `cut` needs `&mut core`, so compare against a snapshot of the new config.
        let new = core.state.config.clone();
        let mut all: BTreeSet<u16> = old.ports.keys().chain(new.ports.keys()).copied().collect();
        all.extend(core.state.listening.iter().copied());
        for port in all {
            let eff = effective(&new, port);
            if eff == effective(&old, port) {
                continue;
            }
            let (mode, _, wl, bl) = eff;
            let m = if mode == Mode::Deny {
                core.cut(port, |c, arp| !any_match(wl, c, arp))
            } else {
                core.cut(port, |c, arp| any_match(bl, c, arp))
            };
            msgs.push(format!("port {port}: {m}"));
        }
    }
    Ok((warnings, msgs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ChainCounters, MemoryBackend};
    use crate::conntrack::{Conn, TCP};
    use crate::procfs::{PortOwner, Protos};
    use crate::samples::Samples;
    use crate::state::State;
    use crate::types::Net;
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const GW: Mac = Mac([0, 0, 0x5e, 0, 1, 1]);
    const CFG: &str = "default_mode: monitor\nports:\n  3306:\n    mode: deny\n    whitelist: [{ ip: 10.0.0.1 }]\n";

    #[derive(Default)]
    struct FakeSys {
        conns: Vec<Conn>,
        killed: RefCell<Vec<Conn>>,
    }

    impl Sys for FakeSys {
        fn listening(&self) -> BTreeMap<u16, Protos> {
            BTreeMap::from([(
                80,
                Protos {
                    tcp: true,
                    udp: false,
                    binds: vec![],
                },
            )])
        }
        fn conns(&self) -> Result<Vec<Conn>> {
            Ok(self.conns.clone())
        }
        fn kill(&self, c: &Conn) -> Result<()> {
            self.killed.borrow_mut().push(*c);
            Ok(())
        }
        fn arp(&self) -> Vec<(Ipv4Addr, Mac)> {
            vec![]
        }
        fn gateway_macs(&self) -> Vec<Mac> {
            vec![GW]
        }
        fn docker_nets(&self) -> Vec<Net> {
            vec![]
        }
        fn counters(&self) -> Result<BTreeMap<u16, ChainCounters>> {
            Ok(BTreeMap::new())
        }
        fn owners(&self, _: Option<u16>) -> Vec<PortOwner> {
            vec![]
        }
    }

    fn conn(src: [u8; 4], dport: u16) -> Conn {
        Conn {
            proto: TCP,
            src: src.into(),
            dst: [10, 0, 0, 100].into(),
            sport: 40000,
            dport,
        }
    }

    fn setup(sys: FakeSys) -> (tempfile::TempDir, Core<MemoryBackend, FakeSys>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, CFG).unwrap();
        let (state, _) = State::start(path, MemoryBackend::default(), vec![80], Some(100)).unwrap();
        let samples = Arc::new(Mutex::new(Samples::new(100, Duration::from_secs(3600))));
        let mut core = Core::new(state, sys, samples);
        core.tick();
        (dir, core)
    }

    fn rule_ip(s: &str) -> PolicyRule {
        PolicyRule {
            ip: Some(s.parse().unwrap()),
            mac: None,
            comment: None,
            expires_at: None,
        }
    }

    fn port(port: u16, mode: Mode, whitelist: Vec<PolicyRule>) -> PolicyPort {
        PolicyPort {
            port,
            mode: Some(mode),
            mac_only: false,
            whitelist,
            blacklist: vec![],
            sampling: None,
        }
    }

    fn policy(ports: Vec<PolicyPort>) -> Policy {
        Policy {
            default_mode: Mode::Allow,
            gateway_macs: vec![],
            sample: PolicySample {
                max_sources_per_port: 500,
                max_age: "1day".into(),
                rate: 50,
                access_rate: 5,
            },
            ports,
        }
    }

    #[test]
    fn policy_of_round_trip_and_override() {
        let (_d, core) = setup(FakeSys::default());
        let p = policy_of(&core.state.config, &BTreeMap::new());
        assert_eq!(p.default_mode, Mode::Monitor);
        assert_eq!(p.ports.len(), 1);
        assert_eq!(p.ports[0].whitelist, vec![rule_ip("10.0.0.1")]);
        let over = BTreeMap::from([(
            9000,
            SampleCtl {
                enabled: false,
                rate: None,
            },
        )]);
        let p = policy_of(&core.state.config, &over);
        let s = p
            .ports
            .iter()
            .find(|x| x.port == 9000)
            .unwrap()
            .sampling
            .unwrap();
        assert!(!s.enabled);
    }

    #[test]
    fn sync_replaces_policy_keeps_local_fields() {
        let (_d, mut core) = setup(FakeSys::default());
        let socket = core.state.config.socket.clone();
        let p = policy(vec![port(
            8080,
            Mode::Deny,
            vec![rule_ip("192.168.1.0/24")],
        )]);
        let (w, _) = apply_sync(&mut core, p.clone(), true).unwrap();
        assert!(w.is_empty(), "{w:?}");
        let c = &core.state.config;
        assert_eq!(c.default_mode, Mode::Allow);
        assert_eq!(c.sample.rate, 50);
        assert!(!c.ports.contains_key(&3306));
        assert_eq!(c.socket, socket);
        assert_eq!(policy_of(c, &core.state.sampling), p);
    }

    #[test]
    fn protected_port_deny_reset_to_allow() {
        let (_d, mut core) = setup(FakeSys::default());
        let (w, _) =
            apply_sync(&mut core, policy(vec![port(22, Mode::Deny, vec![])]), true).unwrap();
        assert!(w.iter().any(|x| x.contains("reset to allow")), "{w:?}");
        assert_eq!(core.state.config.port_mode(22), Mode::Allow);
    }

    #[test]
    fn rejects_gateway_mac_and_keeps_old() {
        let (_d, mut core) = setup(FakeSys::default());
        let mut pp = port(8080, Mode::Deny, vec![]);
        pp.whitelist.push(PolicyRule {
            ip: None,
            mac: Some(GW),
            comment: None,
            expires_at: None,
        });
        let e = apply_sync(&mut core, policy(vec![pp]), true).unwrap_err();
        assert!(e.to_string().contains("gateway MAC"), "{e}");
        assert!(core.state.config.ports.contains_key(&3306));
    }

    #[test]
    fn rejects_long_comment_and_too_many_rules() {
        let (_d, mut core) = setup(FakeSys::default());
        let mut r = rule_ip("10.0.0.2");
        r.comment = Some("x".repeat(MAX_COMMENT + 1));
        let e = apply_sync(
            &mut core,
            policy(vec![port(8080, Mode::Deny, vec![r])]),
            true,
        );
        assert!(e.unwrap_err().to_string().contains("comment longer"));
        let many = (0..=MAX_RULES as u32)
            .map(|i| rule_ip(&Ipv4Addr::from(0x0a00_0000 + i).to_string()))
            .collect();
        let e = apply_sync(&mut core, policy(vec![port(8080, Mode::Deny, many)]), true);
        assert!(e.unwrap_err().to_string().contains("at most"));
        assert_eq!(core.state.config.default_mode, Mode::Monitor);
    }

    #[test]
    fn backend_failure_keeps_old_policy() {
        let (_d, mut core) = setup(FakeSys::default());
        core.state.backend.fail = true;
        let r = apply_sync(
            &mut core,
            policy(vec![port(8080, Mode::Deny, vec![])]),
            true,
        );
        assert!(r.is_err());
        assert_eq!(core.state.config.default_mode, Mode::Monitor);
        assert!(core.state.config.ports.contains_key(&3306));
    }

    #[test]
    fn deny_sync_cuts_unless_keep_established() {
        let sys = || FakeSys {
            conns: vec![conn([192, 168, 1, 5], 80), conn([10, 0, 0, 9], 80)],
            ..Default::default()
        };
        let p = policy(vec![port(80, Mode::Deny, vec![rule_ip("10.0.0.9")])]);
        let (_d, mut core) = setup(sys());
        let (_, m) = apply_sync(&mut core, p.clone(), false).unwrap();
        assert!(
            m.contains(&"port 80: closed 1 established connection(s)".to_string()),
            "{m:?}"
        );
        let killed = core.sys.killed.borrow();
        assert_eq!(killed.len(), 1);
        assert_eq!(killed[0].src, Ipv4Addr::new(192, 168, 1, 5));
        drop(killed);
        let (_d2, mut core) = setup(sys());
        let (_, m) = apply_sync(&mut core, p, true).unwrap();
        assert!(m.is_empty());
        assert!(core.sys.killed.borrow().is_empty());
    }
}

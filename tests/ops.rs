//! Command-logic tests: Core + MemoryBackend + a fake system, no root needed.

use anyhow::Result;
use portguard::backend::{Backend, ChainCounters, MemoryBackend};
use portguard::conntrack::{Conn, TCP};
use portguard::ops::{Caller, Core, Sys};
use portguard::procfs::{PortOwner, ProcInfo, Protos};
use portguard::proto::*;
use portguard::samples::Samples;
use portguard::state::State;
use portguard::types::{Mac, Mode, Net};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct FakeSys {
    conns: Vec<Conn>,
    killed: RefCell<Vec<Conn>>,
    arp: Vec<(Ipv4Addr, Mac)>,
    gateways: Vec<Mac>,
    docker_nets: Vec<Net>,
    counters: RefCell<BTreeMap<u16, ChainCounters>>,
    owners: Vec<PortOwner>,
    /// Port 80 stops listening while set.
    closed: std::cell::Cell<bool>,
    /// Names passed to each `find_procs` call.
    find_calls: RefCell<Vec<Vec<String>>>,
}

impl Sys for FakeSys {
    fn listening(&self) -> BTreeMap<u16, Protos> {
        if self.closed.get() {
            return BTreeMap::new();
        }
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
        self.arp.clone()
    }
    fn gateway_macs(&self) -> Vec<Mac> {
        self.gateways.clone()
    }
    fn counters(&self) -> Result<BTreeMap<u16, ChainCounters>> {
        Ok(self.counters.borrow().clone())
    }
    fn owners(&self, port: Option<u16>) -> Vec<PortOwner> {
        self.owners
            .iter()
            .filter(|o| port.map_or(true, |p| p == o.port))
            .cloned()
            .collect()
    }
    fn docker_nets(&self) -> Vec<Net> {
        self.docker_nets.clone()
    }
    fn find_procs(&self, names: &[String]) -> Vec<ProcFindResult> {
        self.find_calls.borrow_mut().push(names.to_vec());
        names
            .iter()
            .map(|n| ProcFindResult {
                name: n.clone(),
                procs: if n == "nginx" {
                    vec![FoundProcRow {
                        pid: 812,
                        ppid: 1,
                        name: "nginx".into(),
                        cmdline: "nginx: master process".into(),
                        container: None,
                        start_time: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
                    }]
                } else {
                    vec![]
                },
                truncated: false,
            })
            .collect()
    }
}

const CFG: &str =
    "default_mode: monitor\nports:\n  3306:\n    mode: deny\n    whitelist: [{ ip: 10.0.0.1 }]\n";
const GW: &str = "00:00:5e:00:01:01";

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
    core.tick(); // picks up gateway MACs
    (dir, core)
}

fn admin() -> Caller {
    Caller {
        uid: 0,
        user: "root".into(),
        level: Level::Admin,
        remote: false,
    }
}

fn ip(s: &str) -> Target {
    Target::Ip(s.parse().unwrap())
}

fn add(
    core: &mut Core<MemoryBackend, FakeSys>,
    port: u16,
    kind: ListKind,
    t: Target,
    force: bool,
) -> Response {
    let req = Request::ListAdd {
        port,
        kind,
        target: t,
        comment: None,
        ttl_secs: None,
        keep_established: false,
        force,
    };
    core.handle(&admin(), req)
}

#[test]
fn set_mode_rules() {
    let (_d, mut c) = setup(FakeSys {
        conns: vec![conn([192, 168, 1, 5], 8080), conn([10, 0, 0, 100], 8080)],
        ..Default::default()
    });
    let r = c.handle(
        &admin(),
        Request::SetMode {
            port: 22,
            mode: Mode::Deny,
            force: true,
            keep_established: false,
        },
    );
    assert!(!r.ok && r.error.unwrap().contains("protected"));
    // Empty whitelist in deny mode needs --force.
    let r = c.handle(
        &admin(),
        Request::SetMode {
            port: 8080,
            mode: Mode::Deny,
            force: false,
            keep_established: false,
        },
    );
    assert!(!r.ok && r.need_force);
    let r = c.handle(
        &admin(),
        Request::SetMode {
            port: 8080,
            mode: Mode::Deny,
            force: true,
            keep_established: false,
        },
    );
    assert!(r.ok, "{r:?}");
    assert_eq!(c.state.config.port_mode(8080), Mode::Deny);
    // The external connection is cut, the local one (src == dst) is not.
    assert_eq!(c.sys.killed.borrow().len(), 1);
    // Switching away from deny with a non-empty whitelist needs --force.
    let r = c.handle(
        &admin(),
        Request::SetMode {
            port: 3306,
            mode: Mode::Allow,
            force: false,
            keep_established: false,
        },
    );
    assert!(r.need_force && r.error.unwrap().contains("10.0.0.1"));
}

#[test]
fn whitelist_add_rm() {
    let mac: Mac = "aa:bb:cc:dd:ee:ff".parse().unwrap();
    let sys = FakeSys {
        conns: vec![conn([10, 0, 0, 1], 3306), conn([10, 0, 0, 2], 3306)],
        arp: vec![(Ipv4Addr::new(10, 0, 0, 2), mac)],
        gateways: vec![GW.parse().unwrap()],
        ..Default::default()
    };
    let (_d, mut c) = setup(sys);
    assert!(!add(&mut c, 80, ListKind::Whitelist, ip("1.2.3.4"), false).ok);
    let r = add(
        &mut c,
        3306,
        ListKind::Whitelist,
        Target::Mac(GW.parse().unwrap()),
        false,
    );
    assert!(r.error.unwrap().contains("gateway"));
    assert!(add(&mut c, 3306, ListKind::Whitelist, Target::Mac(mac), false).ok);
    let r = add(&mut c, 3306, ListKind::Whitelist, ip("10.0.0.1"), false);
    assert!(r.ok && r.messages[0].contains("already exists"));
    // Overlapping CIDR is rejected by the plan.
    assert!(!add(&mut c, 3306, ListKind::Whitelist, ip("10.0.0.0/24"), false).ok);
    let r = c.handle(
        &admin(),
        Request::ListRm {
            port: 3306,
            kind: ListKind::Whitelist,
            sel: Selector::Index(1),
            keep_established: false,
        },
    );
    assert!(
        r.ok && r
            .messages
            .iter()
            .any(|m| m.contains("removed #1") && m.contains("10.0.0.1"))
    );
    // Only 10.0.0.1 lost access; 10.0.0.2 is still allowed by its MAC.
    assert_eq!(*c.sys.killed.borrow(), vec![conn([10, 0, 0, 1], 3306)]);
    let on_disk = portguard::config::load(&c.state.path).unwrap();
    assert_eq!(on_disk.config.ports[&3306].whitelist.len(), 1);
}

#[test]
fn blacklist_protected_port_and_ttl() {
    let sys = FakeSys {
        conns: vec![conn([203, 0, 113, 7], 22)],
        ..Default::default()
    };
    let (_d, mut c) = setup(sys);
    assert!(!add(&mut c, 3306, ListKind::Blacklist, ip("1.2.3.4"), false).ok);
    let r = add(&mut c, 22, ListKind::Blacklist, ip("203.0.113.0/24"), false);
    assert!(r.need_force, "{r:?}");
    assert!(add(&mut c, 22, ListKind::Blacklist, ip("203.0.113.0/24"), true).ok);
    assert_eq!(c.sys.killed.borrow().len(), 1);
    let req = Request::ListAdd {
        port: 80,
        kind: ListKind::Blacklist,
        target: ip("198.51.100.1"),
        comment: Some("scanner".into()),
        ttl_secs: Some(3600),
        keep_established: true,
        force: false,
    };
    assert!(c.handle(&admin(), req).ok);
    let r = c.handle(
        &admin(),
        Request::ListLs {
            port: 80,
            kind: ListKind::Blacklist,
        },
    );
    let Some(Data::Rules { rules, .. }) = r.data else {
        panic!("{r:?}")
    };
    assert!(rules[0].expires_at.is_some() && rules[0].comment.as_deref() == Some("scanner"));
}

#[test]
fn sampling_and_stats() {
    let (_d, mut c) = setup(FakeSys::default());
    assert_eq!(
        c.state.backend.current().unwrap().ports[&80].sample,
        Some(100)
    );
    assert!(!c.handle(&admin(), Request::SampleDisable { port: 3306 }).ok);
    assert!(
        c.handle(&admin(), Request::SampleRate { port: 80, rate: 0 })
            .ok
    );
    assert_eq!(
        c.state.backend.current().unwrap().ports[&80].sample,
        Some(0)
    );
    // Counters survive the full replace caused by disabling sampling.
    c.sys
        .counters
        .borrow_mut()
        .insert(80, ChainCounters { hit: 2, miss: 10 });
    assert!(c.handle(&admin(), Request::SampleDisable { port: 80 }).ok);
    assert_eq!(c.state.backend.current().unwrap().ports[&80].sample, None);
    c.sys
        .counters
        .borrow_mut()
        .insert(80, ChainCounters { hit: 0, miss: 1 });
    let r = c.handle(&admin(), Request::Stats { port: Some(80) });
    let Some(Data::Stats { stats }) = r.data else {
        panic!("{r:?}")
    };
    assert_eq!(
        (stats[0].allowed, stats[0].dropped, stats[0].blacklisted),
        (11, 2, 2)
    );
    assert!(!c.handle(&admin(), Request::Stats { port: Some(9999) }).ok);
}

#[test]
fn stats_survive_same_shape_full_replace() {
    // Incremental apply can fall back to a full table replace without
    // changing Plan shape; Backend must report counters_cleared so stats fold.
    let (_d, mut c) = setup(FakeSys::default());
    c.sys
        .counters
        .borrow_mut()
        .insert(3306, ChainCounters { hit: 5, miss: 1 });
    c.state.backend.force_full_replace = true;
    assert!(add(&mut c, 3306, ListKind::Whitelist, ip("10.0.0.2"), false).ok);
    assert!(!c.state.backend.force_full_replace);
    c.sys
        .counters
        .borrow_mut()
        .insert(3306, ChainCounters { hit: 0, miss: 0 });
    let r = c.handle(&admin(), Request::Stats { port: Some(3306) });
    let Some(Data::Stats { stats }) = r.data else {
        panic!("{r:?}")
    };
    // deny mode: hit=allowed, miss=dropped
    assert_eq!(
        (stats[0].allowed, stats[0].dropped, stats[0].blacklisted),
        (5, 1, 0)
    );
}

#[test]
fn list_and_config_get() {
    let (_d, mut c) = setup(FakeSys::default());
    let r = c.handle(&admin(), Request::List);
    let Some(Data::Ports { ports }) = r.data else {
        panic!()
    };
    let p: Vec<(u16, bool)> = ports.iter().map(|p| (p.port, p.open)).collect();
    assert_eq!(p, vec![(22, false), (80, true), (3306, false)]);
    let r = c.handle(&admin(), Request::ConfigGet { port: 3306 });
    let Some(Data::Port(info)) = r.data else {
        panic!()
    };
    assert_eq!((info.mode, info.whitelist.len()), (Mode::Deny, 1));
    assert!(Request::Reload.is_admin() && !Request::List.is_admin());
}

#[test]
fn listen_since_survives_ticks_and_resets_on_reopen() {
    let (_d, mut c) = setup(FakeSys::default());
    let since = |c: &mut Core<MemoryBackend, FakeSys>| {
        let r = c.handle(&admin(), Request::ConfigGet { port: 80 });
        let Some(Data::Port(info)) = r.data else {
            panic!("{r:?}")
        };
        info.listen_since
    };
    let first = since(&mut c).expect("open port has listen_since");
    c.tick();
    assert_eq!(since(&mut c), Some(first));
    c.sys.closed.set(true);
    c.tick();
    assert_eq!(since(&mut c), None);
    std::thread::sleep(Duration::from_millis(5));
    c.sys.closed.set(false);
    c.tick();
    assert!(since(&mut c).unwrap() > first);
}

#[test]
fn sampling_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, CFG).unwrap();
    // No NFLOG group: monitor ports get no log rules.
    let (state, _) = State::start(path, MemoryBackend::default(), vec![80], None).unwrap();
    assert_eq!(state.backend.current().unwrap().ports[&80].sample, None);
    let samples = Arc::new(Mutex::new(Samples::new(100, Duration::from_secs(3600))));
    let mut c = Core::new(state, FakeSys::default(), samples);
    c.sampling_error = Some("NFLOG groups 100-199 are all in use".into());
    let r = c.handle(&admin(), Request::SampleEnable { port: 80 });
    assert!(r.error.unwrap().contains("unavailable"));
    let r = c.handle(&admin(), Request::ConfigGet { port: 80 });
    let Some(Data::Port(info)) = r.data else {
        panic!()
    };
    let s = info.sampling.unwrap();
    assert!(s.unavailable.is_some() && s.nflog_group.is_none());
    // Reload keeps sampling off.
    assert!(c.handle(&admin(), Request::Reload).ok);
    assert_eq!(c.state.backend.current().unwrap().ports[&80].sample, None);
}

fn proc(pid: u32, comm: &str, container: Option<&str>) -> ProcInfo {
    ProcInfo {
        pid,
        ppid: 1,
        comm: comm.into(),
        cmdline: comm.into(),
        container: container.map(Into::into),
        start_time: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
    }
}

#[test]
fn procs_rows_and_filter() {
    let sys = FakeSys {
        owners: vec![
            PortOwner {
                port: 22,
                proto: "tcp",
                host: vec![proc(100, "sshd", None)],
                inner: vec![],
            },
            PortOwner {
                port: 8080,
                proto: "tcp",
                host: vec![proc(200, "docker-proxy", None)],
                inner: vec![proc(300, "nginx", Some("3f2a9c1d0b7e"))],
            },
        ],
        ..Default::default()
    };
    let (_d, mut c) = setup(sys);
    let read = Caller {
        level: Level::Read,
        ..admin()
    };
    assert!(!Request::Procs { port: None }.is_admin());
    let r = c.handle(&read, Request::Procs { port: Some(8080) });
    let Some(Data::Procs { procs }) = r.data else {
        panic!("{r:?}")
    };
    let rows: Vec<(u32, &str, Option<&str>, bool)> = procs
        .iter()
        .map(|p| (p.pid, p.name.as_str(), p.container.as_deref(), p.via_proxy))
        .collect();
    assert_eq!(
        rows,
        vec![
            (200, "docker-proxy", None, false),
            (300, "nginx", Some("3f2a9c1d0b7e"), true),
        ]
    );
    let r = c.handle(&read, Request::Procs { port: None });
    let Some(Data::Procs { procs }) = r.data else {
        panic!("{r:?}")
    };
    assert_eq!(procs.len(), 3);
    // Nothing listening: empty result with a hint.
    let r = c.handle(&read, Request::Procs { port: Some(9999) });
    assert!(r.ok && r.messages[0].contains("userland-proxy"));
}

#[test]
fn proc_find_validates_dedupes_and_keeps_order() {
    let (_d, mut c) = setup(FakeSys::default());
    let read = Caller {
        level: Level::Read,
        ..admin()
    };
    let find = |names: &[&str]| Request::ProcFind {
        names: names.iter().map(|s| s.to_string()).collect(),
    };
    assert!(!find(&["nginx"]).is_admin());
    let r = c.handle(&read, find(&["sshd", "nginx", "sshd"]));
    let Some(Data::ProcFind { results }) = r.data else {
        panic!("{r:?}")
    };
    let names: Vec<&str> = results.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["sshd", "nginx"]);
    assert!(results[0].procs.is_empty());
    assert_eq!(results[1].procs[0].pid, 812);
    assert_eq!(c.sys.find_calls.borrow().len(), 1);

    let too_many: Vec<String> = (0..=PROC_FIND_MAX_NAMES).map(|i| format!("p{i}")).collect();
    let long = "x".repeat(PROC_FIND_MAX_NAME + 1);
    for bad in [
        Request::ProcFind { names: vec![] },
        Request::ProcFind { names: too_many },
        find(&[""]),
        find(&[&long]),
        find(&["usr/bin"]),
        find(&["a\0b"]),
    ] {
        let r = c.handle(&read, bad);
        assert!(!r.ok && r.error.is_some(), "{r:?}");
    }
    // Invalid requests never reach the system.
    assert_eq!(c.sys.find_calls.borrow().len(), 1);
}

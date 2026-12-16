//! Command handling: validates pgctl requests against PRD rules, applies
//! them through `State`, and performs side effects (conntrack cuts,
//! sampling). Generic over `Backend` and `Sys` so it runs in tests.

use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use crate::access::AccessLog;
use crate::backend::{Backend, ChainCounters};
use crate::conntrack::{self, Conn};
use crate::procfs::{self, Protos};
use crate::proto::*;
use crate::rule_hits::RuleHits;
use crate::samples::Samples;
use crate::state::State;
use crate::types::{Config, Mac, Mode, Net, PortConfig, Rule, SampleCtl};

/// System access the command logic needs besides the rule backend.
pub trait Sys {
    fn listening(&self) -> BTreeMap<u16, Protos>;
    fn conns(&self) -> Result<Vec<Conn>>;
    fn kill(&self, c: &Conn) -> Result<()>;
    fn arp(&self) -> Vec<(Ipv4Addr, Mac)>;
    fn gateway_macs(&self) -> Vec<Mac>;
    /// Docker bridge subnets whose sources are left out of samples.
    fn docker_nets(&self) -> Vec<Net>;
    fn counters(&self) -> Result<BTreeMap<u16, ChainCounters>>;
    fn owners(&self, port: Option<u16>) -> Vec<crate::procfs::PortOwner>;
    /// Find processes by name (comm or argv0 basename).
    fn find_procs(&self, _names: &[String]) -> Vec<crate::proto::ProcFindResult> {
        vec![]
    }
}

/// The real system: /proc, ctnetlink, nftables counters.
pub struct RealSys;

impl Sys for RealSys {
    fn listening(&self) -> BTreeMap<u16, Protos> {
        procfs::listening()
    }
    fn conns(&self) -> Result<Vec<Conn>> {
        conntrack::list()
    }
    fn kill(&self, c: &Conn) -> Result<()> {
        conntrack::delete(c)
    }
    fn arp(&self) -> Vec<(Ipv4Addr, Mac)> {
        procfs::arp()
    }
    fn gateway_macs(&self) -> Vec<Mac> {
        procfs::gateway_macs()
    }
    fn docker_nets(&self) -> Vec<Net> {
        procfs::docker_nets()
    }
    fn owners(&self, port: Option<u16>) -> Vec<crate::procfs::PortOwner> {
        procfs::owners(port)
    }
    fn find_procs(&self, names: &[String]) -> Vec<crate::proto::ProcFindResult> {
        crate::procfs::find_by_name(names, crate::proto::PROC_FIND_MAX_PROCS)
            .into_iter()
            .map(|(name, procs, truncated)| crate::proto::ProcFindResult {
                name,
                procs: procs
                    .into_iter()
                    .map(|fp| crate::proto::FoundProcRow {
                        pid: fp.info.pid,
                        ppid: fp.info.ppid,
                        name: fp.info.comm,
                        cmdline: fp.info.cmdline,
                        container: fp.info.container,
                        start_time: fp.start_time,
                    })
                    .collect(),
                truncated,
            })
            .collect()
    }
    fn counters(&self) -> Result<BTreeMap<u16, ChainCounters>> {
        crate::backend::read_counters()
    }
}

/// Who sent a request.
#[derive(Debug, Clone)]
pub struct Caller {
    pub uid: u32,
    pub user: String,
    pub level: Level,
    /// Remote (server) caller: sampling changes persist to config.yaml.
    pub remote: bool,
}

/// (allowed, dropped, blacklisted)
type Stat = (u64, u64, u64);

pub struct Core<B: Backend, S: Sys> {
    pub state: State<B>,
    pub sys: S,
    pub samples: Arc<Mutex<Samples>>,
    /// Sampled access events waiting for the next remote report.
    pub access: Arc<Mutex<AccessLog>>,
    /// Whitelist rule hit times for remote `stats_report`.
    pub rule_hits: Arc<Mutex<RuleHits>>,
    pub open: BTreeMap<u16, Protos>,
    /// When each open port was first seen listening by this daemon.
    pub open_since: BTreeMap<u16, DateTime<Utc>>,
    /// Why sampling is unavailable (NFLOG bind failed), shown by `config get`.
    pub sampling_error: Option<String>,
    /// Why egress detection is unavailable (ctnetlink bind failed), shown by `egress`.
    pub egress_error: Option<String>,
    /// Counter totals carried over full table replaces (which zero counters).
    stats_base: BTreeMap<u16, Stat>,
    /// File hash at which removing expired entries failed; retried after it changes.
    expiry_blocked: Option<String>,
    /// Egress anomaly detector.
    pub egress: Arc<Mutex<crate::egress::Detector>>,
    /// Host metrics sampler shared by pgctl and the remote session.
    pub metrics: Arc<Mutex<crate::metrics::Sampler>>,
}

fn stat_of(mode: Mode, c: ChainCounters) -> Stat {
    match mode {
        Mode::Deny => (c.hit, c.miss, 0),
        _ => (c.miss, c.hit, c.hit),
    }
}

fn need_force(msg: String) -> Response {
    Response {
        need_force: true,
        code: Some(ErrorCode::NeedForce),
        error: Some(msg),
        ..Default::default()
    }
}

pub(crate) fn target_of(r: &Rule) -> Target {
    match (r.ip, r.mac) {
        (Some(ip), _) => Target::Ip(ip),
        (_, Some(mac)) => Target::Mac(mac),
        _ => unreachable!("rule has neither ip nor mac"),
    }
}

fn rows(list: &[Rule]) -> Vec<RuleRow> {
    list.iter()
        .enumerate()
        .map(|(i, r)| RuleRow {
            index: i + 1,
            target: target_of(r),
            comment: r.comment.clone(),
            expires_at: r.expires_at,
        })
        .collect()
}

pub(crate) fn matches(t: &Target, c: &Conn, arp: &[(Ipv4Addr, Mac)]) -> bool {
    match t {
        Target::Ip(n) => n.contains(c.src),
        Target::Mac(m) => arp.iter().any(|(ip, mac)| *ip == c.src && mac == m),
    }
}

/// Whether any rule in `list` matches the connection.
pub(crate) fn any_match(list: &[Rule], c: &Conn, arp: &[(Ipv4Addr, Mac)]) -> bool {
    list.iter().any(|r| matches(&target_of(r), c, arp))
}

fn find_rule(list: &[Rule], sel: &Selector) -> Result<usize> {
    match sel {
        Selector::Index(i) if (1..=list.len()).contains(i) => Ok(i - 1),
        Selector::Index(i) => Err(coded(
            ErrorCode::NotFound,
            format!("no rule #{i}, the list has {} rule(s)", list.len()),
        )),
        Selector::Value(t) => list
            .iter()
            .position(|r| target_of(r) == *t)
            .ok_or_else(|| coded(ErrorCode::NotFound, format!("no rule matches {}", show(t)))),
    }
}

pub fn show(t: &Target) -> String {
    match t {
        Target::Ip(n) => format!("ip {n}"),
        Target::Mac(m) => format!("mac {m}"),
    }
}

fn list_of(pc: &PortConfig, kind: ListKind) -> &Vec<Rule> {
    match kind {
        ListKind::Whitelist => &pc.whitelist,
        ListKind::Blacklist => &pc.blacklist,
    }
}

fn list_mut(pc: &mut PortConfig, kind: ListKind) -> &mut Vec<Rule> {
    match kind {
        ListKind::Whitelist => &mut pc.whitelist,
        ListKind::Blacklist => &mut pc.blacklist,
    }
}

fn describe(list: &[Rule]) -> String {
    rows(list)
        .iter()
        .map(|r| {
            format!(
                "  #{} {}{}",
                r.index,
                show(&r.target),
                r.comment
                    .as_ref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Short rule summary for audit logs.
fn audit_rules(c: &Config, port: u16) -> String {
    let mode = c.port_mode(port);
    let Some(pc) = c.ports.get(&port) else {
        return format!("{mode} (unconfigured)");
    };
    let l = |v: &Vec<Rule>| {
        v.iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{mode}{} whitelist=[{}] blacklist=[{}]",
        if pc.mac_only { " mac_only" } else { "" },
        l(&pc.whitelist),
        l(&pc.blacklist)
    )
}

fn port_of(req: &Request) -> Option<u16> {
    req.policy_port()
}

impl<B: Backend, S: Sys> Core<B, S> {
    pub fn new(state: State<B>, sys: S, samples: Arc<Mutex<Samples>>) -> Self {
        let open = sys.listening();
        let sc = &state.config.sample;
        let access = AccessLog::new(sc.max_sources_per_port, sc.access_rate);
        let egress_config = state.config.egress.clone();
        let egress = Arc::new(Mutex::new(crate::egress::Detector::new(egress_config)));
        Self {
            state,
            sys,
            samples,
            access: Arc::new(Mutex::new(access)),
            rule_hits: Arc::new(Mutex::new(RuleHits::new())),
            open,
            sampling_error: None,
            egress_error: None,
            open_since: BTreeMap::new(),
            stats_base: BTreeMap::new(),
            expiry_blocked: None,
            egress,
            metrics: Arc::new(Mutex::new(crate::metrics::Sampler::ephemeral())),
        }
    }

    /// Run a state change; if any apply zeroes kernel counters (shape
    /// change or incremental fallback to a full replace), fold the
    /// counters read just before into the base. Folding happens even when
    /// `f` returns an error, so a failed save after a successful apply
    /// still keeps `pgctl stats` continuous.
    pub(crate) fn guarded<T>(&mut self, f: impl FnOnce(&mut State<B>) -> Result<T>) -> Result<T> {
        let before = self.state.backend.current().cloned();
        let snap = self.sys.counters().ok();
        let _ = self.state.take_cleared_counters();
        let r = f(&mut self.state);
        if self.state.take_cleared_counters() {
            if let (Some(old), Some(snap)) = (before, snap) {
                for (port, c) in snap {
                    let Some(pp) = old.ports.get(&port) else {
                        continue;
                    };
                    let (a, d, b) = stat_of(pp.mode, c);
                    let e = self.stats_base.entry(port).or_default();
                    *e = (e.0 + a, e.1 + d, e.2 + b);
                }
            }
        }
        r
    }

    /// Periodic work (every 2 s): open ports, expired blacklist entries,
    /// gateway MACs, Docker subnets and sample pruning.
    /// Returns the error when applying rules for changed listening ports failed.
    pub fn tick(&mut self) -> Option<String> {
        let open = self.sys.listening();
        let ports: Vec<u16> = open.keys().copied().collect();
        self.open = open;
        let now = Utc::now();
        self.open_since.retain(|p, _| self.open.contains_key(p));
        for p in &ports {
            self.open_since.entry(*p).or_insert(now);
        }
        let mut failed = None;
        if ports != self.state.listening {
            if let Err(e) = self.guarded(|s| s.set_listening(ports)) {
                tracing::error!("apply rules for changed listening ports: {e:#}");
                failed = Some(format!("{e:#}"));
            }
        }
        let expired = self.state.config.ports.values().any(|p| {
            p.blacklist
                .iter()
                .any(|r| r.expires_at.is_some_and(|t| t <= now))
        });
        if (expired || self.state.expired_on_disk)
            && self.expiry_blocked.as_ref() != Some(&self.state.sha256)
        {
            // Re-parsing drops expired entries; the kernel already timed them out.
            match self.guarded(|s| s.commit(|_| Ok(()))) {
                Ok(w) => w.iter().for_each(|w| tracing::info!("{w}")),
                Err(e) => {
                    tracing::warn!("remove expired blacklist entries: {e:#}");
                    self.expiry_blocked = Some(self.state.sha256.clone());
                }
            }
        }
        let mut gw = self.sys.gateway_macs();
        gw.extend(self.state.config.gateway_macs.iter().copied());
        gw.sort();
        gw.dedup();
        let docker = self.sys.docker_nets();
        let sc = &self.state.config.sample;
        {
            let mut a = self.access.lock().unwrap();
            a.gateways = gw.clone();
            a.ignored_nets = docker.clone();
            a.max_per_port = sc.max_sources_per_port;
            a.sample_rate = sc.access_rate;
            let (cfg, open) = (&self.state.config, &self.open);
            a.retain_last(|p| open.contains_key(&p) || cfg.ports.contains_key(&p));
        }
        {
            // Only targets that are actually installed: mac_only deny ports
            // never install IP whitelist entries.
            let mut wl = BTreeMap::new();
            for (&port, pc) in &self.state.config.ports {
                let targets: Vec<Target> = pc
                    .whitelist
                    .iter()
                    .filter(|r| !(pc.mac_only && r.is_ip()))
                    .map(target_of)
                    .collect();
                if !targets.is_empty() {
                    wl.insert(port, targets);
                }
            }
            self.rule_hits.lock().unwrap().set_whitelist(wl);
        }
        let mut s = self.samples.lock().unwrap();
        s.gateways = gw;
        s.max_sources = sc.max_sources_per_port;
        s.max_age = sc.max_age.into();
        s.ignored_nets = docker;
        s.prune(now);
        failed
    }

    /// Re-read the config file; on error the current policy stays.
    pub fn reload(&mut self) -> Result<Vec<String>> {
        let w = self.guarded(|s| s.reload())?;
        self.expiry_blocked = None;
        // Update egress detector with new config
        let config = self.state.config.egress.clone();
        self.egress.lock().unwrap().set_config(config);
        Ok(w)
    }

    pub(crate) fn gateways(&self) -> Vec<Mac> {
        self.samples.lock().unwrap().gateways.clone()
    }

    /// Delete tracked connections to `port` that satisfy `pred`.
    pub(crate) fn cut(
        &self,
        port: u16,
        pred: impl Fn(&Conn, &[(Ipv4Addr, Mac)]) -> bool,
    ) -> String {
        let conns = match self.sys.conns() {
            Ok(c) => c,
            Err(e) => {
                return format!(
                    "warning: could not read conntrack, established connections kept: {e:#}"
                )
            }
        };
        let arp = self.sys.arp();
        let (mut n, mut failed) = (0, 0);
        for c in conns
            .iter()
            .filter(|c| c.dport == port && !c.is_local() && pred(c, &arp))
        {
            match self.sys.kill(c) {
                Ok(()) => n += 1,
                Err(e) => {
                    failed += 1;
                    tracing::warn!("delete conntrack entry {c:?}: {e:#}");
                }
            }
        }
        let mut m = format!("closed {n} established connection(s)");
        if failed > 0 {
            m += &format!(", {failed} failed");
        }
        m
    }

    /// Handle one request from an authorized caller and write the audit log
    /// for modifying commands.
    pub fn handle(&mut self, who: &Caller, req: Request) -> Response {
        if req.is_admin() {
            let port = port_of(&req);
            let before = port.map(|p| audit_rules(&self.state.config, p));
            let resp = self.dispatch(who, &req);
            let after = port.map(|p| audit_rules(&self.state.config, p));
            let result = match (&resp.ok, &resp.error) {
                (true, _) => "ok".to_string(),
                (false, e) => format!("refused: {}", e.as_deref().unwrap_or("")),
            };
            tracing::info!(
                target: "audit",
                uid = who.uid,
                user = %who.user,
                "{req:?} -> {result}; before: {}; after: {}",
                before.as_deref().unwrap_or("-"),
                after.as_deref().unwrap_or("-")
            );
            resp
        } else {
            self.dispatch(who, &req)
        }
    }

    fn dispatch(&mut self, who: &Caller, req: &Request) -> Response {
        match self.run(who, req) {
            Ok(r) => r,
            Err(e) => Response::err_code(code_of(&e), format!("{e:#}")),
        }
    }

    fn run(&mut self, who: &Caller, req: &Request) -> Result<Response> {
        let cfg = &self.state.config;
        Ok(match req.clone() {
            Request::Whoami => Response::ok(
                Some(Data::Whoami {
                    uid: who.uid,
                    user: who.user.clone(),
                    level: who.level,
                }),
                vec![],
            ),
            Request::List => Response::ok(
                Some(Data::Ports {
                    ports: self.ports(),
                }),
                vec![],
            ),
            Request::Stats { port } => Response::ok(
                Some(Data::Stats {
                    stats: self.stats(port)?,
                }),
                vec![],
            ),
            Request::Samples { port } => {
                let samples = self.samples.lock().unwrap().list(port);
                let samples = samples
                    .into_iter()
                    .map(|(port, source)| SampleRow { port, source })
                    .collect();
                Response::ok(Some(Data::Samples { samples }), vec![])
            }
            Request::ConfigGet { port } => {
                Response::ok(Some(Data::Port(self.port_info(port)?)), vec![])
            }
            Request::ListLs { port, kind } => {
                let rules = cfg
                    .ports
                    .get(&port)
                    .map(|p| rows(list_of(p, kind)))
                    .unwrap_or_default();
                Response::ok(Some(Data::Rules { kind, rules }), vec![])
            }
            Request::Procs { port } => {
                let procs = proc_rows(self.sys.owners(port));
                let mut m = vec![];
                if procs.is_empty() {
                    if let Some(p) = port {
                        m.push(format!(
                            "no process found listening on port {p}; if it is published by docker with userland-proxy: false, the DNAT target is not visible in /proc"
                        ));
                    }
                }
                Response::ok(Some(Data::Procs { procs }), m)
            }
            Request::Egress { limit } => {
                let detector = self.egress.lock().unwrap();
                let enabled = detector.config().enabled;
                let total = detector.log.last_seq();
                let dropped = detector.log.dropped();
                let alerts = detector.log.recent(limit.unwrap_or(100));
                let data = Data::Egress(crate::proto::EgressInfo {
                    enabled,
                    total,
                    dropped,
                    unavailable: self.egress_error.clone(),
                    alerts,
                });
                Response::ok(Some(data), vec![])
            }
            Request::ProcFind { names } => {
                // Validate names
                if names.is_empty() {
                    bail!("names must contain at least one entry");
                }
                if names.len() > crate::proto::PROC_FIND_MAX_NAMES {
                    bail!(
                        "names must not exceed {} entries",
                        crate::proto::PROC_FIND_MAX_NAMES
                    );
                }
                for n in &names {
                    if n.is_empty() {
                        bail!("name must be at least 1 byte");
                    }
                    if n.len() > crate::proto::PROC_FIND_MAX_NAME {
                        bail!(
                            "name must not exceed {} bytes",
                            crate::proto::PROC_FIND_MAX_NAME
                        );
                    }
                    if n.contains('/') || n.contains('\0') {
                        bail!("name must not contain '/' or NUL");
                    }
                }
                // Dedupe while preserving order
                let mut seen = std::collections::HashSet::new();
                let unique: Vec<String> = names
                    .into_iter()
                    .filter(|n| seen.insert(n.clone()))
                    .collect();
                let results = self.sys.find_procs(&unique);
                Response::ok(Some(Data::ProcFind { results }), vec![])
            }
            // `pgctl metrics` is answered in the daemon, after the Core lock
            // is dropped. This arm covers a caller that is not holding it.
            Request::Metrics => match crate::metrics::collect_isolated(&self.metrics) {
                Some(report) => Response::ok(Some(Data::Metrics(report)), vec![]),
                None => Response::err("metrics collection failed"),
            },
            Request::Reload => {
                let mut m = self.reload()?;
                m.push(format!("reloaded {}", self.state.path.display()));
                Response::ok(None, m)
            }
            Request::SetMode {
                port,
                mode,
                force,
                keep_established,
            } => return self.set_mode(port, mode, force, keep_established),
            Request::SetMacOnly { port, on } => {
                if on {
                    let mode = cfg.port_mode(port);
                    if mode != Mode::Deny {
                        bail!("mac_only only applies to deny mode, port {port} is {mode}");
                    }
                    let ips: Vec<Rule> = cfg
                        .ports
                        .get(&port)
                        .map(|p| p.whitelist.iter().filter(|r| r.is_ip()).cloned().collect())
                        .unwrap_or_default();
                    if !ips.is_empty() {
                        bail!(
                            "port {port} has IP rules, remove them first:\n{}",
                            describe(&ips)
                        );
                    }
                }
                let w = self.guarded(|s| {
                    s.commit(|c| {
                        c.ports.entry(port).or_default().mac_only = on;
                        Ok(())
                    })
                })?;
                Response::ok(None, w)
            }
            Request::ListAdd {
                port,
                kind,
                target,
                comment,
                ttl_secs,
                keep_established,
                force,
            } => {
                return self.list_add(
                    port,
                    kind,
                    target,
                    comment,
                    ttl_secs,
                    keep_established,
                    force,
                )
            }
            Request::ListRm {
                port,
                kind,
                sel,
                keep_established,
            } => return self.list_rm(port, kind, sel, keep_established),
            Request::SampleClear { port } => {
                self.samples.lock().unwrap().clear(port);
                Response::ok(None, vec![])
            }
            Request::SampleEnable { port }
            | Request::SampleDisable { port }
            | Request::SampleRate { port, .. } => {
                let mode = cfg.port_mode(port);
                if mode != Mode::Monitor {
                    bail!("sampling only applies to monitor mode, port {port} is {mode}");
                }
                if let Some(why) = &self.sampling_error {
                    return Err(coded(
                        ErrorCode::Unavailable,
                        format!("sampling is unavailable: {why}"),
                    ));
                }
                if !self
                    .state
                    .backend
                    .current()
                    .is_some_and(|p| p.ports.contains_key(&port))
                {
                    return Err(coded(
                        ErrorCode::NotManaged,
                        format!("port {port} is not managed (not configured and not listening)"),
                    ));
                }
                let mut ctl = self.sample_ctl(port);
                match req {
                    Request::SampleEnable { .. } => ctl.enabled = true,
                    Request::SampleDisable { .. } => ctl.enabled = false,
                    Request::SampleRate { rate, .. } => ctl.rate = Some(*rate),
                    _ => unreachable!(),
                }
                if who.remote {
                    self.guarded(|s| {
                        let old = s.sampling.remove(&port);
                        let r = s.commit(|c| {
                            c.ports.entry(port).or_default().sampling = Some(ctl);
                            Ok(())
                        });
                        if let (Err(_), Some(o)) = (&r, old) {
                            s.sampling.insert(port, o);
                        }
                        r
                    })?;
                } else {
                    self.guarded(|s| s.set_sampling(port, ctl))?;
                }
                Response::ok(None, vec![])
            }
        })
    }

    fn set_mode(&mut self, port: u16, mode: Mode, force: bool, keep: bool) -> Result<Response> {
        let cfg = &self.state.config;
        if cfg.protected_ports.contains(&port) {
            return Err(coded(
                ErrorCode::ProtectedPort,
                format!("port {port} is protected and always uses allow mode"),
            ));
        }
        let cur = cfg.port_mode(port);
        let pc = cfg.ports.get(&port).cloned().unwrap_or_default();
        let switch_list = cur.uses_whitelist() != mode.uses_whitelist();
        if switch_list {
            let old = if cur.uses_whitelist() {
                &pc.whitelist
            } else {
                &pc.blacklist
            };
            if !old.is_empty() && !force {
                let kind = if cur.uses_whitelist() {
                    "whitelist"
                } else {
                    "blacklist"
                };
                return Ok(need_force(format!(
                    "switching {cur} -> {mode} deletes the {kind} of port {port}:\n{}",
                    describe(old)
                )));
            }
        }
        let wl_empty = switch_list || pc.whitelist.is_empty();
        if mode == Mode::Deny && wl_empty && !force {
            return Ok(need_force(format!(
                "whitelist of port {port} is empty, deny mode will reject all external access"
            )));
        }
        let w = self.guarded(|s| {
            s.commit(|c| {
                let p = c.ports.entry(port).or_default();
                p.mode = Some(mode);
                if switch_list {
                    p.whitelist.clear();
                    p.blacklist.clear();
                }
                if mode != Mode::Deny {
                    p.mac_only = false;
                }
                Ok(())
            })
        })?;
        let mut msgs = w;
        msgs.push(format!("port {port}: {cur} -> {mode}"));
        if mode == Mode::Deny && cur != Mode::Deny && !keep {
            let wl = self.state.config.ports[&port].whitelist.clone();
            msgs.push(self.cut(port, |c, arp| !any_match(&wl, c, arp)));
        }
        Ok(Response::ok(None, msgs))
    }

    #[allow(clippy::too_many_arguments)]
    fn list_add(
        &mut self,
        port: u16,
        kind: ListKind,
        target: Target,
        comment: Option<String>,
        ttl_secs: Option<u64>,
        keep: bool,
        force: bool,
    ) -> Result<Response> {
        let cfg = &self.state.config;
        let mode = cfg.port_mode(port);
        match kind {
            ListKind::Whitelist if mode != Mode::Deny => {
                bail!("port {port} is {mode}, only deny mode has a whitelist")
            }
            ListKind::Blacklist if mode == Mode::Deny => {
                bail!("port {port} is deny, only allow / monitor mode has a blacklist")
            }
            _ => {}
        }
        if ttl_secs.is_some() && kind == ListKind::Whitelist {
            bail!("--ttl only applies to blacklist entries");
        }
        let pc = cfg.ports.get(&port).cloned().unwrap_or_default();
        if pc.mac_only && matches!(target, Target::Ip(_)) {
            bail!("port {port} is mac_only, only MAC rules are accepted");
        }
        if let Some(i) = list_of(&pc, kind)
            .iter()
            .position(|r| target_of(r) == target)
        {
            return Ok(Response::ok(
                None,
                vec![format!(
                    "{} already exists in the {kind} of port {port} as #{}",
                    show(&target),
                    i + 1
                )],
            ));
        }
        if let Target::Mac(m) = target {
            if self.gateways().contains(&m) {
                if kind == ListKind::Whitelist {
                    bail!("{m} is a gateway MAC, every source behind the gateway shares it; use an IP rule");
                }
                if !force {
                    return Ok(need_force(format!(
                        "{m} is a gateway MAC, blocking it blocks all sources behind the gateway"
                    )));
                }
            }
        }
        if kind == ListKind::Blacklist && cfg.protected_ports.contains(&port) && !force {
            let conns = self.sys.conns().map_err(|e| coded(ErrorCode::Internal, format!("cannot check established connections to protected port {port} ({e:#}), use --force to skip")))?;
            let arp = self.sys.arp();
            let hit: Vec<String> = conns
                .iter()
                .filter(|c| {
                    c.proto == conntrack::TCP
                        && c.dport == port
                        && !c.is_local()
                        && matches(&target, c, &arp)
                })
                .map(|c| format!("  {}:{} -> {}:{}", c.src, c.sport, c.dst, c.dport))
                .collect();
            if !hit.is_empty() {
                return Ok(need_force(format!(
                    "{} covers established connections to protected port {port}, this may lock you out:\n{}",
                    show(&target),
                    hit.join("\n")
                )));
            }
        }
        let expires_at = ttl_secs
            .map(|s| {
                chrono::Duration::try_seconds(s as i64)
                    .ok_or_else(|| anyhow!("ttl too large"))
                    .map(|d| Utc::now() + d)
            })
            .transpose()?;
        let rule = Rule {
            ip: match target {
                Target::Ip(n) => Some(n),
                _ => None,
            },
            mac: match target {
                Target::Mac(m) => Some(m),
                _ => None,
            },
            comment,
            expires_at,
        };
        let shown = rule.to_string();
        let mut msgs = self.guarded(|s| {
            s.commit(|c| {
                list_mut(c.ports.entry(port).or_default(), kind).push(rule);
                Ok(())
            })
        })?;
        let n = list_of(&self.state.config.ports[&port], kind).len();
        msgs.push(format!("added to {kind} of port {port} as #{n}: {shown}"));
        if kind == ListKind::Blacklist && !keep {
            msgs.push(self.cut(port, |c, arp| matches(&target, c, arp)));
        }
        Ok(Response::ok(None, msgs))
    }

    fn list_rm(
        &mut self,
        port: u16,
        kind: ListKind,
        sel: Selector,
        keep: bool,
    ) -> Result<Response> {
        let pc = self
            .state
            .config
            .ports
            .get(&port)
            .cloned()
            .unwrap_or_default();
        let list = list_of(&pc, kind);
        let i = find_rule(list, &sel)?;
        let removed = list[i].clone();
        let mut msgs = self.guarded(|s| {
            s.commit(|c| {
                list_mut(
                    c.ports
                        .get_mut(&port)
                        .ok_or_else(|| anyhow!("port {port} not configured"))?,
                    kind,
                )
                .remove(i);
                Ok(())
            })
        })?;
        msgs.push(format!(
            "removed #{} from {kind} of port {port}: {removed}",
            i + 1
        ));
        if kind == ListKind::Whitelist && !keep && self.state.config.port_mode(port) == Mode::Deny {
            let gone = target_of(&removed);
            let left = self
                .state
                .config
                .ports
                .get(&port)
                .map(|p| p.whitelist.clone())
                .unwrap_or_default();
            msgs.push(self.cut(port, |c, arp| {
                matches(&gone, c, arp) && !any_match(&left, c, arp)
            }));
        }
        Ok(Response::ok(None, msgs))
    }

    /// Effective sampling of a port: pgctl override, then config, then default.
    fn sample_ctl(&self, port: u16) -> SampleCtl {
        self.state
            .sampling
            .get(&port)
            .copied()
            .or_else(|| self.state.config.ports.get(&port).and_then(|p| p.sampling))
            .unwrap_or_default()
    }

    pub(crate) fn managed(&self) -> Vec<u16> {
        self.state
            .backend
            .current()
            .map(|p| p.ports.keys().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn ports(&self) -> Vec<PortRow> {
        let cfg = &self.state.config;
        let procs = proc_rows(self.sys.owners(None));
        self.managed()
            .into_iter()
            .map(|port| {
                let o = self.open.get(&port).cloned();
                let pc = cfg.ports.get(&port);
                PortRow {
                    port,
                    tcp: o.as_ref().is_some_and(|o| o.tcp),
                    udp: o.as_ref().is_some_and(|o| o.udp),
                    open: o.is_some(),
                    mode: cfg.port_mode(port),
                    whitelist: pc.map_or(0, |p| p.whitelist.len()),
                    blacklist: pc.map_or(0, |p| p.blacklist.len()),
                    procs: procs.iter().filter(|r| r.port == port).cloned().collect(),
                }
            })
            .collect()
    }

    pub(crate) fn stats(&self, port: Option<u16>) -> Result<Vec<StatRow>> {
        let live = self.sys.counters()?;
        let plan = self.state.backend.current().cloned().unwrap_or_default();
        if let Some(p) = port.filter(|p| !plan.ports.contains_key(p)) {
            return Err(coded(
                ErrorCode::NotManaged,
                format!("port {p} is not managed (not configured and not listening)"),
            ));
        }
        Ok(plan
            .ports
            .iter()
            .filter(|(p, _)| port.is_none_or(|x| x == **p))
            .map(|(&p, pp)| {
                let (a, d, b) = stat_of(pp.mode, live.get(&p).copied().unwrap_or_default());
                let base = self.stats_base.get(&p).copied().unwrap_or_default();
                StatRow {
                    port: p,
                    mode: pp.mode,
                    allowed: a + base.0,
                    dropped: d + base.1,
                    blacklisted: b + base.2,
                }
            })
            .collect())
    }

    pub(crate) fn port_info(&self, port: u16) -> Result<PortInfo> {
        if port == 0 {
            bail!("port must be in 1-65535");
        }
        let cfg = &self.state.config;
        let pc = cfg.ports.get(&port).cloned().unwrap_or_default();
        let mode = cfg.port_mode(port);
        let last = self.access.lock().unwrap().last_access(port);
        let sampling = (mode == Mode::Monitor).then(|| {
            let ctl = self.sample_ctl(port);
            SampleState {
                enabled: ctl.enabled,
                rate: ctl.rate.unwrap_or(cfg.sample.rate),
                nflog_group: self.state.nflog_group,
                unavailable: self.sampling_error.clone(),
            }
        });
        let binds = self
            .open
            .get(&port)
            .map(|o| o.binds.clone())
            .unwrap_or_default();
        Ok(PortInfo {
            port,
            mode,
            configured: cfg.ports.contains_key(&port),
            protected: cfg.protected_ports.contains(&port),
            mac_only: pc.mac_only,
            open: self.open.contains_key(&port),
            binds,
            sampling,
            whitelist: rows(&pc.whitelist),
            blacklist: rows(&pc.blacklist),
            listen_since: self.open_since.get(&port).copied(),
            last_access_at: last.map(|l| l.0),
            last_access_ip: last.map(|l| l.1),
        })
    }
}

/// One row per process: host holders first, then the container processes
/// reached through docker-proxy.
pub fn proc_rows(owners: Vec<procfs::PortOwner>) -> Vec<ProcRow> {
    let mut out = vec![];
    for o in owners {
        let tagged = o
            .host
            .into_iter()
            .map(|p| (p, false))
            .chain(o.inner.into_iter().map(|p| (p, true)));
        for (p, via_proxy) in tagged {
            out.push(ProcRow {
                port: o.port,
                proto: o.proto.to_string(),
                pid: p.pid,
                ppid: p.ppid,
                name: p.comm,
                cmdline: p.cmdline,
                container: p.container,
                via_proxy,
                start_time: p.start_time,
            });
        }
    }
    out
}

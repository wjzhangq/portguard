//! Outbound anomaly detection. Alerts only: never blocks traffic or touches nftables rules.
//!
//! Two detectors, both pure (time is injected by the caller):
//! - outbound SSH brute force, fed by ctnetlink NEW events (`Detector::on_new`);
//! - long-lived outbound TCP connections, fed by periodic conntrack dumps (`Detector::on_scan`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;

use crate::conntrack::{self, Conn};
use crate::types::EgressConfig;

/// Maximum tracked destinations (SSH) and connections (long-lived TCP).
pub const MAX_ENTRIES: usize = 10_000;

/// Default capacity of the alert log.
pub const MAX_LOG_ENTRIES: usize = 1_000;

const SSH_PORT: u16 = 22;

/// Alert kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// Repeated new SSH connections to one external destination.
    SshBruteForce,
    /// Outbound TCP connection alive longer than the configured threshold.
    LongConn,
}

/// Process information attached to an egress alert (when available).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertProc {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// Process name (comm).
    pub name: String,
    /// Full command line.
    pub cmdline: String,
    /// 12-char short container ID, `None` for host processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

impl From<&crate::procfs::ProcInfo> for AlertProc {
    fn from(p: &crate::procfs::ProcInfo) -> Self {
        AlertProc {
            pid: p.pid,
            ppid: p.ppid,
            name: p.comm.clone(),
            cmdline: p.cmdline.clone(),
            container: p.container.clone(),
        }
    }
}

/// One egress alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Assigned by `EgressLog::push`, starting at 1.
    pub seq: u64,
    pub kind: AlertKind,
    pub dst: Ipv4Addr,
    pub dport: u16,
    /// New connections inside the window (`ssh_brute_force` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// Observed connection lifetime in seconds (`long_conn` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    /// Initiating processes for `long_conn` alerts (when available).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub procs: Vec<AlertProc>,
    pub ts: DateTime<Utc>,
}

/// Bounded alert log. The oldest alert is evicted when full and counted in `dropped`.
#[derive(Debug)]
pub struct EgressLog {
    entries: VecDeque<Alert>,
    capacity: usize,
    seq: u64,
    dropped: u64,
}

impl EgressLog {
    pub fn new(capacity: usize) -> Self {
        EgressLog {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            seq: 0,
            dropped: 0,
        }
    }

    /// Store an alert, assign its sequence number and return the stored copy.
    pub fn push(&mut self, mut alert: Alert) -> Alert {
        self.seq += 1;
        alert.seq = self.seq;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
            self.dropped += 1;
        }
        self.entries.push_back(alert.clone());
        alert
    }

    /// The newest `limit` alerts, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<Alert> {
        let skip = self.entries.len().saturating_sub(limit);
        self.entries.iter().skip(skip).cloned().collect()
    }

    /// Alerts with `seq > after`, oldest first, plus how many such alerts were already evicted.
    pub fn since(&self, after: u64) -> (u64, Vec<Alert>) {
        let first = self.entries.front().map_or(self.seq + 1, |a| a.seq);
        let lost = first.saturating_sub(after.saturating_add(1));
        let v = self
            .entries
            .iter()
            .filter(|a| a.seq > after)
            .cloned()
            .collect();
        (lost, v)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Alerts evicted because the log was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Sequence number of the newest alert (0 when none was ever logged).
    pub fn last_seq(&self) -> u64 {
        self.seq
    }
}

impl Default for EgressLog {
    fn default() -> Self {
        EgressLog::new(MAX_LOG_ENTRIES)
    }
}

/// Built-in destinations that are never treated as outbound.
const DEFAULT_ALLOW: [(Ipv4Addr, u8); 6] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
];

fn in_default_allow(ip: Ipv4Addr) -> bool {
    let ip = u32::from(ip);
    DEFAULT_ALLOW.iter().any(|&(net, len)| {
        let mask = u32::MAX << (32 - len);
        ip & mask == u32::from(net)
    })
}

#[derive(Debug, Default)]
struct SshPeer {
    /// New connection times inside the current window, oldest first.
    times: VecDeque<DateTime<Utc>>,
    /// No further alert for this destination before this time.
    cooldown_until: Option<DateTime<Utc>>,
}

#[derive(Debug)]
struct LongConn {
    first_seen: DateTime<Utc>,
    alerted: bool,
}

type ConnKey = (u8, Ipv4Addr, u16, Ipv4Addr, u16);

fn key(c: &Conn) -> ConnKey {
    (c.proto, c.src, c.sport, c.dst, c.dport)
}

/// Max distinct destination ports kept in an egress summary.
pub const SUMMARY_TOP_DPORTS: usize = 20;

/// Outbound anomaly detector. Every alert it raises is also stored in its `EgressLog`.
#[derive(Debug)]
pub struct Detector {
    config: EgressConfig,
    local_ips: HashSet<Ipv4Addr>,
    ssh: HashMap<Ipv4Addr, SshPeer>,
    long: HashMap<ConnKey, LongConn>,
    pub log: EgressLog,
    /// NEW outbound TCP/UDP counts by dport since the last [`Detector::take_summary`].
    new_tcp: HashMap<u16, u64>,
    new_udp: HashMap<u16, u64>,
    new_tcp_total: u64,
    new_udp_total: u64,
    /// Established outbound TCP by dport from the last [`Detector::on_scan`].
    est_by_dport: HashMap<u16, u64>,
    est_total: u64,
    /// Instant of the previous `take_summary` (for `interval_secs`).
    summary_since: Option<DateTime<Utc>>,
}

impl Detector {
    pub fn new(config: EgressConfig) -> Self {
        Detector {
            config,
            local_ips: HashSet::new(),
            ssh: HashMap::new(),
            long: HashMap::new(),
            log: EgressLog::default(),
            new_tcp: HashMap::new(),
            new_udp: HashMap::new(),
            new_tcp_total: 0,
            new_udp_total: 0,
            est_by_dport: HashMap::new(),
            est_total: 0,
            summary_since: None,
        }
    }

    pub fn config(&self) -> &EgressConfig {
        &self.config
    }

    /// Apply a reloaded configuration. SSH windows are reset when their parameters change;
    /// long-connection timers are kept. Disabling clears all detector state.
    pub fn set_config(&mut self, config: EgressConfig) {
        if config.ssh_window != self.config.ssh_window
            || config.ssh_threshold != self.config.ssh_threshold
            || !config.enabled
        {
            self.ssh.clear();
        }
        if !config.enabled {
            self.long.clear();
            self.clear_summary();
        }
        self.config = config;
    }

    /// Replace the set of local IPv4 addresses; only connections from these are outbound.
    pub fn set_local_ips(&mut self, ips: impl IntoIterator<Item = Ipv4Addr>) {
        self.local_ips = ips.into_iter().collect();
    }

    /// Whether `c` leaves this host for a non-whitelisted destination.
    pub(crate) fn is_outbound(&self, c: &Conn) -> bool {
        !c.is_local()
            && self.local_ips.contains(&c.src)
            && !self.local_ips.contains(&c.dst)
            && !in_default_allow(c.dst)
            && !self.config.allow.iter().any(|n| n.contains(c.dst))
    }

    fn window(&self) -> chrono::Duration {
        chrono::Duration::from_std(*self.config.ssh_window).unwrap_or(chrono::Duration::MAX)
    }

    fn clear_summary(&mut self) {
        self.new_tcp.clear();
        self.new_udp.clear();
        self.new_tcp_total = 0;
        self.new_udp_total = 0;
        self.est_by_dport.clear();
        self.est_total = 0;
        self.summary_since = None;
    }

    /// Count one NEW outbound connection for `egress_summary` (all ports/protos).
    pub fn on_new_count(&mut self, c: &Conn) {
        if !self.config.enabled || !self.is_outbound(c) {
            return;
        }
        match c.proto {
            conntrack::TCP => {
                self.new_tcp_total = self.new_tcp_total.saturating_add(1);
                *self.new_tcp.entry(c.dport).or_default() += 1;
            }
            conntrack::UDP => {
                self.new_udp_total = self.new_udp_total.saturating_add(1);
                *self.new_udp.entry(c.dport).or_default() += 1;
            }
            _ => {}
        }
    }

    /// Drain NEW counters and the last established snapshot into a summary.
    pub fn take_summary(&mut self, now: DateTime<Utc>) -> crate::remote::msg::EgressSummary {
        let interval_secs = self
            .summary_since
            .map(|t| (now - t).num_seconds().max(0) as u64)
            .unwrap_or(0);
        self.summary_since = Some(now);

        let mut dports: HashSet<u16> = self.new_tcp.keys().copied().collect();
        dports.extend(self.new_udp.keys().copied());
        dports.extend(self.est_by_dport.keys().copied());
        let mut by_dport: Vec<crate::remote::msg::EgressDport> = dports
            .into_iter()
            .map(|dport| crate::remote::msg::EgressDport {
                dport,
                new_tcp: self.new_tcp.remove(&dport).unwrap_or(0),
                new_udp: self.new_udp.remove(&dport).unwrap_or(0),
                established: *self.est_by_dport.get(&dport).unwrap_or(&0),
            })
            .collect();
        by_dport.sort_by(|a, b| {
            let a_n = a.new_tcp + a.new_udp + a.established;
            let b_n = b.new_tcp + b.new_udp + b.established;
            b_n.cmp(&a_n).then(a.dport.cmp(&b.dport))
        });
        by_dport.truncate(SUMMARY_TOP_DPORTS);
        self.new_tcp.clear();
        self.new_udp.clear();
        crate::remote::msg::EgressSummary {
            interval_secs,
            new_tcp: std::mem::take(&mut self.new_tcp_total),
            new_udp: std::mem::take(&mut self.new_udp_total),
            established: self.est_total,
            by_dport,
        }
    }

    /// Handle one new connection event. Returns the alert it raised, if any.
    /// Counts all outbound NEW connections for the summary first.
    pub fn on_new(&mut self, c: &Conn, now: DateTime<Utc>) -> Option<Alert> {
        self.on_new_count(c);
        if !self.config.enabled
            || c.proto != conntrack::TCP
            || c.dport != SSH_PORT
            || !self.is_outbound(c)
        {
            return None;
        }
        let window = self.window();
        let threshold = self.config.ssh_threshold.max(1) as usize;
        let cutoff = now
            .checked_sub_signed(window)
            .unwrap_or(DateTime::<Utc>::MIN_UTC);

        if !self.ssh.contains_key(&c.dst) && self.ssh.len() >= MAX_ENTRIES {
            // Evict idle destinations before giving up on the new one.
            self.ssh.retain(|_, p| {
                p.times.retain(|t| *t > cutoff);
                !p.times.is_empty() || p.cooldown_until.is_some_and(|u| u > now)
            });
            if self.ssh.len() >= MAX_ENTRIES {
                return None;
            }
        }

        let peer = self.ssh.entry(c.dst).or_default();
        while peer.times.front().is_some_and(|t| *t <= cutoff) {
            peer.times.pop_front();
        }
        peer.times.push_back(now);
        while peer.times.len() > threshold {
            peer.times.pop_front();
        }
        if peer.times.len() < threshold || peer.cooldown_until.is_some_and(|u| u > now) {
            return None;
        }
        peer.cooldown_until = Some(
            now.checked_add_signed(window)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        );
        let count = peer.times.len() as u32;
        Some(self.log.push(Alert {
            seq: 0,
            kind: AlertKind::SshBruteForce,
            dst: c.dst,
            dport: c.dport,
            count: Some(count),
            duration: None,
            procs: Vec::new(),
            ts: now,
        }))
    }

    /// Handle one conntrack dump (connection plus TCP state). Returns new alerts.
    pub fn on_scan(
        &mut self,
        conns: &[(Conn, Option<u8>)],
        now: DateTime<Utc>,
        mut owners: impl FnMut(&Conn) -> Vec<AlertProc>,
    ) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if !self.config.enabled {
            self.long.clear();
            self.est_by_dport.clear();
            self.est_total = 0;
            return alerts;
        }
        let threshold =
            chrono::Duration::from_std(*self.config.long_conn).unwrap_or(chrono::Duration::MAX);
        let mut seen = HashSet::new();
        let mut est_by_dport: HashMap<u16, u64> = HashMap::new();
        let mut est_total = 0u64;
        for (c, state) in conns {
            if c.proto != conntrack::TCP
                || *state != Some(conntrack::TCP_ESTABLISHED)
                || !self.is_outbound(c)
            {
                continue;
            }
            est_total = est_total.saturating_add(1);
            *est_by_dport.entry(c.dport).or_default() += 1;
            let k = key(c);
            seen.insert(k);
            if !self.long.contains_key(&k) {
                if self.long.len() >= MAX_ENTRIES {
                    continue;
                }
                self.long.insert(
                    k,
                    LongConn {
                        first_seen: now,
                        alerted: false,
                    },
                );
            }
            let entry = self.long.get_mut(&k).expect("entry inserted above");
            let age = now.signed_duration_since(entry.first_seen);
            if !entry.alerted && age >= threshold {
                entry.alerted = true;
                let procs = owners(c);
                alerts.push(self.log.push(Alert {
                    seq: 0,
                    kind: AlertKind::LongConn,
                    dst: c.dst,
                    dport: c.dport,
                    count: None,
                    duration: Some(age.num_seconds().max(0) as u64),
                    procs,
                    ts: now,
                }));
            }
        }
        self.long.retain(|k, _| seen.contains(k));
        self.est_by_dport = est_by_dport;
        self.est_total = est_total;
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::str::FromStr;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    fn conn(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Conn {
        Conn {
            proto,
            src,
            dst,
            sport,
            dport,
        }
    }

    fn ssh(dst: Ipv4Addr, sport: u16) -> Conn {
        conn(conntrack::TCP, LOCAL, dst, sport, SSH_PORT)
    }

    fn detector(config: EgressConfig) -> Detector {
        let mut d = Detector::new(config);
        d.set_local_ips([LOCAL]);
        d
    }

    fn established(c: Conn) -> (Conn, Option<u8>) {
        (c, Some(conntrack::TCP_ESTABLISHED))
    }

    #[test]
    fn ssh_alert_at_threshold() {
        let mut d = detector(EgressConfig::default());
        for i in 0..4 {
            assert!(d.on_new(&ssh(REMOTE, 40000 + i), t(i as i64)).is_none());
        }
        let a = d
            .on_new(&ssh(REMOTE, 40004), t(4))
            .expect("alert at 5th connection");
        assert_eq!(a.kind, AlertKind::SshBruteForce);
        assert_eq!(a.dst, REMOTE);
        assert_eq!(a.count, Some(5));
        assert_eq!(a.seq, 1);
        assert_eq!(d.log.len(), 1);
    }

    #[test]
    fn ssh_window_expires_old_connections() {
        let mut d = detector(EgressConfig::default());
        for i in 0..4 {
            d.on_new(&ssh(REMOTE, 40000 + i), t(i as i64 * 20));
        }
        // The first connection (t=0) has left the 60s window by t=61.
        assert!(d.on_new(&ssh(REMOTE, 40010), t(61)).is_none());
        assert!(d.log.is_empty());
    }

    #[test]
    fn ssh_cooldown_suppresses_repeat_alerts() {
        let mut d = detector(EgressConfig::default());
        for i in 0..5 {
            d.on_new(&ssh(REMOTE, 40000 + i), t(i as i64));
        }
        assert_eq!(d.log.len(), 1);
        for i in 5..20 {
            assert!(d.on_new(&ssh(REMOTE, 40000 + i), t(i as i64)).is_none());
        }
        // Cooldown ends 60s after the alert at t=4.
        assert!(d.on_new(&ssh(REMOTE, 41000), t(65)).is_some());
        assert_eq!(d.log.len(), 2);
    }

    #[test]
    fn ssh_ignores_whitelist_non_local_and_other_ports() {
        let cfg = EgressConfig {
            allow: vec!["203.0.113.0/24".parse().unwrap()],
            ..EgressConfig::default()
        };
        let mut d = detector(cfg);
        let private = Ipv4Addr::new(192, 168, 1, 5);
        let other = Ipv4Addr::new(8, 8, 8, 8);
        let foreign_src = Ipv4Addr::new(10, 9, 9, 9);
        for i in 0..10 {
            let s = 40000 + i;
            assert!(d.on_new(&ssh(REMOTE, s), t(0)).is_none());
            assert!(d.on_new(&ssh(private, s), t(0)).is_none());
            assert!(d
                .on_new(&conn(conntrack::TCP, foreign_src, other, s, 22), t(0))
                .is_none());
            assert!(d
                .on_new(&conn(conntrack::TCP, LOCAL, other, s, 2222), t(0))
                .is_none());
            assert!(d
                .on_new(&conn(conntrack::UDP, LOCAL, other, s, 22), t(0))
                .is_none());
        }
        assert!(d.log.is_empty());
    }

    #[test]
    fn disabled_detector_raises_nothing() {
        let cfg = EgressConfig {
            enabled: false,
            ..EgressConfig::default()
        };
        let mut d = detector(cfg);
        for i in 0..10 {
            assert!(d.on_new(&ssh(REMOTE, 40000 + i), t(0)).is_none());
        }
        assert!(d
            .on_scan(&[established(ssh(REMOTE, 1))], t(0), |_| Vec::new())
            .is_empty());
        assert!(d
            .on_scan(&[established(ssh(REMOTE, 1))], t(7200), |_| Vec::new())
            .is_empty());
    }

    #[test]
    fn long_conn_alerts_once() {
        let mut d = detector(EgressConfig::default());
        let c = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        assert!(d
            .on_scan(&[established(c)], t(0), |_| Vec::new())
            .is_empty());
        assert!(d
            .on_scan(&[established(c)], t(3599), |_| Vec::new())
            .is_empty());
        let alerts = d.on_scan(&[established(c)], t(3600), |_| Vec::new());
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::LongConn);
        assert_eq!(alerts[0].dport, 443);
        assert_eq!(alerts[0].duration, Some(3600));
        assert!(alerts[0].procs.is_empty());
        assert!(d
            .on_scan(&[established(c)], t(7200), |_| Vec::new())
            .is_empty());
        assert_eq!(d.log.len(), 1);
    }

    #[test]
    fn long_conn_timer_resets_when_connection_disappears() {
        let mut d = detector(EgressConfig::default());
        let c = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        d.on_scan(&[established(c)], t(0), |_| Vec::new());
        d.on_scan(&[], t(1800), |_| Vec::new());
        assert!(d
            .on_scan(&[established(c)], t(3600), |_| Vec::new())
            .is_empty());
        assert_eq!(
            d.on_scan(&[established(c)], t(7200), |_| Vec::new()).len(),
            1
        );
    }

    #[test]
    fn long_conn_ignores_non_established_and_whitelisted() {
        let mut d = detector(EgressConfig::default());
        let c = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        let private = conn(
            conntrack::TCP,
            LOCAL,
            Ipv4Addr::new(10, 1, 2, 3),
            50001,
            443,
        );
        let udp = conn(conntrack::UDP, LOCAL, REMOTE, 50002, 443);
        let scan = [(c, Some(2)), (c, None), established(private), (udp, None)];
        d.on_scan(&scan, t(0), |_| Vec::new());
        assert!(d.on_scan(&scan, t(7200), |_| Vec::new()).is_empty());
        assert!(d.long.is_empty());
    }

    #[test]
    fn set_config_resets_ssh_state_on_change() {
        let mut d = detector(EgressConfig::default());
        for i in 0..4 {
            d.on_new(&ssh(REMOTE, 40000 + i), t(0));
        }
        let cfg = EgressConfig {
            ssh_threshold: 6,
            ..EgressConfig::default()
        };
        d.set_config(cfg);
        assert!(d.ssh.is_empty());
        let c = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        d.on_scan(&[established(c)], t(0), |_| Vec::new());
        let cfg = EgressConfig {
            long_conn: humantime::Duration::from_str("10m").unwrap(),
            ..EgressConfig::default()
        };
        d.set_config(cfg);
        assert_eq!(d.long.len(), 1);
        assert_eq!(
            d.on_scan(&[established(c)], t(600), |_| Vec::new()).len(),
            1
        );
    }

    fn alert(n: u16) -> Alert {
        Alert {
            seq: 0,
            kind: AlertKind::LongConn,
            dst: REMOTE,
            dport: n,
            count: None,
            duration: Some(1),
            procs: Vec::new(),
            ts: t(0),
        }
    }

    fn proc_info() -> AlertProc {
        AlertProc {
            pid: 4321,
            ppid: 1,
            name: "curl".into(),
            cmdline: "curl https://example.com".into(),
            container: Some("0123456789ab".into()),
        }
    }

    #[test]
    fn long_conn_alert_carries_owner_processes() {
        let mut d = detector(EgressConfig::default());
        let c = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        let mut calls = Vec::new();
        let mut owners = |x: &Conn| {
            calls.push(*x);
            vec![proc_info()]
        };
        assert!(d.on_scan(&[established(c)], t(0), &mut owners).is_empty());
        assert!(d.on_scan(&[established(c)], t(60), &mut owners).is_empty());
        let alerts = d.on_scan(&[established(c)], t(3600), &mut owners);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].procs, vec![proc_info()]);
        assert_eq!(d.log.recent(1)[0].procs, vec![proc_info()]);
        d.on_scan(&[established(c)], t(7200), &mut owners);
        // The owner lookup runs only when the alert is raised.
        assert_eq!(calls, vec![c]);
    }

    #[test]
    fn log_overflow_recent_and_since() {
        let mut log = EgressLog::new(3);
        assert_eq!(log.since(0), (0, vec![]));
        for n in 1..=5 {
            log.push(alert(n));
        }
        assert_eq!(log.len(), 3);
        assert_eq!(log.dropped(), 2);
        assert_eq!(log.last_seq(), 5);
        let seqs = |v: Vec<Alert>| v.into_iter().map(|a| a.seq).collect::<Vec<_>>();
        assert_eq!(seqs(log.recent(2)), vec![4, 5]);
        assert_eq!(seqs(log.recent(10)), vec![3, 4, 5]);
        let (lost, v) = log.since(0);
        assert_eq!((lost, seqs(v)), (2, vec![3, 4, 5]));
        let (lost, v) = log.since(3);
        assert_eq!((lost, seqs(v)), (0, vec![4, 5]));
        assert_eq!(log.since(5), (0, vec![]));
    }

    #[test]
    fn summary_counts_new_and_established() {
        let mut d = detector(EgressConfig::default());
        let other = Ipv4Addr::new(8, 8, 8, 8);
        for i in 0..3 {
            d.on_new_count(&conn(conntrack::TCP, LOCAL, REMOTE, 40000 + i, 443));
        }
        d.on_new_count(&conn(conntrack::UDP, LOCAL, REMOTE, 50000, 53));
        d.on_new_count(&conn(conntrack::TCP, LOCAL, other, 50001, 22));
        // Whitelisted / non-outbound ignored.
        d.on_new_count(&conn(
            conntrack::TCP,
            LOCAL,
            Ipv4Addr::new(10, 1, 2, 3),
            50002,
            443,
        ));
        let c443 = conn(conntrack::TCP, LOCAL, REMOTE, 50000, 443);
        let c22 = conn(conntrack::TCP, LOCAL, other, 50001, 22);
        d.on_scan(&[established(c443), established(c22)], t(0), |_| Vec::new());
        let s1 = d.take_summary(t(10));
        assert_eq!(s1.interval_secs, 0); // first drain
        assert_eq!((s1.new_tcp, s1.new_udp, s1.established), (4, 1, 2));
        assert!(s1.by_dport.iter().any(|r| r.dport == 443 && r.new_tcp == 3));
        assert!(s1.by_dport.iter().any(|r| r.dport == 53 && r.new_udp == 1));
        // Counters reset; established snapshot remains until next scan.
        let s2 = d.take_summary(t(70));
        assert_eq!(s2.interval_secs, 60);
        assert_eq!((s2.new_tcp, s2.new_udp), (0, 0));
        assert_eq!(s2.established, 2);
    }

    #[test]
    fn alert_json_shape() {
        let mut a = alert(443);
        a.seq = 7;
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["kind"], "long_conn");
        assert_eq!(v["dst"], "203.0.113.9");
        assert_eq!(v["duration"], 1);
        assert!(v.get("count").is_none());
        assert!(v.get("procs").is_none());
        let back: Alert = serde_json::from_value(v).unwrap();
        assert_eq!(back, a);

        a.procs = vec![proc_info()];
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["procs"][0]["pid"], 4321);
        assert_eq!(v["procs"][0]["name"], "curl");
        assert_eq!(v["procs"][0]["container"], "0123456789ab");
        let back: Alert = serde_json::from_value(v).unwrap();
        assert_eq!(back, a);
    }
}

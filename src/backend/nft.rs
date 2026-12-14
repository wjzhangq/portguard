//! nftables backend: builds batches from a `Plan` and sends them over
//! NETLINK_NETFILTER. Every batch is one kernel transaction, so a failed
//! apply leaves the previous ruleset in place.

use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use std::os::fd::OwnedFd;

use super::{ApplyOutcome, Backend};
use crate::netlink::{self as nl, ex, Attrs, Msg};
use crate::plan::{Entry, Plan, PortPlan};
use crate::types::Mode;

pub const TABLE: &str = "portguard";
/// Log prefix `pg:<port>:<kind>`: `a` / `b` monitor samples (accepted /
/// blacklisted), `x` blacklist drop, `w` whitelist accept, `m` whitelist miss.
pub const LOG_PREFIX: &str = "pg:";
/// Base chain. It hooks prerouting so Docker `-p` ports are judged on the
/// host port before the nat table DNATs them to a container (dstnat is -100),
/// and after conntrack (-200) so `ct state` is set.
const BASE_CHAIN: &str = "prerouting";
const BASE_PRIORITY: i32 = -150;
const NFT_META_IIFTYPE: u32 = 8;
const ARPHRD_ETHER: u16 = 1;

fn set_names(port: u16, pp: &PortPlan) -> (String, String) {
    let kind = if pp.mode == Mode::Deny {
        "allow"
    } else {
        "block"
    };
    (format!("p{port}_{kind}_ip"), format!("p{port}_{kind}_mac"))
}

fn timeout_ms(e: &Entry, now: DateTime<Utc>) -> Option<u64> {
    e.expires_at
        .map(|t| (t - now).num_milliseconds().max(1) as u64)
}

/// Interval elements for one network: start (with optional timeout) and,
/// unless the range ends at 255.255.255.255, an INTERVAL_END at broadcast+1.
fn ip_elems(net: &crate::types::Net, timeout: Option<u64>) -> Vec<Attrs> {
    let (start, end) = net.range();
    let mut first = nl::elem_key_ip(start);
    if let Some(ms) = timeout {
        first = first.append(nl::elem_timeout_ms(ms));
    }
    let mut v = vec![first];
    if end != u32::MAX {
        v.push(nl::elem_key_ip(end + 1).append(nl::elem_flags(nl::NFT_SET_ELEM_INTERVAL_END)));
    }
    v
}

fn mac_elem(mac: &crate::types::Mac, timeout: Option<u64>) -> Attrs {
    let e = nl::elem_key_mac(&mac.0);
    match timeout {
        Some(ms) => e.append(nl::elem_timeout_ms(ms)),
        None => e,
    }
}

fn regular_chain(name: &str) -> Msg {
    Msg {
        ty: nl::NFT_MSG_NEWCHAIN,
        flags: nl::NLM_F_REQUEST | nl::NLM_F_ACK | nl::NLM_F_CREATE,
        family: nl::NFPROTO_IPV4,
        attrs: Attrs::new()
            .str(nl::NFTA_CHAIN_TABLE, TABLE)
            .str(nl::NFTA_CHAIN_NAME, name),
        what: format!("chain {TABLE}/{name}"),
    }
}

fn lo_index() -> u32 {
    let i = unsafe { libc::if_nametoindex(b"lo\0".as_ptr() as *const libc::c_char) };
    if i == 0 {
        1
    } else {
        i
    }
}

fn rule(chain: &str, exprs: Attrs, what: &str) -> Msg {
    nl::new_rule(TABLE, chain, exprs, format!("rule {chain}: {what}"))
}

/// Rules of a per-port chain. Set ids refer to NEWSET messages in the same batch.
fn port_rules(
    group: u16,
    chain: &str,
    pp: &PortPlan,
    (ip, mac): &(String, String),
    ids: (u32, u32),
) -> Vec<Msg> {
    let (hit, miss) = match pp.mode {
        Mode::Deny => (nl::NF_ACCEPT, nl::NF_DROP),
        _ => (nl::NF_DROP, nl::NF_ACCEPT),
    };
    let port: u16 = chain[1..].parse().unwrap_or(0);
    // Log-only rules (no verdict) go before each verdict rule, so a limit
    // miss falls through to the verdict instead of skipping it.
    let log_expr = |rate: u32, kind: &str| -> Attrs {
        let l = if rate > 0 {
            ex::limit(rate)
        } else {
            Attrs::new()
        };
        l.append(ex::log(group, &format!("{LOG_PREFIX}{port}:{kind}")))
    };
    // Monitor sampling (`a` / `b`).
    let sample = |kind: &str| pp.sample.map(|r| log_expr(r, kind));
    // Access events: `x` blacklist drop, `w` whitelist accept, `m` whitelist miss.
    let access = |kind: &str| pp.access_rate.map(|r| log_expr(r, kind));
    let hit_kind = if pp.mode == Mode::Deny { "w" } else { "x" };
    let mut v = Vec::new();
    let push_hit = |v: &mut Vec<Msg>, m: &dyn Fn() -> Attrs, what: &str| {
        if let Some(l) = sample("b") {
            v.push(rule(chain, m().append(l), &format!("{what} log")));
        }
        if let Some(l) = access(hit_kind) {
            v.push(rule(chain, m().append(l), &format!("{what} access")));
        }
        v.push(rule(
            chain,
            m().append(ex::counter()).append(ex::verdict(hit)),
            what,
        ));
    };
    if pp.has_ip_rule() {
        let m = || ex::payload(nl::NFT_PAYLOAD_NETWORK_HEADER, 12, 4).append(ex::lookup(ip, ids.0));
        push_hit(&mut v, &m, "ip saddr");
    }
    // Only read the link-layer source on Ethernet interfaces.
    let m = || {
        ex::meta(NFT_META_IIFTYPE)
            .append(ex::cmp(nl::NFT_CMP_EQ, &ARPHRD_ETHER.to_ne_bytes()))
            .append(ex::payload(nl::NFT_PAYLOAD_LL_HEADER, 6, 6))
            .append(ex::lookup(mac, ids.1))
    };
    push_hit(&mut v, &m, "ether saddr");
    if let Some(l) = sample("a") {
        v.push(rule(chain, l, "log"));
    }
    if pp.mode == Mode::Deny {
        if let Some(l) = access("m") {
            v.push(rule(chain, l, "access"));
        }
    }
    v.push(rule(
        chain,
        ex::counter().append(ex::verdict(miss)),
        "default",
    ));
    v
}

fn set_msgs(port: u16, pp: &PortPlan, ids: (u32, u32)) -> Vec<Msg> {
    let (ip, mac) = set_names(port, pp);
    let extra = if pp.mode == Mode::Deny {
        0
    } else {
        nl::NFT_SET_TIMEOUT
    };
    vec![
        nl::new_set_with_id(
            TABLE,
            &ip,
            nl::NFT_TYPE_IPV4_ADDR,
            4,
            nl::NFT_SET_INTERVAL | extra,
            ids.0,
        ),
        nl::new_set_with_id(TABLE, &mac, nl::NFT_TYPE_ETHER_ADDR, 6, extra, ids.1),
    ]
}

/// NEWSETELEM / DELSETELEM messages for the given entries (empty lists skipped).
fn elem_msgs<'a>(
    port: u16,
    pp: &PortPlan,
    ips: impl Iterator<Item = (&'a crate::types::Net, &'a Entry)>,
    macs: impl Iterator<Item = (&'a crate::types::Mac, &'a Entry)>,
    now: DateTime<Utc>,
    add: bool,
) -> Vec<Msg> {
    let (ip_set, mac_set) = set_names(port, pp);
    // Deletes only need the key (plus INTERVAL_END flag on end elements).
    let t = |e: &Entry| if add { timeout_ms(e, now) } else { None };
    let ip_e: Vec<Attrs> = ips.flat_map(|(n, e)| ip_elems(n, t(e))).collect();
    let mac_e: Vec<Attrs> = macs.map(|(m, e)| mac_elem(m, t(e))).collect();
    let mk = if add {
        nl::add_set_elems
    } else {
        nl::del_set_elems
    };
    let mut v = Vec::new();
    if !ip_e.is_empty() {
        v.push(mk(TABLE, &ip_set, ip_e));
    }
    if !mac_e.is_empty() {
        v.push(mk(TABLE, &mac_set, mac_e));
    }
    v
}

/// Whole-table replace in one transaction. If any message fails the kernel
/// aborts the batch and the old table stays live. Counters restart at zero.
pub fn full_batch(plan: &Plan, now: DateTime<Utc>) -> Vec<Msg> {
    // NEWTABLE without EXCL succeeds whether or not the table exists, so the
    // DELTABLE that follows never fails with ENOENT.
    let mut msgs = vec![
        Msg::new_table(TABLE),
        Msg::del_table(TABLE),
        Msg::new_table(TABLE),
    ];
    msgs.push(Msg::new_chain(
        TABLE,
        BASE_CHAIN,
        nl::NF_INET_PRE_ROUTING,
        BASE_PRIORITY,
        nl::NF_ACCEPT,
    ));
    for (i, (&port, pp)) in plan.ports.iter().enumerate() {
        let id = (2 * i as u32 + 1, 2 * i as u32 + 2);
        msgs.extend(set_msgs(port, pp, id));
        msgs.extend(elem_msgs(
            port,
            pp,
            pp.ips.iter(),
            pp.macs.iter(),
            now,
            true,
        ));
        let chain = format!("p{port}");
        msgs.push(regular_chain(&chain));
        msgs.extend(port_rules(
            plan.nflog_group,
            &chain,
            pp,
            &set_names(port, pp),
            id,
        ));
    }
    let lo = ex::meta(nl::NFT_META_IIF)
        .append(ex::cmp(nl::NFT_CMP_EQ, &lo_index().to_ne_bytes()))
        .append(ex::verdict(nl::NF_ACCEPT));
    msgs.push(rule(BASE_CHAIN, lo, "iif lo"));
    // Traffic routed on to another host is not inbound access to this host.
    let routed = ex::fib_daddr_type()
        .append(ex::cmp(nl::NFT_CMP_EQ, &nl::RTN_UNICAST.to_ne_bytes()))
        .append(ex::verdict(nl::NF_ACCEPT));
    msgs.push(rule(BASE_CHAIN, routed, "fib daddr type unicast"));
    let est = ex::ct_state_any(nl::CT_STATE_ESTABLISHED | nl::CT_STATE_RELATED)
        .append(ex::verdict(nl::NF_ACCEPT));
    msgs.push(rule(BASE_CHAIN, est, "ct state established,related"));
    for &port in plan.ports.keys() {
        for (proto, name) in [(6u8, "tcp"), (17u8, "udp")] {
            let e = ex::meta(nl::NFT_META_L4PROTO)
                .append(ex::cmp(nl::NFT_CMP_EQ, &[proto]))
                .append(ex::payload(nl::NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2))
                .append(ex::cmp(nl::NFT_CMP_EQ, &port.to_be_bytes()))
                .append(ex::ct_state_any(nl::CT_STATE_NEW))
                .append(ex::jump(&format!("p{port}")));
            msgs.push(rule(BASE_CHAIN, e, &format!("{name} dport {port}")));
        }
    }
    msgs
}

/// Element-only update between two plans of the same shape. `old` must
/// already exclude entries the kernel has expired. Deletes go first so a
/// changed entry (e.g. new expiry) is removed and re-added.
pub fn diff_batch(old: &Plan, new: &Plan, now: DateTime<Utc>) -> Vec<Msg> {
    let mut dels = Vec::new();
    let mut adds = Vec::new();
    for (&port, np) in &new.ports {
        let Some(op) = old.ports.get(&port) else {
            continue;
        };
        let gone_ip = op.ips.iter().filter(|(k, v)| np.ips.get(k) != Some(v));
        let gone_mac = op.macs.iter().filter(|(k, v)| np.macs.get(k) != Some(v));
        dels.extend(elem_msgs(port, np, gone_ip, gone_mac, now, false));
        let new_ip = np.ips.iter().filter(|(k, v)| op.ips.get(k) != Some(v));
        let new_mac = np.macs.iter().filter(|(k, v)| op.macs.get(k) != Some(v));
        adds.extend(elem_msgs(port, np, new_ip, new_mac, now, true));
    }
    dels.extend(adds);
    dels
}

pub struct NftBackend {
    fd: OwnedFd,
    current: Option<Plan>,
}

impl NftBackend {
    pub fn new() -> Result<Self> {
        Ok(Self {
            fd: nl::open()?,
            current: None,
        })
    }

    fn send(&self, msgs: &[Msg]) -> Result<()> {
        match nl::send(&self.fd, msgs)? {
            (_, None) => Ok(()),
            (_, Some(e)) => bail!("nftables transaction failed, kernel kept previous rules: {e}"),
        }
    }
}

impl Backend for NftBackend {
    /// Same shape as the live plan: send only the element diff. Otherwise,
    /// or if the diff fails (e.g. an element expired in between), replace
    /// the whole table atomically. A full replace zeroes counters; that is
    /// reported via [`ApplyOutcome::counters_cleared`].
    fn apply(&mut self, plan: &Plan, now: DateTime<Utc>) -> Result<ApplyOutcome> {
        if let Some(cur) = self.current.as_ref().filter(|c| c.same_shape(plan)) {
            let msgs = diff_batch(&cur.without_expired(now), plan, now);
            match if msgs.is_empty() {
                Ok(())
            } else {
                self.send(&msgs)
            } {
                Ok(()) => {
                    self.current = Some(plan.clone());
                    return Ok(ApplyOutcome {
                        counters_cleared: false,
                    });
                }
                Err(e) => tracing::warn!("incremental update failed, replacing whole table: {e:#}"),
            }
        }
        self.send(&full_batch(plan, now))?;
        self.current = Some(plan.clone());
        Ok(ApplyOutcome {
            counters_cleared: true,
        })
    }

    fn destroy(&mut self) -> Result<()> {
        // NEWTABLE first so DELTABLE succeeds even if the table is gone.
        self.send(&[Msg::new_table(TABLE), Msg::del_table(TABLE)])?;
        self.current = None;
        Ok(())
    }

    fn current(&self) -> Option<&Plan> {
        self.current.as_ref()
    }
}

/// Packet counts of one port chain: rules that matched a set (`hit`) and
/// the final default rule (`miss`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainCounters {
    pub hit: u64,
    pub miss: u64,
}

/// Read the counters of every `p<port>` chain in the portguard table.
pub fn read_counters() -> Result<std::collections::BTreeMap<u16, ChainCounters>> {
    let fd = nl::open_with_timeout(2)?;
    let ty = ((nl::NFNL_SUBSYS_NFTABLES as u16) << 8) | nl::NFT_MSG_GETRULE;
    let attrs = Attrs::new().str(nl::NFTA_RULE_TABLE, TABLE);
    let resp = nl::request(&fd, ty, nl::NLM_F_DUMP, nl::NFPROTO_IPV4, 0, &attrs.0)?;
    let mut out = std::collections::BTreeMap::new();
    for r in resp {
        let a = nl::parse_attrs(&r.data);
        if nl::attr_str(&a, nl::NFTA_RULE_TABLE).as_deref() != Some(TABLE) {
            continue;
        }
        let Some(port) = nl::attr_str(&a, nl::NFTA_RULE_CHAIN)
            .and_then(|c| c.strip_prefix('p').and_then(|p| p.parse::<u16>().ok()))
        else {
            continue;
        };
        let Some(exprs) = nl::attr(&a, nl::NFTA_RULE_EXPRESSIONS) else {
            continue;
        };
        let (mut lookup, mut packets) = (false, None);
        for (_, e) in nl::parse_attrs(exprs) {
            let e = nl::parse_attrs(e);
            let data = nl::attr(&e, nl::NFTA_EXPR_DATA).map(nl::parse_attrs);
            match nl::attr_str(&e, nl::NFTA_EXPR_NAME).as_deref() {
                Some("lookup") => lookup = true,
                Some("counter") => {
                    packets = data.and_then(|d| nl::attr_be64(&d, nl::NFTA_COUNTER_PACKETS))
                }
                _ => {}
            }
        }
        let Some(n) = packets else { continue };
        let c: &mut ChainCounters = out.entry(port).or_default();
        if lookup {
            c.hit += n;
        } else {
            c.miss += n;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    fn now() -> DateTime<Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    fn plan(y: &str) -> Plan {
        Plan::build(&parse(y, now()).unwrap().0, &[], now()).unwrap()
    }

    fn whats(m: &[Msg]) -> Vec<&str> {
        m.iter().map(|m| m.what.as_str()).collect()
    }

    #[test]
    fn full_batch_replaces_table_atomically() {
        let m = full_batch(
            &plan("ports: {3306: {mode: deny, whitelist: [{ip: 10.0.0.0/24}]}}"),
            now(),
        );
        let ty: Vec<u16> = m.iter().take(3).map(|m| m.ty).collect();
        assert_eq!(
            ty,
            [
                nl::NFT_MSG_NEWTABLE,
                nl::NFT_MSG_DELTABLE,
                nl::NFT_MSG_NEWTABLE
            ]
        );
        let w = whats(&m);
        assert!(w.contains(&"set portguard/p3306_allow_ip"));
        assert!(w.contains(&"set portguard/p22_block_ip"));
        assert!(w.contains(&"rule p3306: ip saddr"));
        assert!(w.contains(&"rule prerouting: tcp dport 3306"));
        assert!(w.contains(&"rule prerouting: udp dport 22"));
        let base: Vec<&str> = w
            .iter()
            .copied()
            .filter(|s| s.starts_with("rule prerouting:"))
            .take(3)
            .collect();
        assert_eq!(
            base,
            [
                "rule prerouting: iif lo",
                "rule prerouting: fib daddr type unicast",
                "rule prerouting: ct state established,related"
            ]
        );
    }

    #[test]
    fn base_chain_hooks_prerouting_before_dnat() {
        let m = full_batch(&plan("ports: {}"), now());
        let c = m
            .iter()
            .find(|m| m.ty == nl::NFT_MSG_NEWCHAIN && m.what.ends_with("/prerouting"))
            .expect("base chain");
        let a = nl::parse_attrs(&c.attrs.0);
        let hook = nl::parse_attrs(nl::attr(&a, nl::NFTA_CHAIN_HOOK).unwrap());
        assert_eq!(
            nl::attr_be32(&hook, nl::NFTA_HOOK_HOOKNUM),
            Some(nl::NF_INET_PRE_ROUTING)
        );
        let prio = nl::attr_be32(&hook, nl::NFTA_HOOK_PRIORITY).unwrap() as i32;
        assert!(prio > -200 && prio < -100, "priority {prio}");
    }

    #[test]
    fn mac_only_has_no_ip_rule() {
        let m = full_batch(&plan("ports: {5900: {mode: deny, mac_only: true}}"), now());
        let w = whats(&m);
        assert!(!w.contains(&"rule p5900: ip saddr"));
        assert!(w.contains(&"rule p5900: ether saddr"));
    }

    #[test]
    fn monitor_ports_get_log_rules() {
        let w = |y: &str| {
            let m = full_batch(&plan(y), now());
            m.iter().map(|m| m.what.clone()).collect::<Vec<_>>()
        };
        let mon = w("ports: {80: {mode: monitor}}");
        assert!(mon.contains(&"rule p80: log".to_string()));
        assert!(mon.contains(&"rule p80: ip saddr log".to_string()));
        // allow ports (here protected 22) are not sampled.
        assert!(!mon
            .iter()
            .any(|x| x.starts_with("rule p22:") && x.ends_with("log")));
    }

    #[test]
    fn log_rule_uses_plan_group() {
        let mut p = plan("ports: {80: {mode: monitor}}");
        p.nflog_group = 105;
        let m = full_batch(&p, now());
        let log = m.iter().find(|m| m.what == "rule p80: log").unwrap();
        let a = nl::parse_attrs(&log.attrs.0);
        let exprs = nl::parse_attrs(nl::attr(&a, nl::NFTA_RULE_EXPRESSIONS).unwrap());
        let group = exprs.iter().find_map(|(_, e)| {
            let e = nl::parse_attrs(e);
            (nl::attr_str(&e, nl::NFTA_EXPR_NAME).as_deref() == Some("log")).then(|| {
                let d = nl::parse_attrs(nl::attr(&e, nl::NFTA_EXPR_DATA).unwrap());
                u16::from_be_bytes(
                    nl::attr(&d, nl::NFTA_LOG_GROUP)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            })
        });
        assert_eq!(group, Some(105));
        // A group change alters the rules, so it is a full replace.
        assert!(!p.same_shape(&plan("ports: {80: {mode: monitor}}")));
    }

    #[test]
    fn access_rules_follow_mode() {
        let w = |y: &str, rate: Option<u32>| {
            let mut p = plan(y);
            p.ports.values_mut().for_each(|pp| pp.access_rate = rate);
            let m = full_batch(&p, now());
            m.iter().map(|m| m.what.clone()).collect::<Vec<_>>()
        };
        let y = "ports: {80: {mode: monitor}, 3306: {mode: deny}}";
        let v = w(y, Some(5));
        let has = |s: &str| v.iter().any(|x| x == s);
        // Blacklist ports log hits, whitelist ports log hits and misses.
        assert!(has("rule p22: ip saddr access"));
        assert!(has("rule p80: ether saddr access"));
        assert!(!v.iter().any(|x| x == "rule p80: access"));
        assert!(has("rule p3306: ip saddr access"));
        assert!(has("rule p3306: access"));
        // The access rule sits right before the default verdict.
        let i = v.iter().position(|x| x == "rule p3306: access").unwrap();
        assert_eq!(v[i + 1], "rule p3306: default");
        assert!(!w(y, None).iter().any(|x| x.ends_with("access")));
    }

    #[test]
    fn diff_has_only_element_messages() {
        let a = plan("ports: {80: {mode: deny, whitelist: [{ip: 10.0.0.0/24}, {ip: 10.0.1.1}]}}");
        let b = plan(
            "ports: {80: {mode: deny, whitelist: [{ip: 10.0.1.1}, {mac: aa:bb:cc:dd:ee:ff}]}}",
        );
        let m = diff_batch(&a, &b, now());
        let ty: Vec<u16> = m.iter().map(|m| m.ty).collect();
        assert_eq!(ty, [nl::NFT_MSG_DELSETELEM, nl::NFT_MSG_NEWSETELEM]);
        assert_eq!(
            whats(&m),
            [
                "set portguard/p80_allow_ip del",
                "set portguard/p80_allow_mac add"
            ]
        );
        assert!(diff_batch(&a, &a, now()).is_empty());
    }
}

//! IPv4 conntrack over ctnetlink: list tracked connections and delete them
//! (used to cut established connections when a source loses access), and
//! listen for new-connection events (egress detection).

use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::netlink::{self as nl, Attrs};
use crate::remote::msg::SessionPort;

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
/// Multicast group for new conntrack entries (NFNLGRP_CONNTRACK_NEW).
const NFNLGRP_CONNTRACK_NEW: u32 = 1;
/// TCP_CONNTRACK_ESTABLISHED in the kernel's tcp_conntrack enum.
pub const TCP_ESTABLISHED: u8 = 3;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// Original-direction tuple of a tracked connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conn {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

impl Conn {
    /// Local access never goes through the port chains (PRD 4.3).
    pub fn is_local(&self) -> bool {
        self.src.is_loopback() || self.src == self.dst
    }
}

fn parse_tuple(data: &[u8]) -> Option<Conn> {
    let t = nl::parse_attrs(data);
    let ip = nl::parse_attrs(nl::attr(&t, CTA_TUPLE_IP)?);
    let pr = nl::parse_attrs(nl::attr(&t, CTA_TUPLE_PROTO)?);
    let v4 = |ty| -> Option<Ipv4Addr> {
        let b: [u8; 4] = nl::attr(&ip, ty)?.try_into().ok()?;
        Some(Ipv4Addr::from(b))
    };
    let port = |ty| -> Option<u16> {
        let b: [u8; 2] = nl::attr(&pr, ty)?.try_into().ok()?;
        Some(u16::from_be_bytes(b))
    };
    Some(Conn {
        proto: *nl::attr(&pr, CTA_PROTO_NUM)?.first()?,
        src: v4(CTA_IP_V4_SRC)?,
        dst: v4(CTA_IP_V4_DST)?,
        sport: port(CTA_PROTO_SRC_PORT)?,
        dport: port(CTA_PROTO_DST_PORT)?,
    })
}

/// Parse one conntrack message payload: the original tuple and, for TCP,
/// the conntrack state (`CTA_PROTOINFO_TCP_STATE`).
fn parse_entry(data: &[u8]) -> Option<(Conn, Option<u8>)> {
    let a = nl::parse_attrs(data);
    let conn = parse_tuple(nl::attr(&a, CTA_TUPLE_ORIG)?)?;
    let state = nl::attr(&a, CTA_PROTOINFO)
        .and_then(|p| nl::attr(&nl::parse_attrs(p), CTA_PROTOINFO_TCP).map(nl::parse_attrs))
        .and_then(|t| nl::attr(&t, CTA_PROTOINFO_TCP_STATE)?.first().copied());
    Some((conn, state))
}

/// All IPv4 TCP/UDP connections in the conntrack table.
pub fn list() -> Result<Vec<Conn>> {
    Ok(list_with_state()?.into_iter().map(|(c, _)| c).collect())
}

/// All IPv4 TCP/UDP connections with their TCP state (`None` for UDP).
pub fn list_with_state() -> Result<Vec<(Conn, Option<u8>)>> {
    let fd = nl::open_with_timeout(2)?;
    let ty = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
    let resp = nl::request(&fd, ty, nl::NLM_F_DUMP, nl::NFPROTO_IPV4, 0, &[])?;
    Ok(resp
        .iter()
        .filter_map(|r| parse_entry(&r.data))
        .filter(|(c, _)| c.proto == TCP || c.proto == UDP)
        .collect())
}

/// Receiver for conntrack NEW events (IPv4 TCP/UDP only).
pub struct EventListener {
    fd: OwnedFd,
}

impl EventListener {
    /// Subscribe to NFNLGRP_CONNTRACK_NEW. Needs CAP_NET_ADMIN and
    /// nf_conntrack_netlink.
    pub fn bind() -> Result<Self> {
        let fd = nl::open().context("open conntrack event socket")?;
        nl::add_membership(&fd, NFNLGRP_CONNTRACK_NEW).context("subscribe to conntrack events")?;
        let size: libc::c_int = 1 << 20;
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as u32,
            );
        }
        Ok(Self { fd })
    }

    /// Block until the next batch of events. Returns the new connections and
    /// the number of socket buffer overruns (ENOBUFS) seen before the read.
    pub fn recv(&self) -> Result<(Vec<Conn>, u64)> {
        let mut buf = vec![0u8; 1 << 16];
        let mut overruns = 0u64;
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOBUFS) => {
                        overruns = overruns.saturating_add(1);
                        continue;
                    }
                    _ => return Err(anyhow::Error::from(e).context("recv conntrack events")),
                }
            }
            return Ok((parse_events(&buf[..n as usize]), overruns));
        }
    }
}

/// Decode a buffer of ctnetlink messages into new IPv4 TCP/UDP connections.
fn parse_events(buf: &[u8]) -> Vec<Conn> {
    let ty = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
    nl::decode_msgs(buf)
        .iter()
        .filter(|r| r.ty == ty)
        .filter_map(|r| parse_entry(&r.data))
        .map(|(c, _)| c)
        .filter(|c| c.proto == TCP || c.proto == UDP)
        .collect()
}

fn tuple_attrs(c: &Conn) -> Attrs {
    let ip = Attrs::new()
        .bytes(CTA_IP_V4_SRC, &c.src.octets())
        .bytes(CTA_IP_V4_DST, &c.dst.octets());
    let pr = Attrs::new()
        .bytes(CTA_PROTO_NUM, &[c.proto])
        .be16(CTA_PROTO_SRC_PORT, c.sport)
        .be16(CTA_PROTO_DST_PORT, c.dport);
    Attrs::new().nest(
        CTA_TUPLE_ORIG,
        Attrs::new()
            .nest(CTA_TUPLE_IP, ip)
            .nest(CTA_TUPLE_PROTO, pr),
    )
}

/// Summarize inbound sessions to listening ports.
///
/// A connection counts when its destination port is listening, the source is
/// not a local address (loopback, `src == dst`, or `src` in `local_ips`), and
/// the destination is one of `local_ips`. When `local_ips` is empty, no
/// connections are counted (only zero rows for listening ports) — callers
/// must supply host addresses for a meaningful report.
pub fn summarize_sessions(
    conns: &[(Conn, Option<u8>)],
    listening: &BTreeSet<u16>,
    local_ips: &[Ipv4Addr],
) -> Vec<SessionPort> {
    #[derive(Default)]
    struct Acc {
        tcp_established: u64,
        udp: u64,
        sources: BTreeSet<Ipv4Addr>,
    }
    let mut by_port: BTreeMap<u16, Acc> = BTreeMap::new();
    for (c, state) in conns {
        if local_ips.is_empty()
            || !listening.contains(&c.dport)
            || c.is_local()
            || local_ips.contains(&c.src)
            || !local_ips.contains(&c.dst)
        {
            continue;
        }
        let acc = by_port.entry(c.dport).or_default();
        match c.proto {
            TCP if *state == Some(TCP_ESTABLISHED) => {
                acc.tcp_established += 1;
                acc.sources.insert(c.src);
            }
            UDP => {
                acc.udp += 1;
                acc.sources.insert(c.src);
            }
            _ => {}
        }
    }
    // Include listening ports with no sessions so the report is complete.
    for &p in listening {
        by_port.entry(p).or_default();
    }
    by_port
        .into_iter()
        .map(|(port, a)| SessionPort {
            port,
            tcp_established: a.tcp_established,
            udp: a.udp,
            sources: a.sources.len() as u64,
        })
        .collect()
}

/// Delete one connection. A connection that is already gone counts as deleted.
pub fn delete(c: &Conn) -> Result<()> {
    let fd = nl::open_with_timeout(2)?;
    let ty = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
    match nl::request(&fd, ty, 0, nl::NFPROTO_IPV4, 0, &tuple_attrs(c).0) {
        Ok(_) => Ok(()),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .and_then(|e| e.raw_os_error())
                == Some(libc::ENOENT) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuple_roundtrip() {
        let c = Conn {
            proto: TCP,
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(10, 0, 0, 1),
            sport: 40000,
            dport: 22,
        };
        let a = tuple_attrs(&c);
        let orig = nl::parse_attrs(&a.0);
        assert_eq!(
            parse_tuple(nl::attr(&orig, CTA_TUPLE_ORIG).unwrap()),
            Some(c)
        );
    }

    fn out_conn(proto: u8) -> Conn {
        Conn {
            proto,
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(203, 0, 113, 9),
            sport: 50000,
            dport: 22,
        }
    }

    fn with_state(c: &Conn, state: u8) -> Attrs {
        let tcp = Attrs::new().bytes(CTA_PROTOINFO_TCP_STATE, &[state]);
        tuple_attrs(c).nest(CTA_PROTOINFO, Attrs::new().nest(CTA_PROTOINFO_TCP, tcp))
    }

    /// nlmsghdr + nfgenmsg + attributes, as the kernel sends them.
    fn msg(ty: u16, attrs: &Attrs) -> Vec<u8> {
        let len = 20 + attrs.0.len();
        let mut b = Vec::new();
        b.extend_from_slice(&(len as u32).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(&0u16.to_ne_bytes());
        b.extend_from_slice(&[0u8; 8]);
        b.extend_from_slice(&[nl::NFPROTO_IPV4, 0, 0, 0]);
        b.extend_from_slice(&attrs.0);
        b
    }

    #[test]
    fn entry_with_tcp_state() {
        let c = out_conn(TCP);
        assert_eq!(
            parse_entry(&with_state(&c, TCP_ESTABLISHED).0),
            Some((c, Some(TCP_ESTABLISHED)))
        );
        let u = out_conn(UDP);
        assert_eq!(parse_entry(&tuple_attrs(&u).0), Some((u, None)));
    }

    #[test]
    fn events_keep_new_tcp_udp_only() {
        let new = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
        let del = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
        let mut buf = msg(new, &with_state(&out_conn(TCP), 1));
        buf.extend(msg(new, &tuple_attrs(&out_conn(UDP))));
        buf.extend(msg(new, &tuple_attrs(&out_conn(1)))); // ICMP
        buf.extend(msg(del, &tuple_attrs(&out_conn(TCP))));
        assert_eq!(parse_events(&buf), vec![out_conn(TCP), out_conn(UDP)]);
    }

    #[test]
    fn sessions_summary_inbound() {
        let local = Ipv4Addr::new(10, 0, 0, 1);
        let remote = Ipv4Addr::new(203, 0, 113, 9);
        let listening = BTreeSet::from([22, 53, 80]);
        let conns = vec![
            (
                Conn {
                    proto: TCP,
                    src: remote,
                    dst: local,
                    sport: 40000,
                    dport: 22,
                },
                Some(TCP_ESTABLISHED),
            ),
            (
                Conn {
                    proto: TCP,
                    src: Ipv4Addr::new(198, 51, 100, 1),
                    dst: local,
                    sport: 40001,
                    dport: 22,
                },
                Some(TCP_ESTABLISHED),
            ),
            (
                Conn {
                    proto: TCP,
                    src: remote,
                    dst: local,
                    sport: 40002,
                    dport: 22,
                },
                Some(1), // SYN_SENT — ignored
            ),
            (
                Conn {
                    proto: UDP,
                    src: remote,
                    dst: local,
                    sport: 53000,
                    dport: 53,
                },
                None,
            ),
            (
                Conn {
                    proto: TCP,
                    src: local,
                    dst: remote,
                    sport: 50000,
                    dport: 443,
                },
                Some(TCP_ESTABLISHED),
            ), // outbound — ignored
        ];
        let v = summarize_sessions(&conns, &listening, &[local]);
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].port, v[0].tcp_established, v[0].sources), (22, 2, 2));
        assert_eq!((v[1].port, v[1].udp, v[1].sources), (53, 1, 1));
        assert_eq!(
            (v[2].port, v[2].tcp_established, v[2].udp, v[2].sources),
            (80, 0, 0, 0)
        );
    }

    #[test]
    fn sessions_exclude_host_to_host_and_empty_local() {
        let local = Ipv4Addr::new(10, 0, 0, 1);
        let other_local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(203, 0, 113, 9);
        let listening = BTreeSet::from([80]);
        let conns = vec![
            (
                Conn {
                    proto: TCP,
                    src: other_local,
                    dst: local,
                    sport: 40000,
                    dport: 80,
                },
                Some(TCP_ESTABLISHED),
            ),
            (
                Conn {
                    proto: TCP,
                    src: remote,
                    dst: local,
                    sport: 40001,
                    dport: 80,
                },
                Some(TCP_ESTABLISHED),
            ),
        ];
        let locals = [local, other_local];
        let v = summarize_sessions(&conns, &listening, &locals);
        assert_eq!((v[0].tcp_established, v[0].sources), (1, 1));

        let empty = summarize_sessions(&conns, &listening, &[]);
        assert_eq!((empty[0].tcp_established, empty[0].sources), (0, 0));
    }
}

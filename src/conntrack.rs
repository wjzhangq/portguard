//! IPv4 conntrack over ctnetlink: list tracked connections and delete them
//! (used to cut established connections when a source loses access).

use anyhow::Result;
use std::net::Ipv4Addr;

use crate::netlink::{self as nl, Attrs};

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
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

/// All IPv4 TCP/UDP connections in the conntrack table.
pub fn list() -> Result<Vec<Conn>> {
    let fd = nl::open_with_timeout(2)?;
    let ty = NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_GET;
    let resp = nl::request(&fd, ty, nl::NLM_F_DUMP, nl::NFPROTO_IPV4, 0, &[])?;
    Ok(resp
        .iter()
        .filter_map(|r| parse_tuple(nl::attr(&nl::parse_attrs(&r.data), CTA_TUPLE_ORIG)?))
        .filter(|c| c.proto == TCP || c.proto == UDP)
        .collect())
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

/// Delete one connection. A connection that is already gone counts as deleted.
pub fn delete(c: &Conn) -> Result<()> {
    let fd = nl::open_with_timeout(2)?;
    let ty = NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_DELETE;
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
}

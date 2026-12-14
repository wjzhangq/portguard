//! NFLOG receiver for monitor-mode samples (PRD 7.2). The kernel sends a
//! copy of each logged packet header; the packet itself is not delayed.

use anyhow::{Context, Result};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::backend::LOG_PREFIX;
use crate::netlink::{self as nl, Attrs};
use crate::types::Mac;

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_TIMEOUT: u16 = 4;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_CFG_CMD_PF_BIND: u8 = 3;
const NFULNL_COPY_PACKET: u8 = 2;
const NFULA_HWADDR: u16 = 8;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const AF_INET: u8 = libc::AF_INET as u8;

/// Which log rule produced an event (the kind letter in the log prefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogKind {
    /// `a`: monitor-port sample, not in the blacklist.
    Sample,
    /// `b`: monitor-port sample that hit the blacklist (dropped).
    SampleBlacklist,
    /// `x`: blacklist drop on an `allow` / `monitor` port.
    BlacklistDrop,
    /// `w`: whitelist accept on a `deny` port.
    WhitelistAccept,
    /// `m`: whitelist miss on a `deny` port (dropped).
    WhitelistMiss,
}

impl LogKind {
    pub fn from_prefix(kind: &str) -> Option<Self> {
        Some(match kind {
            "a" => LogKind::Sample,
            "b" => LogKind::SampleBlacklist,
            "x" => LogKind::BlacklistDrop,
            "w" => LogKind::WhitelistAccept,
            "m" => LogKind::WhitelistMiss,
            _ => return None,
        })
    }

    /// Monitor-port sample kinds feed `Samples`; the others are access events.
    pub fn is_sample(self) -> bool {
        matches!(self, LogKind::Sample | LogKind::SampleBlacklist)
    }
}

/// One logged new connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub port: u16,
    pub src: Ipv4Addr,
    pub mac: Option<Mac>,
    pub kind: LogKind,
}

pub struct Listener {
    fd: OwnedFd,
}

/// The bind failed because another socket owns the group.
fn group_taken(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        let code = c
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.raw_os_error());
        matches!(code, Some(libc::EPERM) | Some(libc::EBUSY))
    })
}

impl Listener {
    /// Bind to the first free group in `first..first + count`. Returns the
    /// listener and its group. Stops at the first error other than
    /// "group in use" (e.g. nfnetlink_log unavailable).
    pub fn bind_any(first: u16, count: u16) -> Result<(Self, u16)> {
        let last = first.saturating_add(count.saturating_sub(1));
        for group in first..=last {
            match Self::bind(group) {
                Ok(l) => return Ok((l, group)),
                Err(e) if group_taken(&e) => {
                    tracing::debug!("NFLOG group {group} in use, trying the next one");
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("NFLOG groups {first}-{last} are all in use")
    }

    /// Bind to `group`. Fails if another socket already owns the group.
    pub fn bind(group: u16) -> Result<Self> {
        let fd = nl::open().context("open NFLOG socket")?;
        let cfg = |family: u8, res: u16, a: Attrs| {
            let ty = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
            nl::request(&fd, ty, 0, family, res, &a.0)
        };
        // PF_BIND is required before kernel 3.17 and harmless (or EEXIST/EBUSY) after.
        let _ = cfg(
            AF_INET,
            0,
            Attrs::new().bytes(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_PF_BIND]),
        );
        cfg(
            libc::AF_UNSPEC as u8,
            group,
            Attrs::new().bytes(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]),
        )
        .with_context(|| format!("bind NFLOG group {group}"))?;
        let mut mode = 128u32.to_be_bytes().to_vec(); // copy_range: headers only
        mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
        cfg(
            libc::AF_UNSPEC as u8,
            group,
            Attrs::new().bytes(NFULA_CFG_MODE, &mode),
        )
        .context("set NFLOG copy mode")?;
        // Flush after 0.1 s instead of the default 1 s.
        cfg(
            libc::AF_UNSPEC as u8,
            group,
            Attrs::new().be32(NFULA_CFG_TIMEOUT, 10),
        )
        .context("set NFLOG timeout")?;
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

    /// Block until the next batch of messages and return the parsed events
    /// and the number of socket buffer overruns (ENOBUFS) since the last
    /// successful read. Overruns lose packets; the count is a lower bound.
    pub fn recv(&self) -> Result<(Vec<Event>, u64)> {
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
                    _ => return Err(anyhow::Error::from(e).context("recv NFLOG")),
                }
            }
            let ty = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
            let events = nl::decode_msgs(&buf[..n as usize])
                .iter()
                .filter(|r| r.ty == ty)
                .filter_map(|r| parse_packet(&r.data))
                .collect();
            return Ok((events, overruns));
        }
    }
}

/// Parse an NFULNL_MSG_PACKET payload (attributes after nfgenmsg).
pub fn parse_packet(data: &[u8]) -> Option<Event> {
    let a = nl::parse_attrs(data);
    let prefix = nl::attr_str(&a, NFULA_PREFIX)?;
    let (port, kind) = prefix.strip_prefix(LOG_PREFIX)?.split_once(':')?;
    let kind = LogKind::from_prefix(kind)?;
    let ip = nl::attr(&a, NFULA_PAYLOAD)?;
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    // struct nfulnl_msg_packet_hw { __be16 hw_addrlen; __u16 pad; __u8 hw_addr[8]; }
    let mac = nl::attr(&a, NFULA_HWADDR).and_then(|h| {
        (h.len() >= 10 && u16::from_be_bytes([h[0], h[1]]) == 6)
            .then(|| Mac(h[4..10].try_into().unwrap()))
    });
    Some(Event {
        port: port.parse().ok()?,
        src: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        mac,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(prefix: &str, mac: Option<[u8; 6]>) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[12..16].copy_from_slice(&[203, 0, 113, 7]);
        let mut a = Attrs::new()
            .str(NFULA_PREFIX, prefix)
            .bytes(NFULA_PAYLOAD, &ip);
        if let Some(m) = mac {
            let mut hw = vec![0, 6, 0, 0];
            hw.extend_from_slice(&m);
            hw.extend_from_slice(&[0, 0]);
            a = a.bytes(NFULA_HWADDR, &hw);
        }
        a.0
    }

    #[test]
    fn parse_prefix_kinds() {
        let cases = [
            ("a", LogKind::Sample),
            ("b", LogKind::SampleBlacklist),
            ("x", LogKind::BlacklistDrop),
            ("w", LogKind::WhitelistAccept),
            ("m", LogKind::WhitelistMiss),
        ];
        for (k, want) in cases {
            let e = parse_packet(&packet(&format!("{LOG_PREFIX}8080:{k}"), None)).unwrap();
            assert_eq!(e.kind, want, "kind {k}");
            assert_eq!(e.port, 8080);
            assert_eq!(e.src, Ipv4Addr::new(203, 0, 113, 7));
            assert_eq!(e.mac, None);
        }
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let e = parse_packet(&packet(&format!("{LOG_PREFIX}22:w"), Some(mac))).unwrap();
        assert_eq!(e.mac, Some(Mac(mac)));
        assert!(!e.kind.is_sample());
        // Unknown kind and foreign prefixes are ignored.
        assert!(parse_packet(&packet(&format!("{LOG_PREFIX}80:z"), None)).is_none());
        assert!(parse_packet(&packet("other:80:a", None)).is_none());
    }
}

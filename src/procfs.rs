//! Read-only system state from /proc (PRD 7.3): listening ports, default
//! gateway, ARP table, global IPv6 addresses.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;

use crate::types::Mac;

/// Protocols a port is open on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Protos {
    pub tcp: bool,
    pub udp: bool,
}

/// True when a hex local address from /proc/net/{tcp,udp}{,6} is loopback only.
fn is_loopback(hex: &str) -> bool {
    match hex.len() {
        // 127.0.0.0/8, stored as a little-endian u32: lowest byte is first octet.
        8 => u32::from_str_radix(hex, 16).is_ok_and(|v| v & 0xff == 127),
        // ::1 and ::ffff:127.x.x.x
        32 => {
            hex == "00000000000000000000000001000000"
                || (hex.starts_with("0000000000000000FFFF0000") && hex.ends_with("7F"))
        }
        _ => false,
    }
}

/// Parse one /proc/net/{tcp,udp}{,6} file. TCP: LISTEN (st=0A) sockets;
/// UDP: unconnected sockets (remote address all zero). Sockets bound only
/// to loopback are skipped because they cannot be reached from outside.
pub fn parse_sockets(text: &str, tcp: bool) -> Vec<u16> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (Some((laddr, lport)), Some((raddr, _))) = (f[1].split_once(':'), f[2].split_once(':'))
        else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(lport, 16) else {
            continue;
        };
        if port == 0 || is_loopback(laddr) {
            continue;
        }
        let ok = if tcp {
            f[3] == "0A"
        } else {
            raddr.bytes().all(|b| b == b'0')
        };
        if ok {
            out.push(port);
        }
    }
    out
}

/// Inclusive ephemeral port range; unconnected UDP client sockets in it are ignored.
fn local_port_range() -> (u16, u16) {
    fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace().filter_map(|x| x.parse().ok());
            Some((it.next()?, it.next()?))
        })
        .unwrap_or((32768, 60999))
}

/// Ports open for inbound traffic, with protocols. UDP sockets in the
/// ephemeral range are skipped: they are almost always client sockets
/// (e.g. DNS lookups) and would make the managed port set churn.
pub fn listening() -> BTreeMap<u16, Protos> {
    let (lo, hi) = local_port_range();
    let mut out: BTreeMap<u16, Protos> = BTreeMap::new();
    for (file, tcp) in [
        ("tcp", true),
        ("tcp6", true),
        ("udp", false),
        ("udp6", false),
    ] {
        let Ok(text) = fs::read_to_string(format!("/proc/net/{file}")) else {
            continue;
        };
        for port in parse_sockets(&text, tcp) {
            if !tcp && (lo..=hi).contains(&port) {
                continue;
            }
            let p = out.entry(port).or_default();
            if tcp {
                p.tcp = true;
            } else {
                p.udp = true;
            }
        }
    }
    out
}

/// Default gateway IPs from /proc/net/route text.
pub fn parse_gateways(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 3 || f[1] != "00000000" {
                return None;
            }
            let g = u32::from_str_radix(f[2], 16).ok()?;
            (g != 0).then(|| Ipv4Addr::from(g.to_le_bytes()))
        })
        .collect()
}

/// (IP, MAC) pairs of complete entries in /proc/net/arp text.
pub fn parse_arp(text: &str) -> Vec<(Ipv4Addr, Mac)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).ok()?;
            if flags & 0x2 == 0 {
                return None; // ATF_COM: entry not resolved yet
            }
            let mac: Mac = f[3].parse().ok()?;
            (mac.0 != [0; 6]).then_some((f[0].parse().ok()?, mac))
        })
        .collect()
}

pub fn arp() -> Vec<(Ipv4Addr, Mac)> {
    fs::read_to_string("/proc/net/arp")
        .map(|t| parse_arp(&t))
        .unwrap_or_default()
}

/// MACs of the default gateways, resolved through the ARP table (PRD 4.6).
pub fn gateway_macs() -> Vec<Mac> {
    let gws = fs::read_to_string("/proc/net/route")
        .map(|t| parse_gateways(&t))
        .unwrap_or_default();
    let table = arp();
    let mut out: Vec<Mac> = table
        .iter()
        .filter(|(ip, _)| gws.contains(ip))
        .map(|(_, m)| *m)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Global-scope IPv6 addresses (scope 00 in /proc/net/if_inet6), for the startup warning.
pub fn global_ipv6() -> Vec<String> {
    let text = fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6 && f[3] == "00").then(|| format!("{} ({})", f[0], f[5]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockets() {
        let tcp = "  sl  local_address rem_address   st\n\
   0: 00000000:0016 00000000:0000 0A 0\n\
   1: 0100007F:0CEA 00000000:0000 0A 0\n\
   2: 0A00000A:0050 0B00000A:D431 01 0\n";
        assert_eq!(parse_sockets(tcp, true), vec![22]);
        let tcp6 = "  sl  local_address remote st\n\
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0\n\
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0\n";
        assert_eq!(parse_sockets(tcp6, true), vec![443]);
        let udp = "  sl  local_address rem_address   st\n\
   0: 00000000:0035 00000000:0000 07 0\n\
   1: 0A00000A:A000 08080808:0035 01 0\n";
        assert_eq!(parse_sockets(udp, false), vec![53]);
    }

    #[test]
    fn route_and_arp() {
        let route = "Iface\tDestination\tGateway \tFlags\n\
eth0\t00000000\t0101A8C0\t0003\n\
eth0\t0001A8C0\t00000000\t0001\n";
        assert_eq!(parse_gateways(route), vec![Ipv4Addr::new(192, 168, 1, 1)]);
        let arp =
            "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         AA:bb:cc:dd:ee:01     *        eth0\n\
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let a = parse_arp(arp);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].1.to_string(), "aa:bb:cc:dd:ee:01");
    }
}

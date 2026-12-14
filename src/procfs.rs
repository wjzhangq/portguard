//! Read-only system state from /proc (PRD 7.3): listening ports, default
//! gateway, ARP table, global IPv6 addresses, port owner processes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use ipnet::Ipv4Net;

use crate::types::{Mac, Net};

/// Protocols a port is open on, plus non-loopback bind addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protos {
    pub tcp: bool,
    pub udp: bool,
    /// Sorted unique IPv4 binds (IPv6 `::` and IPv4-mapped → `0.0.0.0` /
    /// the mapped address). Empty when only pure IPv6 listens were seen.
    pub binds: Vec<Ipv4Addr>,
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

/// IPv4 bind from a hex local address in /proc/net/{tcp,udp}{,6}.
/// `::` and IPv4-mapped IPv6 become IPv4; other IPv6 addresses yield `None`.
fn bind_v4(hex: &str) -> Option<Ipv4Addr> {
    match hex.len() {
        8 => {
            let ip = u32::from_str_radix(hex, 16).ok()?;
            Some(Ipv4Addr::from(ip.to_ne_bytes()))
        }
        32 => {
            if hex.bytes().all(|b| b == b'0') {
                Some(Ipv4Addr::UNSPECIFIED)
            } else if let Some(rest) = hex.strip_prefix("0000000000000000FFFF0000") {
                let ip = u32::from_str_radix(rest, 16).ok()?;
                Some(Ipv4Addr::from(ip.to_ne_bytes()))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parse one /proc/net/{tcp,udp}{,6} file. TCP: LISTEN (st=0A) sockets;
/// UDP: unconnected sockets (remote address all zero). Sockets bound only
/// to loopback are skipped because they cannot be reached from outside.
pub fn parse_sockets(text: &str, tcp: bool) -> Vec<u16> {
    parse_socket_inodes(text, tcp)
        .into_iter()
        .map(|(p, _, _)| p)
        .collect()
}

/// Like `parse_sockets`, with the socket inode (column 10, 0 if missing)
/// and optional IPv4 bind address.
pub fn parse_socket_inodes(text: &str, tcp: bool) -> Vec<(u16, u64, Option<Ipv4Addr>)> {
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
            let inode = f.get(9).and_then(|s| s.parse().ok()).unwrap_or(0);
            out.push((port, inode, bind_v4(laddr)));
        }
    }
    out
}

/// `ADDR:PORT` hex pair from /proc/net/tcp. The address is the raw
/// network-order u32 printed in host byte order.
fn parse_hex_v4(s: &str) -> Option<(Ipv4Addr, u16)> {
    let (a, p) = s.split_once(':')?;
    if a.len() != 8 {
        return None;
    }
    let ip = u32::from_str_radix(a, 16).ok()?;
    let port = u16::from_str_radix(p, 16).ok()?;
    Some((Ipv4Addr::from(ip.to_ne_bytes()), port))
}

/// ESTABLISHED (st=01) rows of /proc/net/tcp as
/// (local ip, local port, remote ip, remote port, inode).
pub fn parse_conn_inodes(text: &str) -> Vec<(Ipv4Addr, u16, Ipv4Addr, u16, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[3] != "01" {
            continue;
        }
        let (Some((lip, lport)), Some((rip, rport)), Ok(inode)) =
            (parse_hex_v4(f[1]), parse_hex_v4(f[2]), f[9].parse::<u64>())
        else {
            continue;
        };
        if inode != 0 {
            out.push((lip, lport, rip, rport, inode));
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

fn push_bind(binds: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if let Err(i) = binds.binary_search(&ip) {
        binds.insert(i, ip);
    }
}

/// Ports open for inbound traffic, with protocols and bind addresses.
/// UDP sockets in the ephemeral range are skipped: they are almost always
/// client sockets (e.g. DNS lookups) and would make the managed port set churn.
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
        for (port, _, bind) in parse_socket_inodes(&text, tcp) {
            if !tcp && (lo..=hi).contains(&port) {
                continue;
            }
            let p = out.entry(port).or_default();
            if tcp {
                p.tcp = true;
            } else {
                p.udp = true;
            }
            if let Some(ip) = bind {
                push_bind(&mut p.binds, ip);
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

/// Docker bridge networks (docker0, docker_gwbridge, br-*) from
/// /proc/net/route text. Destination and Mask are hex little-endian.
pub fn parse_docker_nets(text: &str) -> Vec<Net> {
    let mut out: Vec<Net> = text
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || f[1].len() != 8 || f[1] == "00000000" {
                return None;
            }
            let iface = f[0];
            if iface != "docker0" && iface != "docker_gwbridge" && !iface.starts_with("br-") {
                return None;
            }
            let dst = Ipv4Addr::from(u32::from_str_radix(f[1], 16).ok()?.to_le_bytes());
            let mask = u32::from_str_radix(f[7], 16).ok()?;
            let net = Ipv4Net::new(dst, mask.count_ones() as u8).ok()?;
            Some(Net(net.trunc()))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn docker_nets() -> Vec<Net> {
    fs::read_to_string("/proc/net/route")
        .map(|t| parse_docker_nets(&t))
        .unwrap_or_default()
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

/// Max bytes of a command line kept for display.
const CMDLINE_MAX: usize = 256;

/// A process, from /proc/<pid>/{stat,cmdline,cgroup}.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub cmdline: String,
    /// 12-char short container ID, `None` for host processes.
    pub container: Option<String>,
    /// Process start time (boot time + start ticks).
    pub start_time: DateTime<Utc>,
}

/// Processes holding one listening socket.
#[derive(Debug, Clone)]
pub struct PortOwner {
    pub port: u16,
    /// "tcp" or "udp".
    pub proto: &'static str,
    /// Holders in the host network namespace, including docker-proxy.
    pub host: Vec<ProcInfo>,
    /// Container processes reached by following docker-proxy.
    pub inner: Vec<ProcInfo>,
}

/// (comm, ppid) from /proc/<pid>/stat text. comm is in parentheses and
/// may contain spaces or ')', so the split is at the last ')'.
pub fn parse_stat(text: &str) -> Option<(String, u32)> {
    let l = text.find('(')?;
    let r = text.rfind(')')?;
    if r < l {
        return None;
    }
    let ppid = text[r + 1..].split_whitespace().nth(1)?.parse().ok()?;
    Some((text[l + 1..r].to_string(), ppid))
}

/// NUL-separated /proc/<pid>/cmdline as one line, truncated to `CMDLINE_MAX` bytes.
pub fn parse_cmdline(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = s
        .split('\0')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if out.len() > CMDLINE_MAX {
        let mut n = CMDLINE_MAX;
        while !out.is_char_boundary(n) {
            n -= 1;
        }
        out.truncate(n);
    }
    out
}

fn short_id(id: &str) -> Option<String> {
    (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id[..12].to_string())
}

/// Short container ID from /proc/<pid>/cgroup text. Recognizes
/// `/docker/<id>` (v1) and `docker-<id>.scope`, `cri-containerd-<id>.scope`,
/// `libpod-<id>.scope` (systemd / v2).
pub fn parse_cgroup_container(text: &str) -> Option<String> {
    for line in text.lines() {
        // hierarchy-ID:controllers:path; controllers is empty on v2.
        let Some(path) = line.splitn(3, ':').nth(2) else {
            continue;
        };
        let segs: Vec<&str> = path.split('/').collect();
        for (i, seg) in segs.iter().enumerate() {
            if *seg == "docker" {
                if let Some(id) = segs.get(i + 1).and_then(|s| short_id(s)) {
                    return Some(id);
                }
            }
            if let Some(name) = seg.strip_suffix(".scope") {
                for pre in ["docker-", "cri-containerd-", "libpod-"] {
                    if let Some(id) = name.strip_prefix(pre).and_then(short_id) {
                        return Some(id);
                    }
                }
            }
        }
    }
    None
}

/// (container-ip, container-port, proto) from a docker-proxy command line.
/// proto defaults to tcp like docker-proxy itself; IPv6 container IPs give `None`.
pub fn parse_docker_proxy_args(cmdline: &str) -> Option<(Ipv4Addr, u16, String)> {
    let args: Vec<&str> = cmdline.split_whitespace().collect();
    let val = |name: &str| {
        args.windows(2)
            .find(|w| w[0].trim_start_matches('-') == name)
            .map(|w| w[1])
    };
    let ip = val("container-ip")?.parse().ok()?;
    let port = val("container-port")?.parse().ok()?;
    Some((ip, port, val("proto").unwrap_or("tcp").to_string()))
}

/// Socket inode from an fd link target like `socket:[12345]`.
pub fn parse_socket_link(s: &str) -> Option<u64> {
    s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// True when /proc/<pid>/net/fib_trie text has `ip` as a local (/32 host LOCAL) address.
pub fn fib_trie_has_ip(text: &str, ip: Ipv4Addr) -> bool {
    let want = ip.to_string();
    let mut leaf: Option<&str> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(addr) = t.strip_prefix("|-- ") {
            leaf = Some(addr);
        } else if t.starts_with("/32 host LOCAL") && leaf == Some(want.as_str()) {
            return true;
        }
    }
    false
}

/// Boot time and clock ticks/sec shared by process start-time calculations.
fn boot_hz() -> (i64, u64) {
    let btime = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|t| parse_btime(&t))
        .unwrap_or(0);
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if hz > 0 { hz as u64 } else { 100 };
    (btime, hz)
}

fn read_proc(pid: u32, btime: i64, hz: u64) -> Option<ProcInfo> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (comm, ppid) = parse_stat(&stat)?;
    let ticks = parse_stat_start(&stat).unwrap_or(0);
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| parse_cmdline(&b))
        .unwrap_or_default();
    let container = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|t| parse_cgroup_container(&t));
    Some(ProcInfo {
        pid,
        ppid,
        comm,
        cmdline,
        container,
        start_time: start_time(ticks, btime, hz),
    })
}

/// All processes, and socket inode -> holder PIDs, from one pass over /proc.
struct Snapshot {
    procs: BTreeMap<u32, ProcInfo>,
    by_inode: BTreeMap<u64, BTreeSet<u32>>,
}

fn snapshot() -> Snapshot {
    let mut s = Snapshot {
        procs: BTreeMap::new(),
        by_inode: BTreeMap::new(),
    };
    let (btime, hz) = boot_hz();
    let Ok(dir) = fs::read_dir("/proc") else {
        return s;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(info) = read_proc(pid, btime, hz) else {
            continue; // exited meanwhile
        };
        s.procs.insert(pid, info);
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Some(inode) = fs::read_link(fd.path())
                .ok()
                .and_then(|l| l.to_str().and_then(parse_socket_link))
            {
                s.by_inode.entry(inode).or_default().insert(pid);
            }
        }
    }
    s
}

impl Snapshot {
    fn holders(&self, inodes: &BTreeSet<u64>) -> Vec<ProcInfo> {
        let pids: BTreeSet<u32> = inodes
            .iter()
            .filter_map(|i| self.by_inode.get(i))
            .flatten()
            .copied()
            .collect();
        pids.iter()
            .filter_map(|p| self.procs.get(p).cloned())
            .collect()
    }
}

/// Listening (port, proto) -> socket inodes from `<base>/{tcp,tcp6,udp,udp6}`.
/// `skip_ephemeral` applies the same UDP filter as `listening`.
fn socket_table(base: &str, skip_ephemeral: bool) -> BTreeMap<(u16, &'static str), BTreeSet<u64>> {
    let (lo, hi) = local_port_range();
    let mut out: BTreeMap<(u16, &'static str), BTreeSet<u64>> = BTreeMap::new();
    for (file, proto) in [
        ("tcp", "tcp"),
        ("tcp6", "tcp"),
        ("udp", "udp"),
        ("udp6", "udp"),
    ] {
        let Ok(text) = fs::read_to_string(format!("{base}/{file}")) else {
            continue;
        };
        for (port, inode, _) in parse_socket_inodes(&text, proto == "tcp") {
            if skip_ephemeral && proto == "udp" && (lo..=hi).contains(&port) {
                continue;
            }
            out.entry((port, proto)).or_default().insert(inode);
        }
    }
    out
}

/// Container processes listening on `cport`/`proto` in the container that owns `cip`.
fn proxy_inner(snap: &Snapshot, cip: Ipv4Addr, cport: u16, proto: &str) -> Vec<ProcInfo> {
    // One representative PID per container; all share the network namespace.
    let mut reps: BTreeMap<&str, u32> = BTreeMap::new();
    for p in snap.procs.values() {
        if let Some(c) = &p.container {
            reps.entry(c.as_str()).or_insert(p.pid);
        }
    }
    for pid in reps.values() {
        let base = format!("/proc/{pid}/net");
        let owns =
            fs::read_to_string(format!("{base}/fib_trie")).is_ok_and(|t| fib_trie_has_ip(&t, cip));
        if !owns {
            continue;
        }
        let inodes: BTreeSet<u64> = socket_table(&base, false)
            .into_iter()
            .filter(|((p, pr), _)| *p == cport && *pr == proto)
            .flat_map(|(_, i)| i)
            .collect();
        return snap.holders(&inodes);
    }
    Vec::new()
}

/// Processes holding the established IPv4 TCP socket `src:sport -> dst:dport`
/// in the host network namespace. Empty when the socket is gone or not visible.
pub fn conn_owners(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<ProcInfo> {
    let text = fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let inodes: BTreeSet<u64> = parse_conn_inodes(&text)
        .into_iter()
        .filter(|&(l, lp, r, rp, _)| l == src && lp == sport && r == dst && rp == dport)
        .map(|(.., i)| i)
        .collect();
    if inodes.is_empty() {
        return Vec::new();
    }
    snapshot().holders(&inodes)
}

/// Processes holding each listening port (all ports, or just `port`).
/// docker-proxy holders are followed into the target container.
pub fn owners(port: Option<u16>) -> Vec<PortOwner> {
    let table = socket_table("/proc/net", true);
    let snap = snapshot();
    let mut out = Vec::new();
    for ((p, proto), inodes) in table {
        if port.is_some_and(|want| want != p) {
            continue;
        }
        let host = snap.holders(&inodes);
        let mut inner: Vec<ProcInfo> = Vec::new();
        for h in host.iter().filter(|h| h.comm == "docker-proxy") {
            let Some((cip, cport, cproto)) = parse_docker_proxy_args(&h.cmdline) else {
                continue;
            };
            for i in proxy_inner(&snap, cip, cport, &cproto) {
                if !inner.iter().any(|x| x.pid == i.pid) {
                    inner.push(i);
                }
            }
        }
        out.push(PortOwner {
            port: p,
            proto,
            host,
            inner,
        });
    }
    out
}

/// Start time in clock ticks since boot: field 22 of /proc/<pid>/stat,
/// which is the 20th field after the last ')'.
pub fn parse_stat_start(text: &str) -> Option<u64> {
    let r = text.rfind(')')?;
    text[r + 1..].split_whitespace().nth(19)?.parse().ok()
}

/// Boot time (seconds since the epoch) from the `btime` line of /proc/stat.
pub fn parse_btime(text: &str) -> Option<i64> {
    text.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

/// Process start time from boot time, start ticks and clock ticks per second.
pub fn start_time(ticks: u64, btime: i64, hz: u64) -> DateTime<Utc> {
    let hz = hz.max(1);
    let secs = btime.saturating_add((ticks / hz) as i64);
    let nanos = ((ticks % hz) * 1_000_000_000 / hz) as u32;
    DateTime::from_timestamp(secs, nanos).unwrap_or_default()
}

/// Basename of argv0 from a raw NUL-separated /proc/<pid>/cmdline.
/// Empty for kernel threads.
pub fn argv0_base(raw: &[u8]) -> &str {
    let argv0 = raw.split(|&b| b == 0).next().unwrap_or_default();
    let base = argv0.rsplit(|&b| b == b'/').next().unwrap_or_default();
    std::str::from_utf8(base).unwrap_or_default()
}

/// A process found by name, with its start time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundProc {
    pub info: ProcInfo,
    pub start_time: DateTime<Utc>,
}

/// Processes whose comm or argv0 basename equals one of `names` (exact,
/// case-sensitive). One entry per name in input order, with procs sorted by
/// pid, at most `max` each; the bool is true when more were found.
pub fn find_by_name(names: &[String], max: usize) -> Vec<(String, Vec<FoundProc>, bool)> {
    let mut hits: Vec<Vec<FoundProc>> = vec![Vec::new(); names.len()];
    let (btime, hz) = boot_hz();
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
                .collect()
        })
        .unwrap_or_default();
    pids.sort_unstable();
    for pid in pids {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue; // exited meanwhile
        };
        let (Some((comm, ppid)), Some(ticks)) = (parse_stat(&stat), parse_stat_start(&stat)) else {
            continue;
        };
        let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let base = argv0_base(&raw);
        let idx: Vec<usize> = (0..names.len())
            .filter(|&i| names[i] == comm || (!base.is_empty() && names[i] == base))
            .collect();
        if idx.is_empty() {
            continue;
        }
        let container = fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|t| parse_cgroup_container(&t));
        let st = start_time(ticks, btime, hz);
        let found = FoundProc {
            info: ProcInfo {
                pid,
                ppid,
                comm,
                cmdline: parse_cmdline(&raw),
                container,
                start_time: st,
            },
            start_time: st,
        };
        for i in idx {
            hits[i].push(found.clone());
        }
    }
    names
        .iter()
        .zip(hits)
        .map(|(n, mut v)| {
            let truncated = v.len() > max;
            v.truncate(max);
            (n.clone(), v, truncated)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_nets_from_route() {
        let text =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
br-0123456789ab\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
docker0\tbad\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let nets: Vec<String> = parse_docker_nets(text)
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(nets, vec!["172.17.0.0/16", "172.18.0.0/16"]);
    }

    #[test]
    fn cgroup_v1_container_id() {
        let text =
            "1:net_cls:/docker/3f2a9c1d0b7e8a6f5d4e3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f\n";
        assert_eq!(
            parse_cgroup_container(text),
            Some("3f2a9c1d0b7e".to_string())
        );
    }

    #[test]
    fn cgroup_v2_docker_scope() {
        let text = "1:rdma:/system.slice/docker-3f2a9c1d0b7e8a6f5d4e3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f.scope\n";
        assert_eq!(
            parse_cgroup_container(text),
            Some("3f2a9c1d0b7e".to_string())
        );
    }

    #[test]
    fn cgroup_cri_containerd() {
        let text = "1:cpu:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.scope/cri-containerd-abc123def4560000000000000000000000000000000000000000000000000000.scope\n";
        assert_eq!(
            parse_cgroup_container(text),
            Some("abc123def456".to_string())
        );
    }

    #[test]
    fn cgroup_libpod() {
        let text = "1:memory:/user.slice/user-1000.slice/user@1000.service/conmon.slice/libpod-0123456789abcccccccccccccccccccccccccccccccccccccccccccccccccccc.scope\n";
        assert_eq!(
            parse_cgroup_container(text),
            Some("0123456789ab".to_string())
        );
    }

    #[test]
    fn no_container() {
        let text = "1:cpu:/system.slice/containerd.service\n";
        assert_eq!(parse_cgroup_container(text), None);
    }

    #[test]
    fn comm_with_spaces_and_parens() {
        let stat = "1234 (my app [worker]) S 567 1 1 0 -1 4194304 12345 0 0 0 0 0 0 0 20 0 1 0 12345678 0 0 0 0 0 0 0 0 0\n";
        let (comm, ppid) = parse_stat(stat).unwrap();
        assert_eq!(comm, "my app [worker]");
        assert_eq!(ppid, 567);
    }

    #[test]
    fn cmdline_truncation() {
        let raw = b"echo\0hello world\0\0test";
        let s = parse_cmdline(raw);
        assert_eq!(s, "echo hello world test");
        let long = b"a".repeat(300);
        let s = parse_cmdline(&long);
        assert!(s.len() <= CMDLINE_MAX);
        assert!(s.ends_with("aaa")); // not cut in middle of char
    }

    #[test]
    fn docker_proxy_args() {
        let cmd = "/usr/bin/docker-proxy -proto tcp -container-ip 172.17.0.2 -container-port 80 -host-ip 0.0.0.0 -host-port 8080";
        let (ip, port, proto) = parse_docker_proxy_args(cmd).unwrap();
        assert_eq!(ip, Ipv4Addr::new(172, 17, 0, 2));
        assert_eq!(port, 80);
        assert_eq!(proto, "tcp");
    }

    #[test]
    fn docker_proxy_udp() {
        let cmd = "/usr/bin/docker-proxy -proto udp -container-ip 172.17.0.3 -container-port 53 -host-ip 0.0.0.0 -host-port 5353";
        let (_ip, port, proto) = parse_docker_proxy_args(cmd).unwrap();
        assert_eq!(port, 53);
        assert_eq!(proto, "udp");
    }

    #[test]
    fn fib_trie_has_ip_match() {
        let text = "|-- 172.17.0.2\n    /32 host LOCAL 172.17.0.2 dev eth0\n";
        assert!(fib_trie_has_ip(text, Ipv4Addr::new(172, 17, 0, 2)));
    }

    #[test]
    fn fib_trie_has_ip_no_match() {
        let text = "|-- 172.17.0.2\n    /32 host LOCAL 172.17.0.2 dev eth0\n";
        assert!(!fib_trie_has_ip(text, Ipv4Addr::new(172, 17, 0, 3)));
    }

    #[test]
    fn tcp6_line_inode() {
        let text = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4162646240 1 0000000000000000 100 0 0 10 0\n";
        assert_eq!(
            parse_socket_inodes(text, true),
            vec![(8080, 4162646240, Some(Ipv4Addr::UNSPECIFIED))]
        );
    }

    #[test]
    fn socket_inodes_tcp_listen() {
        let text = "sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n1:   00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 10 0\n";
        let ports = parse_socket_inodes(text, true);
        assert_eq!(ports, vec![(8080, 12345, Some(Ipv4Addr::UNSPECIFIED))]);
    }

    #[test]
    fn socket_inodes_udp_unconnected() {
        let text = "sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n1:   00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 54321 10 0\n";
        let ports = parse_socket_inodes(text, false);
        assert_eq!(ports, vec![(53, 54321, Some(Ipv4Addr::UNSPECIFIED))]);
    }

    #[test]
    fn socket_inodes_skips_loopback() {
        let text = "sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n1:   0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 10 0\n";
        let ports = parse_socket_inodes(text, true);
        assert_eq!(ports, vec![]);
    }

    #[test]
    fn socket_inodes_skips_tcp_non_listen() {
        let text = "sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n1:   00000000:1F90 0100007F:54321 01 00000000:00000000 00:00000000 00000000 1000 0 12345 10 0\n";
        let ports = parse_socket_inodes(text, true);
        assert_eq!(ports, vec![]);
    }

    #[test]
    fn socket_inodes_specific_v4_and_mapped() {
        // 10.0.0.5:8080 little-endian hex, and ::ffff:192.0.2.1
        let text = "sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
1:   0500000A:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1 10 0\n\
2:   0000000000000000FFFF0000010200C0:1F91 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 2 1 0\n";
        let v = parse_socket_inodes(text, true);
        assert_eq!(
            v,
            vec![
                (8080, 1, Some(Ipv4Addr::new(10, 0, 0, 5))),
                (8081, 2, Some(Ipv4Addr::new(192, 0, 2, 1))),
            ]
        );
    }

    #[test]
    fn conn_inodes_parses_established_rows() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0 100 0 0 10 0\n\
   1: 0F02000A:C350 22D8B85D:01BB 01 00000000:00000000 02:00000A3B 00000000  1000        0 2222 2 0 20 4 30 10 -1\n\
   2: 0F02000A:C351 22D8B85D:01BB 06 00000000:00000000 03:00000A3B 00000000     0        0 0 3 0 0 0 0 0\n";
        assert_eq!(
            parse_conn_inodes(text),
            vec![(
                Ipv4Addr::new(10, 0, 2, 15),
                50000,
                Ipv4Addr::new(93, 184, 216, 34),
                443,
                2222
            )]
        );
    }

    #[test]
    fn conn_owners_finds_current_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_peer, _) = l.accept().unwrap();
        let (local, remote) = (s.local_addr().unwrap(), s.peer_addr().unwrap());
        let v4 = |a: std::net::SocketAddr| match a.ip() {
            std::net::IpAddr::V4(ip) => ip,
            _ => unreachable!(),
        };
        let owners = conn_owners(v4(local), local.port(), v4(remote), remote.port());
        assert!(
            owners.iter().any(|p| p.pid == std::process::id()),
            "own pid not found in {owners:?}"
        );
    }

    #[test]
    fn parse_socket_link_format() {
        assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_link("socket:[67890]"), Some(67890));
        assert_eq!(parse_socket_link("/proc/123/fd/0"), None);
    }

    #[test]
    fn stat_start_with_odd_comm() {
        let stat = "1234 (my app) [x]) S 567 1 1 0 -1 4194304 12345 0 0 0 0 0 0 0 20 0 1 0 12345678 0 0 0 0 0 0 0 0 0\n";
        assert_eq!(parse_stat_start(stat), Some(12345678));
        assert_eq!(parse_stat_start("1 (x) S 0 1"), None);
    }

    #[test]
    fn btime_from_proc_stat() {
        let text = "cpu  1 2 3 4\nctxt 999\nbtime 1764556800\nprocesses 42\n";
        assert_eq!(parse_btime(text), Some(1764556800));
        assert_eq!(parse_btime("cpu 1 2 3\n"), None);
    }

    #[test]
    fn start_time_from_ticks() {
        let t = start_time(12345, 1_764_556_800, 100);
        assert_eq!(t.timestamp(), 1_764_556_923);
        assert_eq!(t.timestamp_subsec_millis(), 450);
    }

    #[test]
    fn argv0_basename() {
        assert_eq!(argv0_base(b"/usr/sbin/nginx\0-g\0daemon off;\0"), "nginx");
        assert_eq!(argv0_base(b"java\0-jar\0app.jar\0"), "java");
        assert_eq!(argv0_base(b""), "");
    }

    #[test]
    fn find_by_name_finds_current_process() {
        let comm = fs::read_to_string("/proc/self/comm").unwrap();
        let names = vec![comm.trim().to_string(), "no-such-proc-xyz".to_string()];
        let res = find_by_name(&names, 256);
        assert_eq!(res.len(), 2);
        let me = res[0]
            .1
            .iter()
            .find(|p| p.info.pid == std::process::id())
            .expect("own pid not found");
        assert!(me.start_time <= Utc::now());
        assert!(res[1].1.is_empty() && !res[1].2);
    }
}

/// A network interface: name, MAC (from /sys/class/net) and IPv4 addresses
/// with prefix length (from getifaddrs). Loopback is skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub mac: Option<Mac>,
    pub ipv4: Vec<String>,
}

pub fn interfaces() -> Vec<Iface> {
    let mut out: BTreeMap<String, Iface> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let mac = fs::read_to_string(e.path().join("address"))
                .ok()
                .and_then(|s| s.trim().parse::<Mac>().ok())
                .filter(|m| m.0 != [0; 6]);
            out.insert(
                name.clone(),
                Iface {
                    name,
                    mac,
                    ipv4: vec![],
                },
            );
        }
    }
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills ifap with a list we free below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut ifap) } == 0 {
        let mut p = ifap;
        while !p.is_null() {
            // SAFETY: p is a valid node of the list returned by getifaddrs.
            let ifa = unsafe { &*p };
            p = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
                continue;
            }
            // SAFETY: ifa_addr is non-null and points to a sockaddr.
            if i32::from(unsafe { (*ifa.ifa_addr).sa_family }) != libc::AF_INET {
                continue;
            }
            // SAFETY: AF_INET addresses are sockaddr_in; ifa_name is a C string.
            let (addr, mask, name) = unsafe {
                let a = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                let n = std::ffi::CStr::from_ptr(ifa.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                (a.sin_addr.s_addr, m.sin_addr.s_addr, n)
            };
            if let Some(i) = out.get_mut(&name) {
                let ip = Ipv4Addr::from(u32::from_be(addr));
                i.ipv4
                    .push(format!("{ip}/{}", u32::from_be(mask).count_ones()));
            }
        }
        // SAFETY: ifap came from a successful getifaddrs.
        unsafe { libc::freeifaddrs(ifap) };
    }
    out.into_values().collect()
}

/// IPv4 addresses of all non-loopback interfaces.
pub fn local_ipv4() -> Vec<Ipv4Addr> {
    interfaces()
        .iter()
        .flat_map(|i| i.ipv4.iter())
        .filter_map(|a| a.split('/').next()?.parse().ok())
        .collect()
}

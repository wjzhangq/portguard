//! Host metrics for `metrics_report` (protocol.md 7.12).
//!
//! Counters are differenced against the previous sample kept in memory.
//! Collection never sleeps to compute a rate. The per-day network baseline
//! is stored on disk so a daemon restart keeps counting the same local day.
//!
//! A failed snapshot is disposable. [`collect_isolated`] catches a panic
//! without poisoning the sampler, and [`collect_wait`] gives up after
//! [`COLLECT_TIMEOUT`] so a stuck read cannot block the caller. The
//! in-flight snapshot keeps the lock until it finishes; later calls skip.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

/// Filesystems, block devices and NICs sent in one snapshot.
pub const MAX_LIST: usize = 64;
/// GPUs sent in one snapshot.
pub const MAX_GPUS: usize = 16;

const GPU_TIMEOUT: Duration = Duration::from_secs(3);
const SECTOR_BYTES: u64 = 512;
const FS_TYPES: &[&str] = &["ext4", "xfs", "btrfs", "zfs", "f2fs"];
const DISK_PREFIXES: &[&str] = &["loop", "ram", "zram", "dm-"];
const NIC_PREFIXES: &[&str] = &[
    "veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "kube", "tun", "tap", "wg", "dummy",
];

/// One host snapshot. `metrics_report.data` is this object.
/// `cmd metrics` adds `"type": "metrics"` via [`crate::proto::Data`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub collected_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    pub cpu: Cpu,
    pub memory: Memory,
    pub swap: Swap,
    pub disks: Disks,
    pub network: Network,
    pub gpus: Vec<Gpu>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cpu {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    /// `null` until a second sample exists, or when the total delta is 0.
    pub usage: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Swap {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Disks {
    pub hardware_bytes: u64,
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    pub filesystems: Vec<Filesystem>,
    pub block_devices: Vec<BlockDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Filesystem {
    pub mount: String,
    pub fstype: String,
    pub dev: String,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDevice {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
    pub rx_bytes_today: u64,
    pub tx_bytes_today: u64,
    pub day: String,
    pub nics: Vec<Nic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Nic {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gpu {
    /// `nvidia` or `amd`. Older servers ignore this field.
    pub vendor: String,
    pub index: u32,
    pub name: String,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub power_watts: Option<f64>,
    pub power_limit_watts: Option<f64>,
}

#[derive(Clone, Copy)]
struct FsStat {
    id: u64,
    size: u64,
    used: u64,
    avail: u64,
}

struct FsCand {
    id: u64,
    mount: String,
    fstype: String,
    dev: String,
    size: u64,
    used: u64,
    avail: u64,
}

struct NicRaw {
    name: String,
    rx: u64,
    tx: u64,
}

struct Prev {
    at: Instant,
    idle: u64,
    total: u64,
    read_sectors: u64,
    write_sectors: u64,
    rx: u64,
    tx: u64,
    nics: BTreeMap<String, (u64, u64)>,
}

#[derive(Clone, Serialize, Deserialize)]
struct DayBase {
    boot_id: String,
    day: String,
    rx_base: u64,
    tx_base: u64,
}

enum ToolOut {
    Missing,
    Failed(String),
    Ok(String),
}

/// How long a caller waits for one snapshot. GPU probes are capped at 3s
/// each; a stuck filesystem can block longer than that inside the kernel.
/// After this the caller moves on. The in-flight snapshot keeps the sampler
/// lock, so the next call skips until it finishes.
pub const COLLECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Previous counters plus the on-disk day baseline.
pub struct Sampler {
    proc: PathBuf,
    sys_block: PathBuf,
    day_path: Option<PathBuf>,
    prev: Option<Prev>,
    day: Option<DayBase>,
    day_override: Option<String>,
    probe_gpu: bool,
    /// When set, filesystem sizes come from here instead of `statvfs`.
    fs_override: Option<BTreeMap<String, FsStat>>,
    /// Tests pin the delta window so byte rates do not depend on wall time.
    elapsed_override: Option<Duration>,
    /// Next `collect` panics once. Tests only.
    #[cfg(test)]
    panic_next: bool,
    /// Next `collect` sleeps once while holding the sampler lock. Tests only.
    #[cfg(test)]
    pause: Option<Duration>,
}

/// One snapshot that cannot take the caller down with it.
///
/// `None` means a collection is already running, or this one panicked.
/// A panic is caught while the lock is held, so the mutex stays usable
/// and the next call can collect again. This does not time out: a stuck
/// `statvfs` returns only when the kernel call does. Callers that must
/// stay responsive use [`collect_wait`] or their own deadline.
pub fn collect_isolated(sampler: &Mutex<Sampler>) -> Option<Report> {
    let mut guard = match sampler.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::WouldBlock) => {
            tracing::warn!("metrics collection already in progress, skipping");
            return None;
        }
        Err(TryLockError::Poisoned(poisoned)) => {
            tracing::warn!("metrics sampler recovered after a panic");
            poisoned.into_inner()
        }
    };
    match catch_unwind(AssertUnwindSafe(|| guard.collect())) {
        Ok(report) => Some(report),
        Err(payload) => {
            tracing::error!("metrics collection panicked: {}", panic_message(&payload));
            None
        }
    }
}

/// Wait up to `limit` for one snapshot.
///
/// The caller returns when the snapshot is ready or the wait expires.
/// A snapshot that is still running after the deadline keeps the sampler
/// lock and is left to finish; later calls skip until it does.
pub fn collect_wait(sampler: &Arc<Mutex<Sampler>>, limit: Duration) -> Option<Report> {
    let sampler = Arc::clone(sampler);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .name("portguard-metrics".into())
        .spawn(move || {
            let _ = tx.send(collect_isolated(&sampler));
        })
        .is_err()
    {
        tracing::warn!("failed to start metrics collection thread");
        return None;
    }
    match rx.recv_timeout(limit) {
        Ok(report) => report,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            tracing::warn!("metrics collection timed out");
            None
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            tracing::warn!("metrics collection ended without a snapshot");
            None
        }
    }
}

fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_string()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "unknown panic".to_string()
    }
}

impl Sampler {
    /// Read the live host. Day baseline is `<state_dir>/metrics-day.json`.
    pub fn open(state_dir: impl AsRef<Path>) -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            sys_block: PathBuf::from("/sys/block"),
            day_path: Some(state_dir.as_ref().join("metrics-day.json")),
            prev: None,
            day: None,
            day_override: None,
            probe_gpu: true,
            fs_override: None,
            elapsed_override: None,
            #[cfg(test)]
            panic_next: false,
            #[cfg(test)]
            pause: None,
        }
    }

    /// Live `/proc` with no day file and no GPU probes. Used before the
    /// daemon knows its state directory, and by tests that never collect.
    pub fn ephemeral() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            sys_block: PathBuf::from("/sys/block"),
            day_path: None,
            prev: None,
            day: None,
            day_override: None,
            probe_gpu: false,
            fs_override: None,
            elapsed_override: None,
            #[cfg(test)]
            panic_next: false,
            #[cfg(test)]
            pause: None,
        }
    }

    /// Read one snapshot and remember the counters for the next delta.
    pub fn collect(&mut self) -> Report {
        #[cfg(test)]
        {
            if self.panic_next {
                self.panic_next = false;
                panic!("metrics test panic");
            }
            if let Some(pause) = self.pause.take() {
                std::thread::sleep(pause);
            }
        }
        let at = Instant::now();
        let elapsed = self.elapsed_override.unwrap_or_else(|| {
            self.prev
                .as_ref()
                .and_then(|p| at.checked_duration_since(p.at))
                .unwrap_or(Duration::ZERO)
        });
        let prev = self.prev.as_ref();

        let (load1, load5, load15) = loads(&read_text(&self.proc.join("loadavg")));
        let (idle, total) = cpu_counters(&read_text(&self.proc.join("stat")));
        let usage = prev.and_then(|p| cpu_usage(p.idle, p.total, idle, total));

        let mem = read_text(&self.proc.join("meminfo"));
        let memory = Memory {
            total_bytes: meminfo_bytes(&mem, "MemTotal"),
            available_bytes: meminfo_bytes(&mem, "MemAvailable"),
        };
        let swap = Swap {
            total_bytes: meminfo_bytes(&mem, "SwapTotal"),
            free_bytes: meminfo_bytes(&mem, "SwapFree"),
        };

        let devices = block_devices(&self.sys_block);
        let names: BTreeSet<String> = devices.iter().map(|(n, _)| n.clone()).collect();
        let hardware_bytes = devices.iter().fold(0u64, |a, (_, s)| a.saturating_add(*s));
        let (read_sectors, write_sectors) =
            disk_sectors(&read_text(&self.proc.join("diskstats")), &names);
        let (read_bps, write_bps) = match prev {
            Some(p) => (
                sector_bps(p.read_sectors, read_sectors, elapsed),
                sector_bps(p.write_sectors, write_sectors, elapsed),
            ),
            None => (None, None),
        };
        let filesystems = self.filesystems(&read_text(&self.proc.join("self/mountinfo")));
        let block_devices = devices
            .into_iter()
            .take(MAX_LIST)
            .map(|(name, size_bytes)| BlockDevice { name, size_bytes })
            .collect();

        let nic_raw = parse_netdev(&read_text(&self.proc.join("net/dev")));
        let rx = nic_raw.iter().fold(0u64, |a, n| a.saturating_add(n.rx));
        let tx = nic_raw.iter().fold(0u64, |a, n| a.saturating_add(n.tx));
        let (rx_bps, tx_bps) = match prev {
            Some(p) => (
                counter_bps(p.rx, rx, elapsed),
                counter_bps(p.tx, tx, elapsed),
            ),
            None => (None, None),
        };
        let nics = nic_raw
            .iter()
            .take(MAX_LIST)
            .map(|n| {
                let old = prev.and_then(|p| p.nics.get(&n.name).copied());
                Nic {
                    name: n.name.clone(),
                    rx_bytes: n.rx,
                    tx_bytes: n.tx,
                    rx_bps: old.and_then(|(r, _)| counter_bps(r, n.rx, elapsed)),
                    tx_bps: old.and_then(|(_, t)| counter_bps(t, n.tx, elapsed)),
                }
            })
            .collect();

        let boot = read_text(&self.proc.join("sys/kernel/random/boot_id"));
        let boot = boot.trim().to_string();
        let day = self.day_override.clone().unwrap_or_else(local_day);
        let (rx_bytes_today, tx_bytes_today) =
            self.today(&boot, &day, rx, tx, prev.map(|p| (p.rx, p.tx)));

        let gpus = if self.probe_gpu {
            probe_gpus()
        } else {
            Vec::new()
        };

        self.prev = Some(Prev {
            at,
            idle,
            total,
            read_sectors,
            write_sectors,
            rx,
            tx,
            nics: nic_raw
                .into_iter()
                .map(|n| (n.name, (n.rx, n.tx)))
                .collect(),
        });

        Report {
            collected_at: Utc::now(),
            boot_id: (!boot.is_empty()).then_some(boot),
            cpu: Cpu {
                load1,
                load5,
                load15,
                usage,
            },
            memory,
            swap,
            disks: Disks {
                hardware_bytes,
                read_bps,
                write_bps,
                filesystems,
                block_devices,
            },
            network: Network {
                rx_bytes: rx,
                tx_bytes: tx,
                rx_bps,
                tx_bps,
                rx_bytes_today,
                tx_bytes_today,
                day,
                nics,
            },
            gpus,
        }
    }

    fn filesystems(&self, mountinfo: &str) -> Vec<Filesystem> {
        let mut best: BTreeMap<u64, FsCand> = BTreeMap::new();
        for m in parse_mounts(mountinfo) {
            let stat = if let Some(map) = &self.fs_override {
                map.get(&m.mount).copied()
            } else {
                live_stat(Path::new(&m.mount))
            };
            let Some(stat) = stat else { continue };
            let cand = FsCand {
                id: stat.id,
                mount: m.mount,
                fstype: m.fstype,
                dev: m.dev,
                size: stat.size,
                used: stat.used,
                avail: stat.avail,
            };
            let id = cand.id;
            let replace = match best.get(&id) {
                Some(old) => shorter(&cand.mount, &old.mount),
                None => true,
            };
            if replace {
                best.insert(id, cand);
            }
        }
        let mut out: Vec<Filesystem> = best
            .into_values()
            .map(|c| Filesystem {
                mount: c.mount,
                fstype: c.fstype,
                dev: c.dev,
                size_bytes: c.size,
                used_bytes: c.used,
                avail_bytes: c.avail,
            })
            .collect();
        out.sort_by(|a, b| a.mount.cmp(&b.mount));
        out.truncate(MAX_LIST);
        out
    }

    /// Bytes since the saved baseline. Resets the baseline when the boot,
    /// the local day, or a shrinking counter says the old one is stale.
    ///
    /// `prev` is the previous aggregate. A NIC that disappears can pull the
    /// total down while it is still above the morning baseline; that still
    /// restarts the day from the current counters.
    fn today(
        &mut self,
        boot: &str,
        day: &str,
        rx: u64,
        tx: u64,
        prev: Option<(u64, u64)>,
    ) -> (u64, u64) {
        if self.day.is_none() {
            if let Some(path) = &self.day_path {
                self.day = load_day(path);
            }
        }
        let shrunk = prev.is_some_and(|(prev_rx, prev_tx)| rx < prev_rx || tx < prev_tx);
        let stale = match &self.day {
            None => true,
            Some(d) => {
                d.boot_id != boot || d.day != day || rx < d.rx_base || tx < d.tx_base || shrunk
            }
        };
        if stale {
            let base = DayBase {
                boot_id: boot.to_string(),
                day: day.to_string(),
                rx_base: rx,
                tx_base: tx,
            };
            if let Some(path) = &self.day_path {
                save_day(path, &base);
            }
            self.day = Some(base);
        }
        let Some(base) = self.day.as_ref() else {
            tracing::warn!("metrics day baseline missing; today's counters stay at 0");
            return (0, 0);
        };
        (
            rx.saturating_sub(base.rx_base),
            tx.saturating_sub(base.tx_base),
        )
    }
}

fn shorter(new: &str, old: &str) -> bool {
    new.len() < old.len() || (new.len() == old.len() && new < old)
}

fn local_day() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

fn read_text(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("read {}: {e}", path.display());
            String::new()
        }
    }
}

fn loads(text: &str) -> (f64, f64, f64) {
    let mut it = text.split_whitespace();
    let p = |s: Option<&str>| s.and_then(|x| x.parse().ok()).unwrap_or(0.0);
    (p(it.next()), p(it.next()), p(it.next()))
}

/// `(idle+iowait, total)`. `guest` / `guest_nice` are already inside `user`.
fn cpu_counters(text: &str) -> (u64, u64) {
    let line = text.lines().find(|l| l.starts_with("cpu ")).unwrap_or("");
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse().ok())
        .collect();
    let get = |i: usize| nums.get(i).copied().unwrap_or(0);
    let idle = get(3).saturating_add(get(4));
    let total = (0..8).fold(0u64, |a, i| a.saturating_add(get(i)));
    (idle, total)
}

fn cpu_usage(prev_idle: u64, prev_total: u64, idle: u64, total: u64) -> Option<f64> {
    if total < prev_total || idle < prev_idle {
        return None;
    }
    let dt = total - prev_total;
    if dt == 0 {
        return None;
    }
    let di = idle - prev_idle;
    let used = 1.0 - (f64_of(di) / f64_of(dt));
    Some(used.clamp(0.0, 1.0))
}

fn meminfo_bytes(text: &str, key: &str) -> u64 {
    let kb = text.lines().find_map(|l| {
        let (k, rest) = l.split_once(':')?;
        if k != key {
            return None;
        }
        rest.split_whitespace().next()?.parse::<u64>().ok()
    });
    kb.unwrap_or(0).saturating_mul(1024)
}

fn excluded_disk(name: &str) -> bool {
    DISK_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn excluded_nic(name: &str) -> bool {
    name == "lo" || NIC_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn block_devices(sys_block: &Path) -> Vec<(String, u64)> {
    let rd = match fs::read_dir(sys_block) {
        Ok(rd) => rd,
        Err(e) => {
            tracing::warn!("read {}: {e}", sys_block.display());
            return Vec::new();
        }
    };
    let mut v = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.is_empty() || excluded_disk(&name) {
            continue;
        }
        let text = read_text(&ent.path().join("size"));
        let Some(sectors) = text.trim().parse::<u64>().ok() else {
            continue;
        };
        v.push((name, sectors.saturating_mul(SECTOR_BYTES)));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn disk_sectors(text: &str, whole: &BTreeSet<String>) -> (u64, u64) {
    let mut read = 0u64;
    let mut write = 0u64;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !whole.contains(f[2]) {
            continue;
        }
        read = read.saturating_add(f[5].parse().unwrap_or(0));
        write = write.saturating_add(f[9].parse().unwrap_or(0));
    }
    (read, write)
}

fn sector_bps(prev: u64, now: u64, elapsed: Duration) -> Option<u64> {
    if now < prev {
        return None;
    }
    bytes_per_sec(
        now.saturating_sub(prev).saturating_mul(SECTOR_BYTES),
        elapsed,
    )
}

fn counter_bps(prev: u64, now: u64, elapsed: Duration) -> Option<u64> {
    if now < prev {
        return None;
    }
    bytes_per_sec(now - prev, elapsed)
}

fn bytes_per_sec(delta: u64, elapsed: Duration) -> Option<u64> {
    let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    if ms == 0 {
        return None;
    }
    Some(delta.saturating_mul(1000) / ms)
}

struct Mount {
    mount: String,
    fstype: String,
    dev: String,
}

fn parse_mounts(text: &str) -> Vec<Mount> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        if !FS_TYPES.contains(&fstype) {
            continue;
        }
        let mut f = left.split_whitespace();
        let _id = f.next();
        let _parent = f.next();
        let Some(dev) = f.next() else { continue };
        let _root = f.next();
        let Some(mount) = f.next() else { continue };
        out.push(Mount {
            mount: unescape(mount),
            fstype: fstype.to_string(),
            dev: dev.to_string(),
        });
    }
    out
}

/// Kernel octal escapes in mountinfo (`\040` is a space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn live_stat(path: &Path) -> Option<FsStat> {
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut vfs) } != 0 {
        return None;
    }
    let fr = wid(vfs.f_frsize);
    let blocks = wid(vfs.f_blocks);
    let bfree = wid(vfs.f_bfree);
    let bavail = wid(vfs.f_bavail);
    Some(FsStat {
        id: wid(st.st_dev),
        size: blocks.saturating_mul(fr),
        used: blocks.saturating_sub(bfree).saturating_mul(fr),
        avail: bavail.saturating_mul(fr),
    })
}

fn parse_netdev(text: &str) -> Vec<NicRaw> {
    let mut v = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || excluded_nic(name) {
            continue;
        }
        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if nums.len() < 9 {
            continue;
        }
        v.push(NicRaw {
            name: name.to_string(),
            rx: nums[0],
            tx: nums[8],
        });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

fn load_day(path: &Path) -> Option<DayBase> {
    let b = fs::read(path).ok()?;
    match serde_json::from_slice(&b) {
        Ok(d) => Some(d),
        Err(e) => {
            tracing::warn!("ignoring {}: {e}", path.display());
            None
        }
    }
}

fn save_day(path: &Path, day: &DayBase) {
    let Some(dir) = path.parent() else { return };
    if let Err(e) = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        tracing::warn!("create {}: {e}", dir.display());
        return;
    }
    let data = match serde_json::to_vec(day) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("encode metrics day: {e}");
            return;
        }
    };
    if let Err(e) = write_atomic(path, &data) {
        tracing::warn!("save {}: {e}", path.display());
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn probe_gpus() -> Vec<Gpu> {
    let nvidia = run_tool(
        "nvidia-smi",
        &[
            "--query-gpu=index,name,memory.total,memory.used,power.draw,power.limit",
            "--format=csv,noheader,nounits",
        ],
    );
    let metric = run_tool("amd-smi", &["metric", "--json"]);
    let parsed = metric.as_deref().and_then(|m| parse_amd(m, None));
    let static_text = if parsed.as_ref().is_some_and(|v| !v.is_empty()) {
        run_tool("amd-smi", &["static", "--json"])
    } else {
        None
    };
    let rocm = if parsed.is_some() {
        None
    } else {
        run_tool(
            "rocm-smi",
            &["--showmeminfo", "vram", "--showpower", "--json"],
        )
    };
    assemble_gpus(
        nvidia.as_deref(),
        metric.as_deref(),
        static_text.as_deref(),
        rocm.as_deref(),
    )
}

/// `None` means that tool did not produce usable output.
fn assemble_gpus(
    nvidia: Option<&str>,
    amd_metric: Option<&str>,
    amd_static: Option<&str>,
    rocm: Option<&str>,
) -> Vec<Gpu> {
    let mut gpus = nvidia.map(parse_nvidia).unwrap_or_default();
    let amd = if let Some(m) = amd_metric {
        match parse_amd(m, amd_static) {
            Some(v) => v,
            None => rocm.and_then(parse_rocm).unwrap_or_default(),
        }
    } else {
        rocm.and_then(parse_rocm).unwrap_or_default()
    };
    gpus.extend(amd);
    gpus.truncate(MAX_GPUS);
    gpus
}

fn run_tool(bin: &str, args: &[&str]) -> Option<String> {
    match run_timeout(bin, args, GPU_TIMEOUT) {
        ToolOut::Ok(s) => Some(s),
        ToolOut::Missing => {
            tracing::debug!("{bin} is not installed");
            None
        }
        ToolOut::Failed(m) => {
            tracing::warn!("{bin}: {m}");
            None
        }
    }
}

fn run_timeout(bin: &str, args: &[&str], limit: Duration) -> ToolOut {
    let mut child = match Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ToolOut::Missing,
        Err(e) => return ToolOut::Failed(format!("spawn {bin}: {e}")),
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return ToolOut::Failed(format!("{bin}: no stdout")),
    };
    let reader = std::thread::spawn(move || {
        let mut limited = stdout.take(1 << 20);
        let mut s = String::new();
        let _ = limited.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() >= limit => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return ToolOut::Failed(format!("{bin} timed out after {}s", limit.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = reader.join();
                return ToolOut::Failed(format!("{bin}: {e}"));
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    if status.success() {
        ToolOut::Ok(out)
    } else {
        ToolOut::Failed(format!("{bin} exited {status}"))
    }
}

fn parse_nvidia(text: &str) -> Vec<Gpu> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 6 {
            continue;
        }
        let Ok(index) = parts[0].parse::<u32>() else {
            continue;
        };
        let n = parts.len();
        let Some(total) = mib_bytes(parts[n - 4]) else {
            continue;
        };
        let Some(used) = mib_bytes(parts[n - 3]) else {
            continue;
        };
        let name = {
            let mid = parts[1..n - 4].join(", ");
            if mid.is_empty() {
                "NVIDIA GPU".to_string()
            } else {
                mid
            }
        };
        out.push(Gpu {
            vendor: "nvidia".into(),
            index,
            name,
            mem_total_bytes: total,
            mem_used_bytes: used,
            power_watts: parse_watts(parts[n - 2]),
            power_limit_watts: parse_watts(parts[n - 1]),
        });
    }
    out.sort_by_key(|g| g.index);
    out
}

fn parse_watts(s: &str) -> Option<f64> {
    let s = s.trim().trim_matches(['[', ']']);
    if s.is_empty() || s.eq_ignore_ascii_case("n/a") || s.eq_ignore_ascii_case("not supported") {
        return None;
    }
    let v: f64 = s.parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn mib_bytes(s: &str) -> Option<u64> {
    let v: f64 = s.trim().parse().ok()?;
    f64_to_u64(v * 1024.0 * 1024.0)
}

/// `Some` even when no card was listed. `None` when the JSON is unusable,
/// so the caller can try `rocm-smi`.
fn parse_amd(metric: &str, static_text: Option<&str>) -> Option<Vec<Gpu>> {
    let metric: Value = serde_json::from_str(metric).ok()?;
    let static_v: Option<Value> = static_text.and_then(|s| serde_json::from_str(s).ok());
    let mut names = BTreeMap::new();
    let mut limits = BTreeMap::new();
    if let Some(st) = &static_v {
        for e in entries(st) {
            let Some(i) = gpu_index(e) else { continue };
            if let Some(n) = gpu_name(e) {
                names.insert(i, n);
            }
            if let Some(w) = deep_watts(
                e,
                &["socket_power_limit", "power_limit", "max_socket_power"],
            ) {
                limits.insert(i, w);
            }
        }
    }
    let mut out = Vec::new();
    for e in entries(&metric) {
        let Some((total, used)) = vram_bytes(e) else {
            continue;
        };
        let index = gpu_index(e).unwrap_or_else(|| u32::try_from(out.len()).unwrap_or(u32::MAX));
        let (draw, mut limit) = power_pair(e);
        if limit.is_none() {
            limit = limits.get(&index).copied();
        }
        let name = gpu_name(e)
            .or_else(|| names.get(&index).cloned())
            .unwrap_or_else(|| "AMD GPU".to_string());
        out.push(Gpu {
            vendor: "amd".into(),
            index,
            name,
            mem_total_bytes: total,
            mem_used_bytes: used,
            power_watts: draw,
            power_limit_watts: limit,
        });
    }
    out.sort_by_key(|g| g.index);
    Some(out)
}

fn entries(v: &Value) -> Vec<&Value> {
    if let Some(a) = v.as_array() {
        return a.iter().collect();
    }
    if let Some(obj) = v.as_object() {
        if let Some(a) = obj.get("gpu_data").and_then(Value::as_array) {
            return a.iter().collect();
        }
        if obj.contains_key("gpu") || obj.contains_key("mem_usage") || obj.contains_key("vram") {
            return vec![v];
        }
    }
    Vec::new()
}

fn gpu_index(v: &Value) -> Option<u32> {
    let n = v.get("gpu").or_else(|| v.get("index"))?;
    n.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| n.as_str().and_then(|s| s.trim().parse().ok()))
}

fn vram_bytes(entry: &Value) -> Option<(u64, u64)> {
    let bag = nested(entry, &["mem_usage", "vram"]).unwrap_or(entry);
    let total = mem_field(bag, &["total_vram", "vram_total", "size"])?;
    let used = mem_field(bag, &["used_vram", "vram_used"])?;
    Some((total, used))
}

fn nested<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let obj = v.as_object()?;
    for k in keys {
        if let Some(x) = obj.get(*k) {
            return Some(x);
        }
    }
    None
}

fn mem_field(v: &Value, keys: &[&str]) -> Option<u64> {
    let obj = v.as_object()?;
    for k in keys {
        if let Some(val) = obj.get(*k) {
            return quantity_bytes(val, "MB");
        }
    }
    None
}

fn power_pair(entry: &Value) -> (Option<f64>, Option<f64>) {
    let bag = nested(entry, &["power"]).unwrap_or(entry);
    let draw = watts_field(
        bag,
        &[
            "socket_power",
            "average_socket_power",
            "current_socket_power",
            "power_draw",
        ],
    );
    let limit = watts_field(
        bag,
        &["power_limit", "socket_power_limit", "max_socket_power"],
    );
    (draw, limit)
}

fn watts_field(v: &Value, keys: &[&str]) -> Option<f64> {
    let obj = v.as_object()?;
    for k in keys {
        if let Some(val) = obj.get(*k) {
            if let Some(w) = watts_value(val) {
                return Some(w);
            }
        }
    }
    None
}

fn deep_watts(v: &Value, keys: &[&str]) -> Option<f64> {
    if let Some(w) = watts_field(v, keys) {
        return Some(w);
    }
    let obj = v.as_object()?;
    for child in obj.values() {
        if child.is_object() {
            if let Some(w) = deep_watts(child, keys) {
                return Some(w);
            }
        }
    }
    None
}

fn gpu_name(v: &Value) -> Option<String> {
    deep_string(
        v,
        &["market_name", "product_name", "card_model", "card_series"],
    )
}

fn deep_string(v: &Value, keys: &[&str]) -> Option<String> {
    let obj = v.as_object()?;
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            let s = s.trim();
            if !s.is_empty() && !s.eq_ignore_ascii_case("n/a") {
                return Some(s.to_string());
            }
        }
    }
    for child in obj.values() {
        if child.is_object() {
            if let Some(s) = deep_string(child, keys) {
                return Some(s);
            }
        }
    }
    None
}

fn parse_rocm(text: &str) -> Option<Vec<Gpu>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let obj = v.as_object()?;
    let mut cards = card_objects(obj);
    if cards.is_empty() {
        for val in obj.values() {
            if let Some(inner) = val.as_object() {
                let nested = card_objects(inner);
                if !nested.is_empty() {
                    cards = nested;
                    break;
                }
            }
        }
    }
    let mut out = Vec::new();
    for (i, (key, body)) in cards.iter().enumerate() {
        if let Some(g) = rocm_one(key, body, u32::try_from(i).unwrap_or(u32::MAX)) {
            out.push(g);
        }
    }
    out.sort_by_key(|g| g.index);
    Some(out)
}

fn card_objects(obj: &serde_json::Map<String, Value>) -> Vec<(String, Value)> {
    let mut v: Vec<(String, Value)> = obj
        .iter()
        .filter(|(k, val)| k.to_ascii_lowercase().starts_with("card") && val.is_object())
        .map(|(k, val)| (k.clone(), val.clone()))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn rocm_one(key: &str, obj: &Value, fallback: u32) -> Option<Gpu> {
    let body = obj.as_object()?;
    let index = key
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .unwrap_or(fallback);
    let mut total = None;
    let mut used = None;
    let mut draw = None;
    let mut limit = None;
    let mut model = None;
    let mut series = None;
    for (k, v) in body {
        let lk = k.to_ascii_lowercase();
        let unit = paren_unit(k).unwrap_or(if lk.contains("memory") { "B" } else { "" });
        let mem_unit = if unit.is_empty() { "B" } else { unit };
        if lk.contains("vram")
            && lk.contains("total")
            && !lk.contains("used")
            && !lk.contains("free")
        {
            total = quantity_bytes(v, mem_unit);
        } else if lk.contains("vram") && lk.contains("used") {
            used = quantity_bytes(v, mem_unit);
        } else if lk.contains("power")
            && (lk.contains("max") || lk.contains("cap") || lk.contains("limit"))
        {
            limit = watts_value(v);
        } else if lk.contains("power") {
            draw = watts_value(v);
        } else if lk.contains("card model") || lk.contains("device name") {
            model = v.as_str().map(str::to_string);
        } else if lk.contains("card series") {
            series = v.as_str().map(str::to_string);
        }
    }
    let name = model
        .or(series)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "AMD GPU".to_string());
    Some(Gpu {
        vendor: "amd".into(),
        index,
        name,
        mem_total_bytes: total?,
        mem_used_bytes: used?,
        power_watts: draw,
        power_limit_watts: limit,
    })
}

fn paren_unit(key: &str) -> Option<&str> {
    let start = key.rfind('(')?;
    let end = key.rfind(')')?;
    (end > start).then(|| &key[start + 1..end])
}

fn quantity(v: &Value) -> Option<(f64, Option<String>)> {
    match v {
        Value::Number(n) => n.as_f64().map(|n| (n, None)),
        Value::String(s) => parse_num_unit(s),
        Value::Object(m) => {
            let (n, _) = quantity(m.get("value")?)?;
            let unit = m.get("unit").and_then(Value::as_str).map(str::to_string);
            Some((n, unit))
        }
        _ => None,
    }
}

fn parse_num_unit(s: &str) -> Option<(f64, Option<String>)> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("n/a") {
        return None;
    }
    let mut parts = t.split_whitespace();
    let n: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().map(str::to_string);
    Some((n, unit))
}

fn quantity_bytes(v: &Value, default_unit: &str) -> Option<u64> {
    let (n, unit) = quantity(v)?;
    let u = unit.as_deref().unwrap_or(default_unit);
    let mul = unit_mul(u)?;
    f64_to_u64(n * mul)
}

fn watts_value(v: &Value) -> Option<f64> {
    let (n, unit) = quantity(v)?;
    if let Some(u) = unit {
        let u = u.to_ascii_lowercase();
        if u != "w" && u != "watt" && u != "watts" {
            return None;
        }
    }
    (n.is_finite() && n >= 0.0).then_some(n)
}

fn unit_mul(u: &str) -> Option<f64> {
    match u.trim().to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" => Some(1.0),
        "kb" | "kib" => Some(1024.0),
        "mb" | "mib" => Some(1024.0 * 1024.0),
        "gb" | "gib" => Some(1024.0 * 1024.0 * 1024.0),
        _ => None,
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn f64_to_u64(n: f64) -> Option<u64> {
    if !n.is_finite() || n < 0.0 || n >= u64::MAX as f64 {
        return None;
    }
    Some(n as u64)
}

#[allow(clippy::cast_precision_loss)]
fn f64_of(n: u64) -> f64 {
    n as f64
}

/// `dev_t` / `fsblkcnt_t` are 64-bit on the Linux targets this binary builds.
fn wid(n: u64) -> u64 {
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, s: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, s).unwrap();
    }

    fn fixture(root: &Path) -> Sampler {
        let proc = root.join("proc");
        let sys = root.join("sys/block");
        write(&proc.join("loadavg"), "0.12 0.20 0.18 1/100 10\n");
        write(
            &proc.join("stat"),
            "cpu  100 0 100 700 0 0 0 100 5000 0\ncpu0 100 0 100 700 0 0 0 100 5000 0\n",
        );
        write(
            &proc.join("meminfo"),
            "MemTotal:       8000000 kB\nMemAvailable:   2000000 kB\nSwapTotal:      4000000 kB\nSwapFree:       4000000 kB\n",
        );
        write(&sys.join("sda/size"), "2048\n");
        write(&sys.join("loop0/size"), "100\n");
        write(&sys.join("dm-0/size"), "100\n");
        write(&sys.join("zram0/size"), "100\n");
        write(&sys.join("ram0/size"), "100\n");
        write(&sys.join("nvme0n1/size"), "4096\n");
        write(
            &proc.join("diskstats"),
            "   8       0 sda 1 0 100 0 1 0 50 0 0 0 0\n   8       1 sda1 1 0 99999 0 1 0 99999 0 0 0 0\n   7       0 loop0 1 0 5 0 1 0 5 0 0 0 0\n 259       0 nvme0n1 1 0 10 0 1 0 20 0 0 0 0\n",
        );
        write(
            &proc.join("net/dev"),
            "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 9 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n  eth0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n veth0: 9 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n docker0: 9 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n",
        );
        write(
            &proc.join("self/mountinfo"),
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:1 / /home rw - ext4 /dev/sda1 rw\n3 1 8:2 / /boot rw - xfs /dev/sda2 rw\n4 1 0:45 / /tmp rw - tmpfs tmpfs rw\n5 1 0:50 / /var/lib/docker rw - overlay overlay rw\n6 1 8:3 / /mnt/my\\040disk rw - btrfs /dev/sdb rw\n",
        );
        write(&proc.join("sys/kernel/random/boot_id"), "boot-a\n");
        let mut s = Sampler {
            proc,
            sys_block: sys,
            day_path: Some(root.join("state/metrics-day.json")),
            prev: None,
            day: None,
            day_override: Some("2026-12-16".into()),
            probe_gpu: false,
            fs_override: Some(BTreeMap::new()),
            elapsed_override: None,
            panic_next: false,
            pause: None,
        };
        s.fs_override.as_mut().unwrap().insert(
            "/".into(),
            FsStat {
                id: 1,
                size: 1000,
                used: 400,
                avail: 500,
            },
        );
        s.fs_override.as_mut().unwrap().insert(
            "/home".into(),
            FsStat {
                id: 1,
                size: 1000,
                used: 400,
                avail: 500,
            },
        );
        s.fs_override.as_mut().unwrap().insert(
            "/boot".into(),
            FsStat {
                id: 2,
                size: 200,
                used: 50,
                avail: 140,
            },
        );
        s.fs_override.as_mut().unwrap().insert(
            "/mnt/my disk".into(),
            FsStat {
                id: 3,
                size: 300,
                used: 10,
                avail: 280,
            },
        );
        s
    }

    fn bump(root: &Path) {
        let proc = root.join("proc");
        write(
            &proc.join("stat"),
            "cpu  200 0 200 800 100 0 0 100 9000 0\n",
        );
        write(
            &proc.join("diskstats"),
            "   8       0 sda 1 0 300 0 1 0 90 0 0 0 0\n   8       1 sda1 1 0 99999 0 1 0 99999 0 0 0 0\n 259       0 nvme0n1 1 0 10 0 1 0 20 0 0 0 0\n",
        );
        write(
            &proc.join("net/dev"),
            "  eth0: 3000 0 0 0 0 0 0 0 900 0 0 0 0 0 0 0\n    lo: 50 0 0 0 0 0 0 0 50 0 0 0 0 0 0 0\n",
        );
    }

    #[test]
    fn first_sample_has_no_rates_and_filters_devices() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = fixture(dir.path());
        let r = s.collect();
        assert!(r.cpu.usage.is_none());
        assert!(r.disks.read_bps.is_none() && r.network.rx_bps.is_none());
        assert_eq!((r.cpu.load1, r.cpu.load5, r.cpu.load15), (0.12, 0.20, 0.18));
        assert_eq!(r.memory.total_bytes, 8_000_000 * 1024);
        assert_eq!(r.memory.available_bytes, 2_000_000 * 1024);
        assert_eq!(r.swap.free_bytes, 4_000_000 * 1024);
        assert_eq!(r.disks.hardware_bytes, (2048 + 4096) * 512);
        let names: Vec<_> = r
            .disks
            .block_devices
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(names, vec!["nvme0n1", "sda"]);
        assert_eq!(r.network.rx_bytes, 1000);
        assert_eq!(r.network.tx_bytes, 500);
        assert_eq!(r.network.nics.len(), 1);
        assert_eq!(r.network.nics[0].name, "eth0");
        assert_eq!(r.network.rx_bytes_today, 0);
        assert_eq!(r.network.day, "2026-12-16");
        let mounts: Vec<_> = r
            .disks
            .filesystems
            .iter()
            .map(|f| f.mount.as_str())
            .collect();
        assert_eq!(mounts, vec!["/", "/boot", "/mnt/my disk"]);
        assert_eq!(r.disks.filesystems[0].fstype, "ext4");
        assert_eq!(r.disks.filesystems[0].dev, "8:1");
        assert_eq!(r.disks.filesystems[0].size_bytes, 1000);
        assert_eq!(r.disks.filesystems[0].used_bytes, 400);
        assert!(r.gpus.is_empty());
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("type").is_none());
        assert!(v["cpu"]["usage"].is_null());
        let tagged = serde_json::to_value(crate::proto::Data::Metrics(r)).unwrap();
        assert_eq!(tagged["type"], "metrics");
        assert_eq!(tagged["network"]["rx_bytes"], 1000);
    }

    #[test]
    fn second_sample_rates_ignore_guest_partitions_and_virtual_nics() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = fixture(dir.path());
        s.collect();
        s.elapsed_override = Some(Duration::from_secs(2));
        bump(dir.path());
        let r = s.collect();
        let usage = r.cpu.usage.unwrap();
        assert!((usage - 0.5).abs() < 1e-9, "{usage}");
        // sda read 200 sectors and nvme read 0; sda1's 99999 is not added.
        // 200 * 512 / 2s = 51200
        assert_eq!(r.disks.read_bps, Some(51_200));
        // sda write 40 sectors * 512 / 2 = 10240
        assert_eq!(r.disks.write_bps, Some(10_240));
        assert_eq!(r.network.rx_bps, Some(1000));
        assert_eq!(r.network.tx_bps, Some(200));
        assert_eq!(r.network.rx_bytes_today, 2000);
        assert_eq!(r.network.tx_bytes_today, 400);
        assert_eq!(r.network.nics[0].rx_bps, Some(1000));
    }

    #[test]
    fn day_baseline_survives_restart_and_resets() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = fixture(dir.path());
        s.collect();
        bump(dir.path());
        s.elapsed_override = Some(Duration::from_secs(2));
        let mid = s.collect();
        assert_eq!(mid.network.rx_bytes_today, 2000);
        drop(s);

        let mut s = fixture(dir.path());
        // fixture() resets files to the first snapshot. Put the bumped counters back.
        bump(dir.path());
        let again = s.collect();
        assert_eq!(
            again.network.rx_bytes_today, 2000,
            "restart keeps the baseline"
        );

        s.set_day_for_test("2026-12-17");
        let next = s.collect();
        assert_eq!(next.network.day, "2026-12-17");
        assert_eq!(next.network.rx_bytes_today, 0);

        write(
            &dir.path().join("proc/sys/kernel/random/boot_id"),
            "boot-b\n",
        );
        write(
            &dir.path().join("proc/net/dev"),
            "  eth0: 10 0 0 0 0 0 0 0 4 0 0 0 0 0 0 0\n",
        );
        s.set_day_for_test("2026-12-17");
        let wrapped = s.collect();
        assert_eq!(wrapped.network.rx_bytes_today, 0);
        assert_eq!(wrapped.network.rx_bytes, 10);
    }

    impl Sampler {
        fn set_day_for_test(&mut self, day: &str) {
            self.day_override = Some(day.to_string());
        }
    }

    #[test]
    fn lists_are_capped() {
        let mut text = String::new();
        for i in 0..70 {
            text.push_str(&format!("{i} {i} 8:{i} / /m{i:02} rw - ext4 /dev/x rw\n"));
        }
        let mounts = parse_mounts(&text);
        assert_eq!(mounts.len(), 70);
        let mut map = BTreeMap::new();
        for (i, m) in mounts.iter().enumerate() {
            map.insert(
                m.mount.clone(),
                FsStat {
                    id: u64::try_from(i).unwrap(),
                    size: 1,
                    used: 0,
                    avail: 1,
                },
            );
        }
        let mut s = Sampler::ephemeral();
        s.fs_override = Some(map);
        let fs = s.filesystems(&text);
        assert_eq!(fs.len(), MAX_LIST);

        let mut net = String::new();
        for i in 0..70 {
            net.push_str(&format!(" eth{i}: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"));
        }
        let nics = parse_netdev(&net);
        assert_eq!(nics.len(), 70);
        assert_eq!(nics.into_iter().take(MAX_LIST).count(), MAX_LIST);
    }

    #[test]
    fn zero_interval_and_shrinking_counter_are_null_rates() {
        assert!(bytes_per_sec(100, Duration::ZERO).is_none());
        assert!(counter_bps(50, 40, Duration::from_secs(1)).is_none());
        assert!(cpu_usage(10, 10, 0, 0).is_none());
        assert!(cpu_usage(10, 100, 10, 100).is_none());
    }

    #[test]
    fn guest_ticks_are_not_part_of_total() {
        let (idle, total) = cpu_counters("cpu  100 0 0 700 0 0 0 0 5000 0\n");
        assert_eq!(idle, 700);
        assert_eq!(total, 800);
    }

    #[test]
    fn unescape_mount_space() {
        assert_eq!(unescape(r"/mnt/my\040disk"), "/mnt/my disk");
    }

    #[test]
    fn nvidia_csv_and_missing_power() {
        let g = parse_nvidia(
            "0, NVIDIA GeForce RTX 4090, 24576, 1024, 42.50, 450.00\n1, NVIDIA, Foo, 1024, 1, [N/A], [Not Supported]\n",
        );
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].vendor, "nvidia");
        assert_eq!(g[0].mem_total_bytes, 24576 * 1024 * 1024);
        assert_eq!(g[0].power_watts, Some(42.5));
        assert_eq!(g[1].name, "NVIDIA, Foo");
        assert!(g[1].power_watts.is_none() && g[1].power_limit_watts.is_none());
    }

    #[test]
    fn amd_metric_shapes_and_rocm_fallback() {
        let wrapped = r#"{"gpu_data":[{"gpu":0,"asic":{"market_name":"Radeon PRO"},"mem_usage":{"total_vram":{"value":16384,"unit":"MB"},"used_vram":{"value":512,"unit":"MB"}},"power":{"socket_power":{"value":40,"unit":"W"}}}]}"#;
        let g = parse_amd(wrapped, None).unwrap();
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].vendor, "amd");
        assert_eq!(g[0].name, "Radeon PRO");
        assert_eq!(g[0].mem_total_bytes, 16384 * 1024 * 1024);
        assert_eq!(g[0].power_watts, Some(40.0));

        let bare = r#"[{"gpu":1,"mem_usage":{"total_vram":8192,"used_vram":10},"power":{"socket_power":12}}]"#;
        let static_json = r#"{"gpu_data":[{"gpu":1,"asic":{"market_name":"Instinct"},"limit":{"ppt0":{"socket_power_limit":{"value":300,"unit":"W"}}}}]}"#;
        let g = parse_amd(bare, Some(static_json)).unwrap();
        assert_eq!(g[0].name, "Instinct");
        assert_eq!(g[0].mem_used_bytes, 10 * 1024 * 1024);
        assert_eq!(g[0].power_limit_watts, Some(300.0));
        assert_eq!(g[0].power_watts, Some(12.0));

        let rocm = r#"{"card0":{"VRAM Total Memory (B)":"1024","VRAM Total Used Memory (B)":"512","Average Graphics Package Power (W)":"7.5","Max Graphics Package Power (W)":"150","Card series":"Navi"}}"#;
        let g = parse_rocm(rocm).unwrap();
        assert_eq!(g[0].index, 0);
        assert_eq!(g[0].mem_total_bytes, 1024);
        assert_eq!(g[0].mem_used_bytes, 512);
        assert_eq!(g[0].power_watts, Some(7.5));
        assert_eq!(g[0].power_limit_watts, Some(150.0));
        assert_eq!(g[0].name, "Navi");

        let both = assemble_gpus(
            Some("0, RTX, 1, 1, 1, 1\n"),
            Some(wrapped),
            None,
            Some(rocm),
        );
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].vendor, "nvidia");
        assert_eq!(both[1].vendor, "amd");

        let fallback = assemble_gpus(None, Some("not-json"), None, Some(rocm));
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].name, "Navi");

        let empty = assemble_gpus(None, Some("[]"), None, Some(rocm));
        assert!(
            empty.is_empty(),
            "valid empty amd-smi does not fall through"
        );

        let missing_used = r#"[{"gpu":2,"mem_usage":{"total_vram":{"value":8192,"unit":"MB"},"used_vram":"N/A"}}]"#;
        assert!(parse_amd(missing_used, None).unwrap().is_empty());
        let rocm_missing = r#"{"card0":{"VRAM Total Memory (B)":"1024","VRAM Total Used Memory (B)":"N/A","Card series":"Navi"}}"#;
        assert!(parse_rocm(rocm_missing).unwrap().is_empty());
    }

    #[test]
    fn disappearing_nic_restarts_the_day_above_the_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = fixture(dir.path());
        s.collect();
        bump(dir.path());
        s.elapsed_override = Some(Duration::from_secs(2));
        let mid = s.collect();
        assert_eq!(mid.network.rx_bytes_today, 2000);
        // 1500 is still above the morning baseline (1000) but below the
        // previous aggregate (3000), as when a NIC disappears.
        write(
            &dir.path().join("proc/net/dev"),
            "  eth0: 1500 0 0 0 0 0 0 0 900 0 0 0 0 0 0 0\n",
        );
        let lost = s.collect();
        assert_eq!(lost.network.rx_bytes, 1500);
        assert_eq!(lost.network.rx_bytes_today, 0);
        assert!(lost.network.rx_bps.is_none());
        write(
            &dir.path().join("proc/net/dev"),
            "  eth0: 1600 0 0 0 0 0 0 0 900 0 0 0 0 0 0 0\n",
        );
        let after = s.collect();
        assert_eq!(after.network.rx_bytes_today, 100);
    }

    #[test]
    fn gpu_list_is_capped_at_16() {
        let mut csv = String::new();
        for i in 0..20 {
            csv.push_str(&format!("{i}, GPU{i}, 1, 1, 1, 1\n"));
        }
        let g = assemble_gpus(Some(&csv), None, None, None);
        assert_eq!(g.len(), MAX_GPUS);
    }

    #[test]
    fn missing_tool_is_fast_and_timeout_kills() {
        let t = Instant::now();
        assert!(matches!(
            run_timeout("portguard-missing-gpu-tool", &[], Duration::from_secs(1)),
            ToolOut::Missing
        ));
        assert!(t.elapsed() < Duration::from_secs(2));

        let t = Instant::now();
        assert!(matches!(
            run_timeout("sleep", &["5"], Duration::from_millis(200)),
            ToolOut::Failed(_)
        ));
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn live_proc_first_usage_is_null() {
        let mut s = Sampler::ephemeral();
        let r = s.collect();
        assert!(r.memory.total_bytes > 0);
        assert!(r.cpu.usage.is_none());
        assert!(r.network.rx_bps.is_none());
        assert!(r.gpus.is_empty());
    }

    #[test]
    fn collect_isolated_returns_a_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let sampler = Arc::new(Mutex::new(fixture(dir.path())));
        let report = collect_isolated(&sampler).unwrap();
        assert_eq!(report.network.day, "2026-12-16");
    }

    #[test]
    fn collect_panic_does_not_poison_the_sampler() {
        let sampler = Arc::new(Mutex::new(Sampler::ephemeral()));
        sampler.lock().unwrap().panic_next = true;
        assert!(collect_isolated(&sampler).is_none());
        let again = collect_isolated(&sampler);
        assert!(again.is_some());
    }

    #[test]
    fn collect_skips_when_already_running() {
        let sampler = Arc::new(Mutex::new(Sampler::ephemeral()));
        let _held = sampler.lock().unwrap();
        let other = Arc::clone(&sampler);
        let skipped = std::thread::spawn(move || collect_isolated(&other))
            .join()
            .unwrap();
        assert!(skipped.is_none());
    }

    #[test]
    fn collect_wait_returns_while_a_snapshot_is_stuck() {
        let sampler = Arc::new(Mutex::new(Sampler::ephemeral()));
        sampler.lock().unwrap().pause = Some(Duration::from_millis(800));
        let started = Instant::now();
        assert!(collect_wait(&sampler, Duration::from_millis(50)).is_none());
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "waited {:?} for a stuck snapshot",
            started.elapsed()
        );
        assert!(collect_wait(&sampler, Duration::from_millis(50)).is_none());
    }
}

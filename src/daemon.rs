//! The `portguard run` daemon: installs the rules, serves pgctl on a Unix
//! socket, polls /proc every 2 s, collects NFLOG samples and access events, and removes the
//! table on SIGTERM / SIGINT. SIGHUP reloads the config.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;

use crate::access::AccessLog;
use crate::auth;
use crate::backend::{Backend, NftBackend};
use crate::config;
use crate::conntrack;
use crate::egress::Detector;
use crate::nflog;
use crate::ops::{Caller, Core, RealSys};
use crate::plan::DEFAULT_NFLOG_GROUP;
use crate::procfs;
use crate::proto::{Data, Level, Request, Response, MAX_REQUEST};
use crate::remote::link::{self, Remote, SharedLink};
use crate::remote::store::DEFAULT_DIR;
use crate::remote::upgrade::{self, EXIT_UPGRADE};
use crate::samples::Samples;
use crate::state::State;

const PID_FILE: &str = "/run/portguard/portguard.pid";
const MAX_CONNS: usize = 64;
/// NFLOG groups tried for sampling: 100..=199.
const NFLOG_GROUPS: u16 = 100;
const MAX_CONNS_PER_UID: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Ticks (2 s each) between conntrack dumps for long-connection detection: 60 s.
const EGRESS_SCAN_TICKS: u32 = 30;

pub(crate) type Shared = Arc<Mutex<Core<NftBackend, RealSys>>>;
/// Overrides the remote state directory (default /var/lib/portguard).
const STATE_DIR_ENV: &str = "PORTGUARD_STATE_DIR";

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
}

pub fn run(path: &Path) -> Result<i32> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("root privileges required");
    }
    // Upgrade rollback must run even when config.yaml is invalid: a bad new
    // binary that rejects the old config must still count starts / roll back.
    let upgrade_state_dir =
        std::env::var_os(STATE_DIR_ENV).map_or_else(|| PathBuf::from(DEFAULT_DIR), PathBuf::from);
    let upgrade = Arc::new(upgrade::Upgrade::detect(&upgrade_state_dir));
    match upgrade.on_start() {
        upgrade::Start::Run => {}
        upgrade::Start::Exit => return Ok(EXIT_UPGRADE),
    }
    // Validate before touching the kernel; startup refuses an invalid config.
    let loaded = config::load(path)?;
    init_logging(&loaded.config.log_level);
    // Held until exit; a second daemon fails here before touching the kernel.
    let _pid = lock_pid_file(Path::new(PID_FILE))?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(serve(path.to_path_buf(), upgrade, upgrade_state_dir))
}

async fn serve(path: PathBuf, upgrade: Arc<upgrade::Upgrade>, state_dir: PathBuf) -> Result<i32> {
    for a in procfs::global_ipv6() {
        tracing::warn!("global IPv6 address {a}: IPv6 traffic is not filtered by portguard");
    }
    // Bind NFLOG first: the initial rules need the group number.
    let (nflog, sampling_error) = match nflog::Listener::bind_any(DEFAULT_NFLOG_GROUP, NFLOG_GROUPS)
    {
        Ok((l, group)) => {
            tracing::info!("sampling via NFLOG group {group}");
            (Some((l, group)), None)
        }
        Err(e) => {
            tracing::warn!("sampling unavailable, monitor ports are not sampled: {e:#}");
            (None, Some(format!("{e:#}")))
        }
    };
    let backend = NftBackend::new()?;
    let listening: Vec<u16> = procfs::listening().keys().copied().collect();
    let group = nflog.as_ref().map(|(_, g)| *g);
    let (state, warnings) = State::start(path, backend, listening, group)?;
    for w in &warnings {
        tracing::warn!("{w}");
    }
    let sc = &state.config.sample;
    let samples = Arc::new(Mutex::new(Samples::new(
        sc.max_sources_per_port,
        sc.max_age.into(),
    )));
    let socket = PathBuf::from(&state.config.socket);
    let mut c = Core::new(state, RealSys, samples.clone());
    c.metrics = Arc::new(Mutex::new(crate::metrics::Sampler::open(&state_dir)));
    c.sampling_error = sampling_error;
    c.egress.lock().unwrap().set_local_ips(procfs::local_ipv4());
    let conntrack_events = match conntrack::EventListener::bind() {
        Ok(l) => Some(l),
        Err(e) => {
            tracing::warn!("egress SSH detection unavailable: {e:#}");
            c.egress_error = Some(format!("{e:#}"));
            None
        }
    };
    let core: Shared = Arc::new(Mutex::new(c));
    core.lock().unwrap().tick();
    if let Some((l, _)) = nflog {
        let c = core.lock().unwrap();
        let access = c.access.clone();
        let rule_hits = c.rule_hits.clone();
        drop(c);
        start_nflog(l, samples, access, rule_hits, core.clone());
    }
    if let Some(l) = conntrack_events {
        let egress = core.lock().unwrap().egress.clone();
        start_conntrack_events(l, egress, core.clone());
    }
    upgrade.clone().start_timer();
    let dir =
        std::env::var_os(STATE_DIR_ENV).map_or_else(|| PathBuf::from(DEFAULT_DIR), PathBuf::from);
    let mut remote = Remote::new(core.clone(), dir).with_upgrade(upgrade.clone());
    remote.sync_server().await;

    let result = async {
        let listener = bind_socket(&socket)?;
        tracing::info!(
            "portguard {} started, managing {} port(s), socket {}",
            env!("PORTGUARD_VERSION"),
            core.lock()
                .unwrap()
                .state
                .backend
                .current()
                .map_or(0, |p| p.ports.len()),
            socket.display()
        );
        main_loop(core.clone(), listener, &mut remote, upgrade.clone()).await
    }
    .await;

    let _ = std::fs::remove_file(&socket);
    // Upgrade and rollback exits keep the table so the rules stay in force
    // until the next version replaces them (PRD 7.1).
    if matches!(result, Ok(EXIT_UPGRADE)) {
        tracing::info!("exiting for upgrade, nftables table kept");
    } else {
        remote.stop("daemon exiting").await;
        // Normal exit removes the table (PRD 7.1). After a crash it stays in place.
        let mut c = core.lock().unwrap();
        match c.state.backend.destroy() {
            Ok(()) => tracing::info!("removed nftables table, exiting"),
            Err(e) => tracing::error!("remove nftables table: {e:#}"),
        }
    }
    result
}

fn start_nflog(
    listener: nflog::Listener,
    samples: Arc<Mutex<Samples>>,
    access: Arc<Mutex<AccessLog>>,
    rule_hits: Arc<Mutex<crate::rule_hits::RuleHits>>,
    core: Shared,
) {
    std::thread::Builder::new()
        .name("nflog".into())
        .spawn(move || loop {
            match listener.recv() {
                Ok((events, overruns)) => {
                    let now = chrono::Utc::now();
                    let mut s = samples.lock().unwrap();
                    let mut a = access.lock().unwrap();
                    let mut hits = rule_hits.lock().unwrap();
                    if overruns > 0 {
                        a.add_dropped(overruns);
                    }
                    for e in events {
                        a.touch(&e, now);
                        if e.kind.is_sample() {
                            s.record(&e, now);
                        } else {
                            a.record(&e, now);
                            hits.record(&e, now);
                        }
                    }
                }
                Err(e) => {
                    tracing::error!("sampling stopped: {e:#}");
                    core.lock().unwrap().sampling_error = Some(format!("sampling stopped: {e:#}"));
                    return;
                }
            }
        })
        .expect("spawn nflog thread");
}

/// Render alert processes as `name(pid)[container]`, comma-joined.
fn format_procs(procs: &[crate::egress::AlertProc]) -> String {
    if procs.is_empty() {
        return "unknown process".to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    for p in procs {
        let mut s = format!("{}({})", p.name, p.pid);
        if let Some(c) = &p.container {
            s.push_str(&format!("[{c}]"));
        }
        if !parts.contains(&s) {
            parts.push(s);
        }
    }
    parts.join(",")
}

fn log_alert(a: &crate::egress::Alert) {
    match a.kind {
        crate::egress::AlertKind::SshBruteForce => tracing::warn!(
            target: "egress",
            "outbound SSH brute force suspected: {} new connections to {}:{}",
            a.count.unwrap_or(0),
            a.dst,
            a.dport
        ),
        crate::egress::AlertKind::LongConn => {
            let procs = format_procs(&a.procs);
            tracing::warn!(
                target: "egress",
                "long-lived outbound connection to {}:{} ({} s) by {}",
                a.dst,
                a.dport,
                a.duration.unwrap_or(0),
                procs
            );
        }
    }
}

fn start_conntrack_events(
    listener: conntrack::EventListener,
    egress: Arc<Mutex<Detector>>,
    core: Shared,
) {
    std::thread::Builder::new()
        .name("conntrack-events".into())
        .spawn(move || loop {
            match listener.recv() {
                Ok((conns, overruns)) => {
                    if overruns > 0 {
                        tracing::debug!("conntrack event socket overrun {overruns} time(s)");
                    }
                    let now = chrono::Utc::now();
                    let mut d = egress.lock().unwrap();
                    for c in &conns {
                        if let Some(a) = d.on_new(c, now) {
                            log_alert(&a);
                        }
                    }
                }
                Err(e) => {
                    tracing::error!("conntrack events stopped: {e:#}");
                    core.lock().unwrap().egress_error =
                        Some(format!("conntrack events stopped: {e:#}"));
                    return;
                }
            }
        })
        .expect("spawn conntrack-events thread");
}

/// Dump conntrack and feed the long-connection detector. Runs off the async workers.
fn egress_scan(egress: &Mutex<Detector>) {
    if !egress.lock().unwrap().config().enabled {
        return;
    }
    let conns = match conntrack::list_with_state() {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("egress scan: {e:#}");
            return;
        }
    };
    let ips = procfs::local_ipv4();
    let mut d = egress.lock().unwrap();
    d.set_local_ips(ips);
    for a in d.on_scan(&conns, chrono::Utc::now(), |c| {
        procfs::conn_owners(c.src, c.sport, c.dst, c.dport)
            .iter()
            .map(crate::egress::AlertProc::from)
            .collect()
    }) {
        log_alert(&a);
    }
}

/// Bind the control socket with mode 0666; access is checked per request.
fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            bail!(
                "another portguard daemon is listening on {}",
                path.display()
            );
        }
        std::fs::remove_file(path)
            .with_context(|| format!("remove stale socket {}", path.display()))?;
    }
    let l = UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

/// Open `path`, take an exclusive `flock` and write our PID into it. The
/// lock is released when the returned file is dropped or the process dies,
/// so a stale file left by a crash never blocks a restart. The file is not
/// removed on exit: unlinking a lock file races with a starting daemon.
pub fn lock_pid_file(path: &Path) -> Result<std::fs::File> {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    // SAFETY: f is an open file descriptor for the duration of the call.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let mut pid = String::new();
            let _ = f.read_to_string(&mut pid);
            bail!(
                "another portguard daemon is running (pid {}, lock {})",
                pid.trim(),
                path.display()
            );
        }
        return Err(anyhow::Error::from(e).context(format!("lock {}", path.display())));
    }
    f.set_len(0)?;
    f.rewind()?;
    writeln!(f, "{}", std::process::id())?;
    f.sync_all()?;
    Ok(f)
}

/// Run blocking work (netlink, file I/O) that needs the Core lock off the
/// async workers. NSS auth runs outside this helper so it does not hold the lock.
pub(crate) async fn with_core<T: Send + 'static>(
    core: &Shared,
    f: impl FnOnce(&mut Core<NftBackend, RealSys>) -> T + Send + 'static,
) -> T {
    let core = core.clone();
    tokio::task::spawn_blocking(move || f(&mut core.lock().unwrap()))
        .await
        .expect("core task panicked")
}

async fn main_loop(
    core: Shared,
    listener: UnixListener,
    remote: &mut Remote<NftBackend, RealSys>,
    upgrade: Arc<upgrade::Upgrade>,
) -> Result<i32> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut upgrade_exit = upgrade.subscribe();
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let conns = Arc::new(Semaphore::new(MAX_CONNS));
    let per_uid: Arc<Mutex<HashMap<u32, usize>>> = Arc::default();
    let egress = core.lock().unwrap().egress.clone();
    let mut ticks: u32 = 0;
    loop {
        tokio::select! {
            _ = term.recv() => { tracing::info!("SIGTERM received"); return Ok(0) }
            _ = int.recv() => { tracing::info!("SIGINT received"); return Ok(0) }
            _ = upgrade_exit.changed() => {
                if let Some(reason) = *upgrade_exit.borrow() {
                    remote.stop(reason).await;
                    return Ok(EXIT_UPGRADE);
                }
            }
            _ = hup.recv() => {
                let l = remote.link.clone();
                let r = with_core(&core, move |c| {
                    let r = c.reload();
                    if r.is_ok() {
                        link::record_reload(&l, c);
                    }
                    r
                })
                .await;
                match r {
                    Ok(w) => { w.iter().for_each(|w| tracing::warn!("{w}")); tracing::info!("config reloaded (SIGHUP)") }
                    Err(e) => tracing::error!("reload failed, current policy kept: {e:#}"),
                }
                remote.sync_server().await;
            }
            _ = tick.tick() => {
                let failed = with_core(&core, |c| c.tick()).await;
                remote.after_tick(failed).await;
                ticks = ticks.wrapping_add(1);
                if ticks % EGRESS_SCAN_TICKS == 0 {
                    let egress = egress.clone();
                    let _ = tokio::task::spawn_blocking(move || egress_scan(&egress)).await;
                }
            }
            r = listener.accept() => {
                let (stream, _) = match r {
                    Ok(s) => s,
                    Err(e) => { tracing::warn!("accept: {e}"); continue }
                };
                let Ok(permit) = conns.clone().try_acquire_owned() else {
                    tracing::warn!("too many connections, dropping one");
                    continue;
                };
                let (core, per_uid, link) = (core.clone(), per_uid.clone(), remote.link.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = client(core, per_uid, link, stream).await {
                        tracing::debug!("client: {e:#}");
                    }
                });
            }
        }
    }
}

/// Decrements the per-uid connection count when dropped.
struct UidSlot(Arc<Mutex<HashMap<u32, usize>>>, u32);

impl Drop for UidSlot {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap();
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

async fn reply(stream: &mut UnixStream, r: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(r)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    Ok(())
}

async fn client(
    core: Shared,
    per_uid: Arc<Mutex<HashMap<u32, usize>>>,
    link: SharedLink,
    mut stream: UnixStream,
) -> Result<()> {
    let uid = stream.peer_cred()?.uid();
    let slot = {
        let mut m = per_uid.lock().unwrap();
        let n = m.entry(uid).or_default();
        (*n < MAX_CONNS_PER_UID).then(|| {
            *n += 1;
            UidSlot(per_uid.clone(), uid)
        })
    };
    let Some(_slot) = slot else {
        return reply(
            &mut stream,
            &Response::err("too many concurrent connections"),
        )
        .await;
    };
    let mut line = Vec::new();
    let read = async {
        let mut r = BufReader::new((&mut stream).take(MAX_REQUEST as u64 + 1));
        r.read_until(b'\n', &mut line).await
    };
    match tokio::time::timeout(REQUEST_TIMEOUT, read).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return reply(&mut stream, &Response::err("request timed out")).await,
    }
    if line.len() > MAX_REQUEST {
        return reply(&mut stream, &Response::err("request too large")).await;
    }
    let req: Request = match serde_json::from_slice(&line) {
        Ok(r) => r,
        Err(e) => return reply(&mut stream, &Response::err(format!("invalid request: {e}"))).await,
    };
    // NSS (getpwuid_r / getgrouplist) can block on remote directories; do it
    // outside the Core lock so ticks and other clients stay responsive.
    // After NSS, re-check group names under the lock: a reload may have
    // changed them during the lookup, in which case we auth again.
    let resp = tokio::task::spawn_blocking(move || {
        let need = if req.is_admin() {
            Level::Admin
        } else {
            Level::Read
        };
        // Bound retries so a pathological reload storm cannot spin forever.
        for _ in 0..8 {
            let (rg, ag) = {
                let c = core.lock().unwrap();
                (
                    c.state.config.read_group.clone(),
                    c.state.config.admin_group.clone(),
                )
            };
            // Groups are resolved per request, so membership changes apply at once.
            let (user, level) = auth::level(uid, &rg, &ag);
            if level < need {
                let groups = match (need, rg.is_empty(), ag.is_empty()) {
                    (Level::Admin, _, true) | (_, true, true) => {
                        "only root is allowed".to_string()
                    }
                    (Level::Admin, _, false) => format!("join group {ag}"),
                    (_, false, false) => format!("join group {rg} or {ag}"),
                    (_, true, false) => format!("join group {ag}"),
                    (_, false, true) => format!("join group {rg}"),
                };
                tracing::warn!(target: "audit", uid, user = %user, "{req:?} -> refused: permission denied");
                return Response::err(format!("permission denied, {groups}"));
            }
            let mut c = core.lock().unwrap();
            if c.state.config.read_group != rg || c.state.config.admin_group != ag {
                continue;
            }
            // GPU probes and statvfs must not hold the Core lock. A stuck
            // or panicking snapshot returns an error to this client only.
            if matches!(req, Request::Metrics) {
                let sampler = c.metrics.clone();
                drop(c);
                return match crate::metrics::collect_wait(&sampler, crate::metrics::COLLECT_TIMEOUT)
                {
                    Some(report) => Response::ok(Some(Data::Metrics(report)), vec![]),
                    None => Response::err("metrics collection failed"),
                };
            }
            let resp = c.handle(&Caller { uid, user: user.clone(), level, remote: false }, req.clone());
            link::record(&link, &c, &user, &req, &resp);
            return resp;
        }
        Response::err("permission check raced with config reload, retry")
    })
    .await
    .expect("auth/handle task panicked");
    reply(&mut stream, &resp).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/portguard.pid");
        let held = lock_pid_file(&path).unwrap();
        let e = lock_pid_file(&path).unwrap_err().to_string();
        assert!(e.contains("another portguard daemon is running"), "{e}");
        assert!(e.contains(&std::process::id().to_string()), "{e}");
        drop(held);
        lock_pid_file(&path).unwrap();
    }
}

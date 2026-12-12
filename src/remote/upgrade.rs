//! Server-triggered upgrade with rollback (protocol.md 8.6).
//!
//! Old process: download to `<exe>.new`, verify sha256, run `--version`,
//! hard-link `<exe>` to `<exe>.old`, write the marker, rename `.new` over
//! `<exe>` and exit with [`EXIT_UPGRADE`] so systemd starts the new binary.
//! New process: [`Upgrade::on_start`] counts starts (more than 3 rolls back),
//! the first successful sync calls [`Upgrade::confirm`], and a missed
//! confirmation deadline rolls back. The restored old binary reports
//! `upgrade_rolled_back` after its next welcome. Every event carries the
//! server's `upgrade_id`.

use super::msg::{ErrorObj, Event, UpgradeArgs};
use super::store::write_atomic;
use crate::proto::ErrorCode;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// Exit code for upgrade and rollback restarts (non-zero: systemd restarts us).
pub const EXIT_UPGRADE: i32 = 75;
/// Largest accepted binary.
pub const MAX_SIZE: u64 = 64 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const SELFTEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONFIRM_SECS: i64 = 120;
const MAX_STARTS: u32 = 3;
/// Version of the running binary.
pub const VERSION: &str = env!("PORTGUARD_VERSION");
/// `hello.arch` of this build; `None` on targets the server cannot upgrade.
pub const ARCH: Option<&str> = if cfg!(target_arch = "x86_64") {
    Some("amd64")
} else if cfg!(target_arch = "aarch64") {
    Some("arm64")
} else {
    None
};
/// Report download progress at most this often (bytes or time).
const PROGRESS_BYTES: u64 = 1024 * 1024;
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pending,
    /// Confirmed; kept until `upgrade_succeeded` is sent.
    Succeeded,
    RolledBack,
}

/// `<state_dir>/upgrade.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Marker {
    /// Empty in markers written before `upgrade_id` existed.
    #[serde(default)]
    pub upgrade_id: String,
    pub from: String,
    pub to: String,
    pub sha256: String,
    pub old_path: PathBuf,
    pub phase: Phase,
    pub starts: u32,
    pub deadline: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Why the daemon must exit with [`EXIT_UPGRADE`]; the value is the
/// `shutdown` event reason.
pub type ExitReason = &'static str;

/// A failed step: `(stage, error)`.
type StepError = (&'static str, String);

#[derive(Debug, Clone)]
struct Paths {
    exe: PathBuf,
    new: PathBuf,
    old: PathBuf,
}

impl Paths {
    fn of(exe: PathBuf) -> Self {
        let with = |ext: &str| {
            let mut s = exe.clone().into_os_string();
            s.push(ext);
            PathBuf::from(s)
        };
        Self {
            new: with(".new"),
            old: with(".old"),
            exe,
        }
    }
}

/// What `portguard run` does after [`Upgrade::on_start`].
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    Run,
    /// Rolled back to the old binary: exit with [`EXIT_UPGRADE`] now.
    Exit,
}

#[derive(Default)]
struct Inner {
    busy: bool,
    marker: Option<Marker>,
    /// `upgrade_id` of the upgrade or rollback this process exits for.
    exit_id: Option<String>,
}

/// Upgrade state shared by the daemon and the remote session.
pub struct Upgrade {
    state_dir: PathBuf,
    paths: Option<Paths>,
    unavailable: Option<String>,
    inner: Mutex<Inner>,
    exit: watch::Sender<Option<ExitReason>>,
    /// Events waiting for a connected session.
    outbox: Mutex<Vec<Event>>,
    /// Signalled when `outbox` gains an event.
    pub notify: Notify,
}

fn writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: c is a valid NUL-terminated path.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

impl Upgrade {
    fn build(state_dir: PathBuf, paths: Option<Paths>, unavailable: Option<String>) -> Self {
        Self {
            state_dir,
            paths,
            unavailable,
            inner: Mutex::default(),
            exit: watch::channel(None).0,
            outbox: Mutex::default(),
            notify: Notify::new(),
        }
    }

    /// Upgrades are available under systemd (`INVOCATION_ID`) when the
    /// directory of the current executable is writable.
    pub fn detect(state_dir: &Path) -> Self {
        let exe = std::env::current_exe().and_then(|p| p.canonicalize());
        let (paths, why) = match exe {
            Err(e) => (None, Some(format!("cannot resolve executable: {e}"))),
            Ok(exe) => {
                let why = if ARCH.is_none() {
                    Some("unsupported architecture".to_string())
                } else if std::env::var_os("INVOCATION_ID").is_none() {
                    Some("not running under systemd".to_string())
                } else if !exe.parent().is_some_and(writable) {
                    Some("executable directory is not writable".to_string())
                } else {
                    None
                };
                (Some(Paths::of(exe)), why)
            }
        };
        Self::build(state_dir.to_path_buf(), paths, why)
    }

    /// Upgrades always refused with `reason`.
    pub fn disabled(reason: &str) -> Self {
        Self::build(PathBuf::new(), None, Some(reason.to_string()))
    }

    /// Upgrades replace `exe` (tests).
    pub fn with_exe(state_dir: &Path, exe: &Path) -> Self {
        Self::build(
            state_dir.to_path_buf(),
            Some(Paths::of(exe.to_path_buf())),
            None,
        )
    }

    /// `(upgrade, upgrade_unavailable)` for the hello capabilities.
    pub fn capability(&self) -> (bool, Option<String>) {
        (self.unavailable.is_none(), self.unavailable.clone())
    }

    /// Becomes `Some(reason)` when the daemon must exit with [`EXIT_UPGRADE`].
    pub fn subscribe(&self) -> watch::Receiver<Option<ExitReason>> {
        self.exit.subscribe()
    }

    fn marker_path(&self) -> PathBuf {
        self.state_dir.join("upgrade.json")
    }

    fn save(&self, m: &Marker) -> Result<()> {
        fs::create_dir_all(&self.state_dir)?;
        write_atomic(&self.marker_path(), &serde_json::to_vec(m)?)?;
        fsync_dir(&self.state_dir)
    }

    fn remove_marker(&self) {
        let _ = fs::remove_file(self.marker_path());
        let _ = fsync_dir(&self.state_dir);
    }

    fn push(&self, ev: Event) {
        let mut q = self.outbox.lock().unwrap();
        // Keep only the newest download progress so a long disconnect
        // does not pile up progress events.
        if is_download_progress(&ev) {
            q.retain(|e| {
                !is_download_progress(e) || e.extra.get("upgrade_id") != ev.extra.get("upgrade_id")
            });
        }
        q.push(ev);
        drop(q);
        self.notify.notify_one();
    }

    /// `event shutdown`; carries the `upgrade_id` when exiting for an
    /// upgrade or rollback.
    pub fn shutdown_event(&self, reason: &str) -> Event {
        let mut extra = serde_json::Map::new();
        extra.insert("reason".into(), reason.into());
        if reason == "upgrade" || reason == "rollback" {
            if let Some(id) = self.inner.lock().unwrap().exit_id.clone() {
                extra.insert("upgrade_id".into(), id.into());
            }
        }
        Event {
            event: "shutdown".into(),
            extra,
        }
    }

    /// Take the queued events.
    pub fn drain(&self) -> Vec<Event> {
        std::mem::take(&mut *self.outbox.lock().unwrap())
    }

    /// Put back events that could not be sent, keeping their order.
    pub fn requeue(&self, mut evs: Vec<Event>) {
        let mut q = self.outbox.lock().unwrap();
        evs.append(&mut q);
        *q = evs;
    }
}

fn is_download_progress(e: &Event) -> bool {
    e.event == "upgrade_progress"
        && e.extra.get("stage").and_then(|v| v.as_str()) == Some("download")
}

fn fsync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl Upgrade {
    /// Run before config load in `portguard run`. Returns `Exit` if this
    /// process must exit now with [`EXIT_UPGRADE`].
    pub fn on_start(&self) -> Start {
        let m = match fs::read(self.marker_path()) {
            Ok(b) => match serde_json::from_slice::<Marker>(&b) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("upgrade: cannot parse marker: {e}");
                    return Start::Run;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Start::Run,
            Err(e) => {
                tracing::warn!("upgrade: cannot read marker: {e}");
                return Start::Run;
            }
        };
        match m.phase {
            Phase::Pending if m.to == VERSION => {
                let starts = m.starts + 1;
                if starts > MAX_STARTS {
                    tracing::warn!(
                        "upgrade to {} failed after {} starts, rolling back",
                        VERSION,
                        starts
                    );
                    let err = format!("did not stay up after {MAX_STARTS} starts");
                    return if self.rollback(&m, "start", &err) {
                        self.inner.lock().unwrap().exit_id = Some(m.upgrade_id.clone());
                        Start::Exit
                    } else {
                        Start::Run
                    };
                }
                let mut updated = m.clone();
                updated.starts = starts;
                // The confirmation window counts from this start.
                updated.deadline = Utc::now() + chrono::Duration::seconds(CONFIRM_SECS);
                if let Err(e) = self.save(&updated) {
                    tracing::error!("upgrade: cannot update marker: {e:#}");
                }
                self.inner.lock().unwrap().marker = Some(updated);
                tracing::info!("upgrade to {}: start {starts}/{MAX_STARTS}", VERSION);
                Start::Run
            }
            Phase::Pending if m.from == VERSION => {
                tracing::warn!("upgrade to {} was interrupted, treating as rollback", m.to);
                let stage = if m.starts > 0 { "start" } else { "install" };
                let rb = self.mark_rolled_back(&m, stage, "upgrade did not complete");
                self.inner.lock().unwrap().marker = Some(rb);
                if let Some(p) = &self.paths {
                    let _ = fs::remove_file(&p.new);
                    let _ = fs::remove_file(&p.old);
                }
                Start::Run
            }
            Phase::Pending => {
                tracing::warn!("upgrade: stale marker ({} -> {}), cleaning", m.from, m.to);
                self.remove_marker();
                if let Some(p) = &self.paths {
                    let _ = fs::remove_file(&p.new);
                    let _ = fs::remove_file(&p.old);
                }
                Start::Run
            }
            Phase::Succeeded if m.to == VERSION => {
                tracing::info!(
                    "upgrade to {VERSION} confirmed earlier; will report upgrade_succeeded"
                );
                if let Some(p) = &self.paths {
                    let _ = fs::remove_file(&p.old);
                }
                self.inner.lock().unwrap().marker = Some(m);
                Start::Run
            }
            Phase::Succeeded => {
                tracing::warn!("upgrade: stale success marker, deleting");
                self.remove_marker();
                Start::Run
            }
            Phase::RolledBack if m.from == VERSION => {
                tracing::info!(
                    "upgrade to {} rolled back ({})",
                    m.to,
                    m.error.as_deref().unwrap_or("")
                );
                self.inner.lock().unwrap().marker = Some(m);
                Start::Run
            }
            Phase::RolledBack => {
                tracing::warn!("upgrade: stale rollback marker, deleting");
                self.remove_marker();
                Start::Run
            }
        }
    }

    /// The pending `upgrade_rolled_back` event, if one is waiting. The
    /// marker stays until [`Upgrade::ack_rolled_back`], so a failed send is
    /// retried after the next welcome.
    pub fn rolled_back_event(&self) -> Option<Event> {
        let g = self.inner.lock().unwrap();
        let m = g.marker.as_ref()?;
        (m.phase == Phase::RolledBack).then(|| rollback_event(m))
    }

    /// The rollback event was sent: delete the marker.
    pub fn ack_rolled_back(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.marker
            .as_ref()
            .is_some_and(|m| m.phase == Phase::RolledBack)
        {
            g.marker = None;
            self.remove_marker();
        }
    }

    /// The pending `upgrade_succeeded` event. The marker stays until
    /// [`Upgrade::ack_succeeded`] so a crash or failed send is retried.
    pub fn succeeded_event(&self) -> Option<Event> {
        let g = self.inner.lock().unwrap();
        let m = g.marker.as_ref()?;
        (m.phase == Phase::Succeeded).then(|| success_event(&m.upgrade_id, &m.from, &m.to))
    }

    /// The success event was sent: delete the marker.
    pub fn ack_succeeded(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.marker
            .as_ref()
            .is_some_and(|m| m.phase == Phase::Succeeded)
        {
            g.marker = None;
            self.remove_marker();
        }
    }

    /// Called by the session after its first successful `sync_result`.
    /// Marks the upgrade succeeded (durable) and removes `<exe>.old`.
    /// The caller must send [`Upgrade::succeeded_event`] and then
    /// [`Upgrade::ack_succeeded`].
    pub fn confirm(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        let Some(m) = g.marker.as_ref() else {
            return false;
        };
        if m.phase != Phase::Pending || m.to != VERSION {
            return false;
        }
        let mut done = m.clone();
        done.phase = Phase::Succeeded;
        tracing::info!("upgrade to {VERSION} confirmed");
        if let Err(e) = self.save(&done) {
            tracing::error!("upgrade: write success marker: {e:#}");
        }
        if let Some(p) = &self.paths {
            let _ = fs::remove_file(&p.old);
        }
        g.marker = Some(done);
        true
    }

    /// Start the confirm-deadline timer (runs in the daemon, so it fires even
    /// when disconnected). Waits [`CONFIRM_SECS`] from the marker's deadline;
    /// rolls back if the marker is still pending.
    pub fn start_timer(self: Arc<Self>) {
        let g = self.inner.lock().unwrap();
        let Some(m) = g.marker.clone() else { return };
        if m.phase != Phase::Pending || m.to != VERSION {
            return;
        }
        drop(g);
        tokio::spawn(async move {
            let now = Utc::now();
            if m.deadline > now {
                let wait = (m.deadline - now).to_std().unwrap_or(Duration::ZERO);
                tokio::time::sleep(wait).await;
            }
            let g = self.inner.lock().unwrap();
            if g.marker.as_ref().map(|x| (x.phase, &x.to)) != Some((Phase::Pending, &m.to)) {
                return;
            }
            drop(g);
            tracing::warn!(
                "upgrade to {} not confirmed within {CONFIRM_SECS} s, rolling back",
                m.to
            );
            if self.rollback(
                &m,
                "confirm",
                &format!("not confirmed within {CONFIRM_SECS} s"),
            ) {
                self.inner.lock().unwrap().exit_id = Some(m.upgrade_id.clone());
                self.exit.send_replace(Some("rollback"));
            }
        });
    }

    /// Restore `<exe>.old` and mark `m` rolled back so the old binary reports
    /// it. Returns false (and keeps running this binary) if that fails.
    fn rollback(&self, m: &Marker, stage: &str, error: &str) -> bool {
        let Some(p) = self.paths.as_ref() else {
            tracing::error!("upgrade: cannot roll back: executable path unknown");
            return false;
        };
        if let Err(e) = fs::rename(&p.old, &p.exe) {
            tracing::error!("upgrade: cannot restore {}: {e}", p.old.display());
            self.remove_marker();
            self.inner.lock().unwrap().marker = None;
            return false;
        }
        self.mark_rolled_back(m, stage, error);
        self.inner.lock().unwrap().marker = None;
        true
    }

    fn mark_rolled_back(&self, m: &Marker, stage: &str, error: &str) -> Marker {
        let rb = Marker {
            phase: Phase::RolledBack,
            stage: Some(stage.to_string()),
            error: Some(error.to_string()),
            ..m.clone()
        };
        if let Err(e) = self.save(&rb) {
            tracing::error!("upgrade: write marker: {e:#}");
        }
        rb
    }

    /// Validate `args` and start the download in the background. Returns the
    /// accepted `upgrade_id`. Failures are queued as `upgrade_failed` events;
    /// success makes the daemon exit. `server_host` is the `server.url` host.
    pub fn begin(
        self: &Arc<Self>,
        args: UpgradeArgs,
        allow_http: bool,
        server_host: &str,
    ) -> Result<String, ErrorObj> {
        if let Some(why) = &self.unavailable {
            return Err(ErrorObj::new(
                ErrorCode::Unavailable,
                format!("upgrade unavailable: {why}"),
            ));
        }
        if ARCH != Some(args.arch.as_str()) {
            return Err(ErrorObj::new(
                ErrorCode::UnsupportedArch,
                format!(
                    "arch {} does not match this build ({})",
                    args.arch,
                    ARCH.unwrap_or("unknown")
                ),
            ));
        }
        args.validate(allow_http, MAX_SIZE, server_host)
            .map_err(|e| ErrorObj::new(ErrorCode::InvalidArgument, e))?;
        if !args.force && args.version == VERSION {
            return Err(ErrorObj::new(
                ErrorCode::InvalidArgument,
                format!("version {VERSION} is already running; set force to reinstall"),
            ));
        }
        let Some(p) = self.paths.clone() else {
            return Err(ErrorObj::new(
                ErrorCode::Unavailable,
                "executable path unknown",
            ));
        };
        {
            let mut g = self.inner.lock().unwrap();
            if g.busy || g.marker.is_some() || self.marker_path().exists() {
                return Err(ErrorObj::new(
                    ErrorCode::Unavailable,
                    "another upgrade is in progress or awaiting confirmation",
                ));
            }
            g.busy = true;
        }
        let id = args.upgrade_id.clone();
        let host = server_host.to_string();
        let this = self.clone();
        tokio::spawn(async move {
            let (id, to) = (args.upgrade_id.clone(), args.version.clone());
            // The url holds a one-time token: log the host only.
            tracing::info!("upgrade {id} to {to}: downloading from {host}");
            let r = this.run_upgrade(p, args, allow_http, &host).await;
            this.inner.lock().unwrap().busy = false;
            match r {
                Ok(()) => tracing::info!("upgrade {id} to {to}: installed, restarting"),
                Err((stage, msg)) => {
                    tracing::error!("upgrade {id} to {to} failed at {stage}: {msg}");
                    this.push(failure_event(&id, VERSION, &to, stage, &msg));
                }
            }
        });
        Ok(id)
    }

    fn progress(&self, id: &str, stage: &str) {
        self.push(progress_event(id, stage, None));
    }
    /// Run every stage; on failure delete `<exe>.new` so the old binary and
    /// rules stay as they were.
    async fn run_upgrade(
        &self,
        p: Paths,
        args: UpgradeArgs,
        allow_http: bool,
        host: &str,
    ) -> Result<(), StepError> {
        let new = p.new.clone();
        let r = self.stages(p, args, allow_http, host).await;
        if r.is_err() {
            let _ = fs::remove_file(&new);
        }
        r
    }

    async fn stages(
        &self,
        p: Paths,
        args: UpgradeArgs,
        allow_http: bool,
        host: &str,
    ) -> Result<(), StepError> {
        let id = args.upgrade_id.as_str();
        self.push(progress_event(id, "download", Some((0, args.size))));
        let _ = fs::remove_file(&p.new);
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&p.new)
            .map_err(|e| ("download", format!("create {}: {e}", p.new.display())))?;
        let mut hasher = sha2::Sha256::new();
        let (mut sent_bytes, mut sent_at) = (0u64, std::time::Instant::now());
        let mut report = |bytes: u64, total: u64| {
            let done = bytes == total;
            if done || bytes - sent_bytes >= PROGRESS_BYTES || sent_at.elapsed() >= PROGRESS_EVERY {
                if bytes != sent_bytes || done {
                    self.push(progress_event(id, "download", Some((bytes, total))));
                }
                (sent_bytes, sent_at) = (bytes, std::time::Instant::now());
            }
        };
        let r = tokio::time::timeout(
            DOWNLOAD_TIMEOUT,
            super::http::download(
                &args.url,
                args.size,
                &mut f,
                &mut hasher,
                allow_http,
                host,
                &mut report,
            ),
        )
        .await;
        drop(f);
        match r {
            Err(_) => return Err(("download", format!("timed out after {DOWNLOAD_TIMEOUT:?}"))),
            Ok(Err(e)) => return Err(("download", format!("{e:#}"))),
            Ok(Ok(_)) => {}
        }
        self.progress(id, "verify");
        let size = fs::metadata(&p.new).map(|m| m.len()).unwrap_or(0);
        if size != args.size {
            return Err((
                "verify",
                format!("size mismatch: expected {}, got {size}", args.size),
            ));
        }
        let hash = format!("{:x}", hasher.finalize());
        if !hash.eq_ignore_ascii_case(&args.sha256) {
            return Err((
                "verify",
                format!("sha256 mismatch: expected {}, got {hash}", args.sha256),
            ));
        }
        self.progress(id, "selftest");
        fs::set_permissions(&p.new, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| ("selftest", format!("chmod: {e}")))?;
        let bin = p.new.clone();
        let output = tokio::task::spawn_blocking(move || selftest(&bin))
            .await
            .expect("selftest task panicked")
            .map_err(|e| ("selftest", e))?;
        let stdout = String::from_utf8_lossy(&output);
        let expected = format!("portguard {}", args.version);
        if stdout.trim() != expected {
            return Err(("selftest", format!("output: {}", stdout.trim())));
        }
        self.progress(id, "install");
        let _ = fs::remove_file(&p.old);
        if let Err(e) = fs::hard_link(&p.exe, &p.old) {
            if e.raw_os_error() == Some(libc::EXDEV) {
                fs::copy(&p.exe, &p.old)
                    .and_then(|_| fs::File::open(&p.old)?.sync_all())
                    .map_err(|e| ("install", format!("backup copy: {e}")))?;
            } else {
                return Err(("install", format!("backup link: {e}")));
            }
        }
        // Placeholder: the new process resets it when it starts.
        let deadline = Utc::now() + chrono::Duration::seconds(CONFIRM_SECS);
        let marker = Marker {
            upgrade_id: args.upgrade_id.clone(),
            from: VERSION.to_string(),
            to: args.version.clone(),
            sha256: args.sha256,
            old_path: p.old.clone(),
            phase: Phase::Pending,
            starts: 0,
            deadline,
            stage: None,
            error: None,
        };
        self.save(&marker).map_err(|e| {
            let _ = fs::remove_file(&p.old);
            ("install", format!("write marker: {e:#}"))
        })?;
        fs::rename(&p.new, &p.exe).map_err(|e| {
            let _ = fs::remove_file(&p.old);
            self.remove_marker();
            ("install", format!("rename: {e}"))
        })?;
        {
            let mut g = self.inner.lock().unwrap();
            g.marker = Some(marker);
            g.exit_id = Some(args.upgrade_id.clone());
        }
        self.exit.send_replace(Some("upgrade"));
        Ok(())
    }
}

/// Run `bin --version`; kill it after [`SELFTEST_TIMEOUT`]. Returns stdout.
fn selftest(bin: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("run {}: {e}", bin.display()))?;
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() < SELFTEST_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("--version timed out after {SELFTEST_TIMEOUT:?}"));
            }
            Err(e) => return Err(format!("wait: {e}")),
        }
    };
    let mut out = Vec::new();
    if let Some(o) = child.stdout.take() {
        let _ = o.take(4096).read_to_end(&mut out);
    }
    if !status.success() {
        return Err(format!("--version exited with {status}"));
    }
    Ok(out)
}

fn upgrade_event(name: &str, id: &str, fields: &[(&str, &str)]) -> Event {
    let mut e = serde_json::Map::new();
    e.insert("upgrade_id".into(), id.into());
    for (k, v) in fields {
        e.insert((*k).into(), (*v).into());
    }
    Event {
        event: name.into(),
        extra: e,
    }
}

fn progress_event(id: &str, stage: &str, bytes: Option<(u64, u64)>) -> Event {
    let mut ev = upgrade_event("upgrade_progress", id, &[("stage", stage)]);
    if let Some((b, t)) = bytes {
        ev.extra.insert("bytes".into(), b.into());
        ev.extra.insert("total".into(), t.into());
    }
    ev
}

fn failure_event(id: &str, from: &str, to: &str, stage: &str, error: &str) -> Event {
    upgrade_event(
        "upgrade_failed",
        id,
        &[
            ("from", from),
            ("to", to),
            ("stage", stage),
            ("error", error),
        ],
    )
}

fn success_event(id: &str, from: &str, to: &str) -> Event {
    upgrade_event("upgrade_succeeded", id, &[("from", from), ("to", to)])
}

fn rollback_event(m: &Marker) -> Event {
    let mut ev = upgrade_event(
        "upgrade_rolled_back",
        &m.upgrade_id,
        &[("from", &m.from), ("to", &m.to)],
    );
    if let Some(s) = &m.stage {
        ev.extra.insert("stage".into(), s.clone().into());
    }
    if let Some(err) = &m.error {
        ev.extra.insert("error".into(), err.clone().into());
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tempdir() -> tempfile::TempDir {
        tempfile::TempDir::new().unwrap()
    }

    fn touch(p: &Path, content: &str) {
        fs::write(p, content).unwrap();
    }

    #[test]
    fn crash_loop_rollback() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "#!/bin/sh\necho portguard 0.1.0");
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let old = Paths::of(exe.clone()).old;
        touch(&old, "#!/bin/sh\necho portguard 0.0.9");
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        let m = Marker {
            upgrade_id: "upg_t".into(),
            from: "0.0.9".into(),
            to: VERSION.into(),
            sha256: "abc".into(),
            old_path: old.clone(),
            phase: Phase::Pending,
            starts: 3,
            deadline: Utc::now() + chrono::Duration::seconds(120),
            stage: None,
            error: None,
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        // The 4th start rolls back
        let r = u.on_start();
        assert_eq!(r, Start::Exit, "crash loop should trigger rollback");
        let mark_path = d.path().join("upgrade.json");
        assert!(mark_path.exists(), "marker should exist");
        let saved = fs::read_to_string(&mark_path).unwrap();
        let restored: Marker = serde_json::from_str(&saved).unwrap();
        assert_eq!(restored.phase, Phase::RolledBack);
        assert_eq!(restored.stage.as_deref(), Some("start"));
        assert!(restored.error.is_some());
        assert!(!old.exists(), "old binary should be restored to exe path");
        assert!(exe.exists(), "exe should exist");
    }

    #[test]
    fn version_mismatch_cleanup() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "");
        let p = Paths::of(exe.clone());
        let m = Marker {
            upgrade_id: "upg_t".into(),
            from: "0.0.8".into(),
            to: "0.0.9".into(),
            sha256: "def".into(),
            old_path: p.old.clone(),
            phase: Phase::Pending,
            starts: 1,
            deadline: Utc::now() + chrono::Duration::seconds(120),
            stage: None,
            error: None,
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        touch(&p.new, "stale");
        touch(&p.old, "stale");
        // Current version does not match marker.to: stale marker from a failed swap
        let r = u.on_start();
        assert_eq!(r, Start::Run);
        assert!(!d.path().join("upgrade.json").exists(), "marker deleted");
        assert!(!p.new.exists(), "new deleted");
        assert!(!p.old.exists(), "old deleted");
    }

    #[test]
    fn rolled_back_report() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "");
        let p = Paths::of(exe.clone());
        let m = Marker {
            upgrade_id: "upg_t".into(),
            from: VERSION.into(),
            to: "9.9.9".into(),
            sha256: "ghi".into(),
            old_path: p.old.clone(),
            phase: Phase::RolledBack,
            starts: 0,
            deadline: Utc::now(),
            stage: Some("confirm".into()),
            error: Some("deadline".into()),
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        // The old binary sees the rolled_back marker
        let r = u.on_start();
        assert_eq!(r, Start::Run);
        // marker kept for the report
        let g = u.inner.lock().unwrap();
        assert!(g.marker.is_some());
        drop(g);
        let ev = u.rolled_back_event().expect("rollback event");
        assert!(
            d.path().join("upgrade.json").exists(),
            "marker kept until the event is sent"
        );
        assert_eq!(u.rolled_back_event().unwrap().event, ev.event, "retried");
        u.ack_rolled_back();
        assert!(u.rolled_back_event().is_none());
        assert_eq!(
            ev.extra.get("upgrade_id").and_then(|v| v.as_str()),
            Some("upg_t")
        );
        assert_eq!(ev.event, "upgrade_rolled_back");
        assert_eq!(ev.extra.get("from").and_then(|v| v.as_str()), Some(VERSION));
        assert_eq!(ev.extra.get("to").and_then(|v| v.as_str()), Some("9.9.9"));
        assert_eq!(
            ev.extra.get("stage").and_then(|v| v.as_str()),
            Some("confirm")
        );
        assert_eq!(
            ev.extra.get("error").and_then(|v| v.as_str()),
            Some("deadline")
        );
        assert!(!d.path().join("upgrade.json").exists(), "marker deleted");
    }

    #[test]
    fn interrupted_upgrade_reports_rollback() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "");
        let p = Paths::of(exe.clone());
        touch(&p.old, "copy");
        let m = Marker {
            upgrade_id: "upg_t".into(),
            from: VERSION.into(),
            to: "9.9.9".into(),
            sha256: "jkl".into(),
            old_path: p.old.clone(),
            phase: Phase::Pending,
            starts: 0,
            deadline: Utc::now(),
            stage: None,
            error: None,
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        assert_eq!(u.on_start(), Start::Run);
        assert!(!p.old.exists(), "stale old removed");
        let ev = u.rolled_back_event().expect("rollback reported");
        u.ack_rolled_back();
        assert_eq!(
            ev.extra.get("stage").and_then(|v| v.as_str()),
            Some("install")
        );
        assert!(!d.path().join("upgrade.json").exists(), "marker deleted");
    }

    #[test]
    fn start_resets_confirm_deadline() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "");
        let m = Marker {
            upgrade_id: "upg_d".into(),
            from: "0.0.9".into(),
            to: VERSION.into(),
            sha256: "abc".into(),
            old_path: Paths::of(exe.clone()).old,
            phase: Phase::Pending,
            starts: 0,
            deadline: Utc::now() - chrono::Duration::seconds(3600),
            stage: None,
            error: None,
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        assert_eq!(u.on_start(), Start::Run);
        let saved: Marker =
            serde_json::from_slice(&fs::read(d.path().join("upgrade.json")).unwrap()).unwrap();
        assert_eq!(saved.starts, 1);
        assert!(saved.deadline > Utc::now() + chrono::Duration::seconds(CONFIRM_SECS - 10));
    }

    #[test]
    fn confirm_keeps_success_marker_until_ack() {
        let d = tempdir();
        let exe = d.path().join("portguard");
        touch(&exe, "");
        let old = Paths::of(exe.clone()).old;
        touch(&old, "old");
        let m = Marker {
            upgrade_id: "upg_c".into(),
            from: "0.0.9".into(),
            to: VERSION.into(),
            sha256: "abc".into(),
            old_path: old.clone(),
            phase: Phase::Pending,
            starts: 0,
            deadline: Utc::now(),
            stage: None,
            error: None,
        };
        let u = Upgrade::with_exe(d.path(), &exe);
        u.save(&m).unwrap();
        u.on_start();
        assert!(u.confirm());
        assert!(!u.confirm(), "confirmed once");
        assert!(u.drain().is_empty(), "success uses the marker, not outbox");
        let ev = u.succeeded_event().expect("success event");
        assert_eq!(ev.event, "upgrade_succeeded");
        assert_eq!(ev.extra["upgrade_id"], "upg_c");
        assert!(!old.exists());
        assert!(d.path().join("upgrade.json").exists(), "marker until ack");
        // Crash before ack: on_start keeps the success marker for retry.
        let u2 = Upgrade::with_exe(d.path(), &exe);
        assert_eq!(u2.on_start(), Start::Run);
        assert_eq!(u2.succeeded_event().unwrap().extra["upgrade_id"], "upg_c");
        u2.ack_succeeded();
        assert!(u2.succeeded_event().is_none());
        assert!(!d.path().join("upgrade.json").exists());
    }

    #[test]
    fn legacy_marker_without_id_parses() {
        let json = r#"{"from":"0.1.0","to":"0.2.0","sha256":"x","old_path":"/x.old",
            "phase":"pending","starts":1,"deadline":"2026-01-01T00:00:00Z"}"#;
        let m: Marker = serde_json::from_str(json).unwrap();
        assert_eq!(m.upgrade_id, "");
    }

    #[test]
    fn download_progress_is_coalesced() {
        let u = Upgrade::disabled("test");
        u.push(progress_event("a", "download", Some((0, 10))));
        u.push(progress_event("a", "download", Some((5, 10))));
        u.push(progress_event("a", "verify", None));
        let evs = u.drain();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].extra["bytes"], 5);
        assert_eq!(evs[1].extra["stage"], "verify");
    }

    #[test]
    fn shutdown_event_carries_upgrade_id() {
        let u = Upgrade::disabled("test");
        u.inner.lock().unwrap().exit_id = Some("upg_s".into());
        let ev = u.shutdown_event("upgrade");
        assert_eq!(ev.extra["upgrade_id"], "upg_s");
        assert!(u
            .shutdown_event("sigterm")
            .extra
            .get("upgrade_id")
            .is_none());
    }
}

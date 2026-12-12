//! SSH login audit (protocol.md 7.5): parse sshd log lines from journald
//! (or /var/log/auth.log, /var/log/secure), keep unacked events in
//! `sshlog.jsonl` and hand them to the session for `ssh_events`.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use super::msg::SshEvent;
use super::store::{open_0600, write_atomic};

/// Max unacked events kept locally; older ones are dropped.
pub const MAX_EVENTS: usize = 100_000;
/// Max events per `ssh_events` message.
pub const MAX_BATCH: usize = 500;
const MAX_USER: usize = 64;
const MAX_FINGERPRINT: usize = 128;

/// A login result parsed from one sshd message, without seq/time/pid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub success: bool,
    pub user: String,
    pub src_ip: String,
    pub src_port: u16,
    pub method: String,
    pub key_fingerprint: Option<String>,
    pub reason: Option<String>,
    /// From an `Invalid user` line; a following `Failed ... for invalid
    /// user` line from the same sshd process supersedes it.
    pub invalid_user_line: bool,
}

fn truncate(s: &str, max: usize) -> String {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}

fn method_of(m: &str) -> String {
    // sshd often logs `keyboard-interactive/pam`; keep the method before '/'.
    let base = m.split('/').next().unwrap_or(m);
    match base {
        "password" | "publickey" | "keyboard-interactive" | "gssapi-with-mic" | "none" => {
            base.to_string()
        }
        _ => "unknown".to_string(),
    }
}

/// Parse `<user> from <ip> port <port>[ ...]`. The user name may contain
/// spaces, so split at the last " from ".
fn user_from(rest: &str) -> Option<(String, String, u16, &str)> {
    let i = rest.rfind(" from ")?;
    let user = &rest[..i];
    let mut it = rest[i + 6..].splitn(4, ' ');
    let ip = it.next()?;
    ip.parse::<std::net::IpAddr>().ok()?;
    if it.next()? != "port" {
        return None;
    }
    let port = it.next()?.parse().ok()?;
    Some((
        truncate(user, MAX_USER),
        ip.to_string(),
        port,
        it.next().unwrap_or(""),
    ))
}

/// Parse one sshd message (no syslog prefix). Returns `None` for lines
/// that are not a login result.
pub fn parse_message(msg: &str) -> Option<Parsed> {
    let msg = msg.trim_end();
    if let Some(rest) = msg.strip_prefix("Accepted ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (user, src_ip, src_port, tail) = user_from(rest)?;
        // "ssh2: ED25519 SHA256:..." for publickey.
        let key_fingerprint = (method == "publickey")
            .then(|| tail.split_whitespace().last().filter(|f| f.contains(':')))
            .flatten()
            .map(|f| truncate(f, MAX_FINGERPRINT));
        return Some(Parsed {
            success: true,
            user,
            src_ip,
            src_port,
            method: method_of(method),
            key_fingerprint,
            reason: None,
            invalid_user_line: false,
        });
    }
    if let Some(rest) = msg.strip_prefix("Failed ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (invalid, rest) = match rest.strip_prefix("invalid user ") {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let (user, src_ip, src_port, _) = user_from(rest)?;
        let reason = match (invalid, method) {
            (true, _) => "invalid_user",
            (false, "password") => "bad_password",
            (false, "publickey") => "bad_key",
            _ => "other",
        };
        return Some(Parsed {
            success: false,
            user,
            src_ip,
            src_port,
            method: method_of(method),
            key_fingerprint: None,
            reason: Some(reason.into()),
            invalid_user_line: false,
        });
    }
    let rest = msg.strip_prefix("Invalid user ")?;
    let (user, src_ip, src_port, _) = user_from(rest)?;
    Some(Parsed {
        success: false,
        user,
        src_ip,
        src_port,
        method: "none".into(),
        key_fingerprint: None,
        reason: Some("invalid_user".into()),
        invalid_user_line: true,
    })
}

/// Split a syslog file line into (time, pid, message) for sshd processes.
/// Accepts RFC 3339 (`2026-12-10T22:37:01.1+08:00 host sshd[1]: ...`) and
/// traditional (`Dec 10 22:37:01 host sshd[1]: ...`, current year) stamps.
pub fn parse_syslog(line: &str, now: DateTime<Utc>) -> Option<(DateTime<Utc>, u32, &str)> {
    let (at, rest) = match line.split_once(' ') {
        Some((first, rest)) if first.contains('T') => (
            DateTime::parse_from_rfc3339(first)
                .ok()?
                .with_timezone(&Utc),
            rest,
        ),
        _ => {
            use chrono::{Datelike, TimeZone};
            let stamp = line.get(..15)?;
            let local = now.with_timezone(&chrono::Local);
            let text = format!(
                "{} {}",
                local.year(),
                stamp.split_whitespace().collect::<Vec<_>>().join(" ")
            );
            let naive = chrono::NaiveDateTime::parse_from_str(&text, "%Y %b %d %H:%M:%S").ok()?;
            let at = chrono::Local
                .from_local_datetime(&naive)
                .earliest()?
                .with_timezone(&Utc);
            (at, line.get(16..)?)
        }
    };
    // "host prog[pid]: message"
    let (_, rest) = rest.split_once(' ')?;
    let (tag, msg) = rest.split_once(": ")?;
    let (prog, pid) = tag.strip_suffix(']')?.split_once('[')?;
    if !matches!(prog, "sshd" | "sshd-session" | "sshd-auth") {
        return None;
    }
    Some((at, pid.parse().ok()?, msg))
}

/// Read position in the log source, saved so restarts do not re-read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FilePos>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePos {
    pub path: PathBuf,
    pub inode: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LogState {
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    acked_seq: u64,
    #[serde(default)]
    dropped: u64,
    #[serde(default)]
    position: Position,
}

/// Unacked SSH events: `sshlog.jsonl` plus `ssh_state.json` (both 0600).
pub struct SshLog {
    dir: PathBuf,
    state: LogState,
    events: VecDeque<SshEvent>,
    /// Lines in sshlog.jsonl, including acked or dropped ones.
    file_lines: usize,
}

impl SshLog {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let sp = dir.join("ssh_state.json");
        let mut state: LogState = match fs::read(&sp) {
            Ok(b) => {
                serde_json::from_slice(&b).with_context(|| format!("parse {}", sp.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => LogState::default(),
            Err(e) => return Err(e).with_context(|| format!("read {}", sp.display())),
        };
        let mut events = VecDeque::new();
        let mut file_lines = 0;
        let lp = dir.join("sshlog.jsonl");
        if let Ok(f) = File::open(&lp) {
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                file_lines += 1;
                match serde_json::from_str::<SshEvent>(&line) {
                    Ok(e)
                        if e.seq > state.acked_seq
                            && events.back().map_or(true, |b: &SshEvent| e.seq > b.seq) =>
                    {
                        events.push_back(e)
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!("{}:{}: skipping bad ssh event: {e}", lp.display(), i + 1)
                    }
                }
            }
        }
        if let Some(b) = events.back() {
            state.last_seq = state.last_seq.max(b.seq);
        }
        while events.len() > MAX_EVENTS {
            events.pop_front();
            state.dropped += 1;
        }
        Ok(Self {
            dir,
            state,
            events,
            file_lines,
        })
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join("sshlog.jsonl")
    }

    fn save_state(&self) -> Result<()> {
        write_atomic(
            &self.dir.join("ssh_state.json"),
            &serde_json::to_vec(&self.state)?,
        )
    }

    /// Rewrite sshlog.jsonl with only the kept events.
    fn compact(&mut self) -> Result<()> {
        let mut buf = Vec::new();
        for e in &self.events {
            serde_json::to_writer(&mut buf, e)?;
            buf.push(b'\n');
        }
        write_atomic(&self.log_path(), &buf)?;
        self.file_lines = self.events.len();
        Ok(())
    }

    fn maybe_compact(&mut self) -> Result<()> {
        if self.file_lines > 2 * self.events.len() + 1000 {
            self.compact()?;
        }
        Ok(())
    }

    pub fn last_seq(&self) -> u64 {
        self.state.last_seq
    }

    pub fn position(&self) -> &Position {
        &self.state.position
    }

    /// Append one event with the next seq and save the read position.
    pub fn push(
        &mut self,
        p: Parsed,
        at: DateTime<Utc>,
        pid: u32,
        pos: Option<Position>,
    ) -> Result<SshEvent> {
        let ev = SshEvent {
            seq: self.state.last_seq + 1,
            at,
            result: if p.success { "success" } else { "failure" }.into(),
            user: p.user,
            src_ip: p.src_ip,
            src_port: p.src_port,
            method: p.method,
            key_fingerprint: p.key_fingerprint,
            reason: p.reason,
            sshd_pid: pid,
        };
        let mut f = open_0600(&self.log_path(), true)?;
        let mut line = serde_json::to_vec(&ev)?;
        line.push(b'\n');
        f.write_all(&line)?;
        self.file_lines += 1;
        self.state.last_seq = ev.seq;
        if let Some(pos) = pos {
            self.state.position = pos;
        }
        self.events.push_back(ev.clone());
        if self.events.len() > MAX_EVENTS {
            self.events.pop_front();
            self.state.dropped += 1;
            self.maybe_compact()?;
        }
        self.save_state()?;
        Ok(ev)
    }

    /// Save a read position without a new event.
    pub fn set_position(&mut self, pos: Position) -> Result<()> {
        if pos != self.state.position {
            self.state.position = pos;
            self.save_state()?;
        }
        Ok(())
    }

    /// Server confirmed everything up to `acked_seq`.
    /// Bumps `last_seq` when the server's high-water mark is ahead of ours
    /// (reinstall / wiped local state) so new events continue above it.
    pub fn ack(&mut self, acked_seq: u64) -> Result<()> {
        if acked_seq <= self.state.acked_seq {
            return Ok(());
        }
        self.state.acked_seq = acked_seq;
        self.state.last_seq = self.state.last_seq.max(acked_seq);
        while self.events.front().is_some_and(|e| e.seq <= acked_seq) {
            self.events.pop_front();
        }
        self.maybe_compact()?;
        self.save_state()
    }

    /// Up to `MAX_BATCH` events with `seq > after`, ascending.
    pub fn batch(&self, after: u64) -> Vec<SshEvent> {
        self.events
            .iter()
            .filter(|e| e.seq > after)
            .take(MAX_BATCH)
            .cloned()
            .collect()
    }

    /// Events dropped since they were last consumed.
    pub fn dropped(&self) -> u64 {
        self.state.dropped
    }

    /// Subtract `n` from the dropped counter after a successful send.
    pub fn consume_dropped(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.state.dropped = self.state.dropped.saturating_sub(n);
        if let Err(e) = self.save_state() {
            tracing::warn!("saving ssh audit state: {e:#}");
        }
    }
}

/// Where sshd log lines come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Journal(PathBuf),
    File(PathBuf),
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// journald when it runs and journalctl exists, else the first syslog file.
pub fn detect() -> std::result::Result<Source, String> {
    if Path::new("/run/systemd/journal").is_dir() {
        if let Some(j) = find_in_path("journalctl") {
            return Ok(Source::Journal(j));
        }
    }
    for f in ["/var/log/auth.log", "/var/log/secure"] {
        if Path::new(f).is_file() {
            return Ok(Source::File(f.into()));
        }
    }
    Err("no journald and no /var/log/auth.log or /var/log/secure".into())
}

/// One sshd log record from a source.
struct Raw {
    at: DateTime<Utc>,
    pid: u32,
    msg: String,
    pos: Position,
}

/// Shared between the collector threads and the remote session.
pub struct SshAudit {
    pub log: std::sync::Mutex<SshLog>,
    /// Signalled after new events are stored.
    pub notify: tokio::sync::Notify,
}

/// Open the log in `dir` and start collecting from the detected source.
pub fn start(dir: &Path) -> std::result::Result<std::sync::Arc<SshAudit>, String> {
    let source = detect()?;
    let log = SshLog::open(dir).map_err(|e| format!("{e:#}"))?;
    let pos = log.position().clone();
    let audit = std::sync::Arc::new(SshAudit {
        log: std::sync::Mutex::new(log),
        notify: Default::default(),
    });
    let (tx, rx) = std::sync::mpsc::sync_channel::<Raw>(1024);
    tracing::info!("ssh login audit reading {source:?}");
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(f)
            .map(|_| ())
            .map_err(|e| format!("spawn {name}: {e}"))
    };
    match source {
        Source::Journal(bin) => spawn(
            "ssh-journal",
            Box::new(move || read_journal(&bin, pos.cursor, tx)),
        )?,
        Source::File(path) => spawn("ssh-file", Box::new(move || read_file(&path, pos.file, tx)))?,
    }
    let a = audit.clone();
    spawn("ssh-audit", Box::new(move || process(&a, rx)))?;
    Ok(audit)
}

/// How long an `Invalid user` line waits for a matching `Failed` line.
const HOLD: std::time::Duration = std::time::Duration::from_secs(10);

/// Parse records and store events. An `Invalid user` line is held briefly
/// because sshd usually follows it with `Failed <method> for invalid
/// user`, which carries the method; only one event is stored for both.
fn process(a: &SshAudit, rx: std::sync::mpsc::Receiver<Raw>) {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;
    let mut held: Vec<(Instant, Raw, Parsed)> = Vec::new();
    let mut latest: Option<Position> = None;
    let mut saved_at = Instant::now();
    let store = |p: Parsed, at, pid, pos| {
        let r = a.log.lock().unwrap().push(p, at, pid, pos);
        match r {
            Ok(_) => a.notify.notify_one(),
            Err(e) => tracing::warn!("storing ssh event: {e:#}"),
        }
    };
    loop {
        match rx.recv_timeout(std::time::Duration::from_secs(1)) {
            Err(RecvTimeoutError::Disconnected) => {
                for (_, r, p) in held.drain(..) {
                    store(p, r.at, r.pid, None);
                }
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Ok(raw) => {
                latest = Some(raw.pos.clone());
                if let Some(p) = parse_message(&raw.msg) {
                    if p.invalid_user_line {
                        held.push((Instant::now(), raw, p));
                        continue;
                    }
                    if p.reason.as_deref() == Some("invalid_user") {
                        held.retain(|(_, r, h)| {
                            !(r.pid == raw.pid
                                && h.user == p.user
                                && h.src_ip == p.src_ip
                                && h.src_port == p.src_port)
                        });
                    }
                    let pos = held.is_empty().then(|| raw.pos.clone());
                    store(p, raw.at, raw.pid, pos);
                    saved_at = Instant::now();
                }
            }
        }
        while held.first().is_some_and(|(t, _, _)| t.elapsed() >= HOLD) {
            let (_, r, p) = held.remove(0);
            store(p, r.at, r.pid, None);
        }
        if held.is_empty() && saved_at.elapsed().as_secs() >= 5 {
            if let Some(pos) = latest.take() {
                if let Err(e) = a.log.lock().unwrap().set_position(pos) {
                    tracing::warn!("saving ssh audit position: {e:#}");
                }
            }
            saved_at = Instant::now();
        }
    }
}

fn journal_raw(line: &str) -> Option<Raw> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str());
    let micros: i64 = s("__REALTIME_TIMESTAMP")?.parse().ok()?;
    Some(Raw {
        at: DateTime::from_timestamp_micros(micros)?,
        pid: s("_PID")?.parse().ok()?,
        // Non-UTF-8 messages come as byte arrays and are skipped.
        msg: s("MESSAGE")?.to_string(),
        pos: Position {
            cursor: Some(s("__CURSOR")?.to_string()),
            file: None,
        },
    })
}

/// Follow journald via `journalctl -f -o json`, restarting it if it exits.
fn read_journal(bin: &Path, mut cursor: Option<String>, tx: std::sync::mpsc::SyncSender<Raw>) {
    use std::os::unix::process::CommandExt;
    loop {
        let mut cmd = std::process::Command::new(bin);
        cmd.args(["-f", "-o", "json", "--no-pager", "-q"]);
        cmd.args(["_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"]);
        match &cursor {
            Some(c) => cmd.arg(format!("--after-cursor={c}")),
            None => cmd.args(["-n", "0"]),
        };
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        // SAFETY: prctl is async-signal-safe; the child dies with this thread.
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        match cmd.spawn() {
            Err(e) => tracing::warn!("starting journalctl: {e}"),
            Ok(mut child) => {
                if let Some(out) = child.stdout.take() {
                    for line in BufReader::new(out).lines() {
                        let Ok(line) = line else { break };
                        let Some(raw) = journal_raw(&line) else {
                            continue;
                        };
                        cursor = raw.pos.cursor.clone();
                        if tx.send(raw).is_err() {
                            let _ = child.kill();
                            return;
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!("journalctl exited; restarting in 5s");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

/// Tail a syslog file, following rotation (inode change or truncation).
fn read_file(path: &Path, saved: Option<FilePos>, tx: std::sync::mpsc::SyncSender<Raw>) {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    let open = |path: &Path| -> Option<(File, u64, u64)> {
        let f = File::open(path).ok()?;
        let m = f.metadata().ok()?;
        Some((f, m.ino(), m.len()))
    };
    let mut first = Some(saved);
    loop {
        let Some((mut f, inode, len)) = open(path) else {
            std::thread::sleep(std::time::Duration::from_secs(5));
            continue;
        };
        // First open: resume at the saved offset, or start at the end when
        // there is nothing saved. After rotation: read the new file from 0.
        let mut offset = match first.take() {
            Some(Some(p)) if p.path == path && p.inode == inode && p.offset <= len => p.offset,
            Some(Some(_)) => 0,
            Some(None) => len,
            None => 0,
        };
        if f.seek(SeekFrom::Start(offset)).is_err() {
            offset = 0;
        }
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf).unwrap_or_default();
            if n == 0 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                match std::fs::metadata(path) {
                    Ok(m) if m.ino() == inode && m.len() >= offset + pending.len() as u64 => {
                        continue
                    }
                    _ => break,
                }
            }
            pending.extend_from_slice(&buf[..n]);
            while let Some(i) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                offset += line.len() as u64;
                let text = String::from_utf8_lossy(&line);
                let Some((at, pid, msg)) = parse_syslog(text.trim_end(), Utc::now()) else {
                    continue;
                };
                let pos = Position {
                    cursor: None,
                    file: Some(FilePos {
                        path: path.into(),
                        inode,
                        offset,
                    }),
                };
                if tx
                    .send(Raw {
                        at,
                        pid,
                        msg: msg.to_string(),
                        pos,
                    })
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(msg: &str) -> Parsed {
        parse_message(msg).unwrap_or_else(|| panic!("no parse: {msg}"))
    }

    #[test]
    fn parse_accepted() {
        let a = p(
            "Accepted publickey for deploy from 10.0.0.20 port 51234 ssh2: ED25519 SHA256:3x9kabc",
        );
        assert!(a.success);
        assert_eq!(
            (a.user.as_str(), a.src_ip.as_str(), a.src_port),
            ("deploy", "10.0.0.20", 51234)
        );
        assert_eq!(a.method, "publickey");
        assert_eq!(a.key_fingerprint.as_deref(), Some("SHA256:3x9kabc"));
        let b = p("Accepted password for root from 117.136.38.184 port 63569 ssh2");
        assert_eq!(b.method, "password");
        assert_eq!(b.key_fingerprint, None);
        assert_eq!(b.reason, None);
    }

    #[test]
    fn parse_failed_and_invalid() {
        let f = p("Failed password for invalid user admin from 203.0.113.7 port 40022 ssh2");
        assert!(!f.success);
        assert_eq!(f.user, "admin");
        assert_eq!(f.reason.as_deref(), Some("invalid_user"));
        assert!(!f.invalid_user_line);
        assert_eq!(
            p("Failed password for root from 1.2.3.4 port 1 ssh2")
                .reason
                .as_deref(),
            Some("bad_password")
        );
        assert_eq!(
            p("Failed publickey for root from 1.2.3.4 port 1 ssh2")
                .reason
                .as_deref(),
            Some("bad_key")
        );
        let k = p("Failed keyboard-interactive/pam for root from 1.2.3.4 port 1 ssh2");
        assert_eq!(
            (k.method.as_str(), k.reason.as_deref()),
            ("keyboard-interactive", Some("other"))
        );
        let ka = p("Accepted keyboard-interactive/pam for root from 1.2.3.4 port 1 ssh2");
        assert_eq!(ka.method, "keyboard-interactive");
        assert!(ka.success);
        let i = p("Invalid user oracle from 140.143.87.249 port 52122");
        assert!(i.invalid_user_line);
        assert_eq!((i.user.as_str(), i.method.as_str()), ("oracle", "none"));
        // User names with spaces split at the last " from ".
        assert_eq!(
            p("Invalid user a from b from 1.2.3.4 port 9").user,
            "a from b"
        );
    }

    #[test]
    fn parse_ignores_other_lines() {
        for m in [
            "Timeout before authentication for connection from 140.143.87.249 to 10.0.1.178, pid = 424059",
            "pam_unix(sshd:session): session closed for user root",
            "Accepted password for root from not-an-ip port 1 ssh2",
            "Connection closed by invalid user x 1.2.3.4 port 5 [preauth]",
        ] {
            assert_eq!(parse_message(m), None, "{m}");
        }
        let long = "u".repeat(100);
        assert_eq!(
            p(&format!("Invalid user {long} from 1.2.3.4 port 9"))
                .user
                .len(),
            MAX_USER
        );
    }

    #[test]
    fn parse_syslog_lines() {
        let now = Utc::now();
        let (at, pid, msg) = parse_syslog("2026-12-10T22:37:01.123456+08:00 lx-002 sshd-session[443405]: Invalid user x from 1.2.3.4 port 9", now).unwrap();
        assert_eq!(at.to_rfc3339(), "2026-12-10T14:37:01.123456+00:00");
        assert_eq!(pid, 443405);
        assert!(msg.starts_with("Invalid user"));
        let (_, pid, _) = parse_syslog(
            "Dec  1 02:03:04 host sshd[77]: Accepted password for a from 1.2.3.4 port 9 ssh2",
            now,
        )
        .unwrap();
        assert_eq!(pid, 77);
        assert!(parse_syslog(
            "Dec 10 22:37:01 host cron[1]: Invalid user x from 1.2.3.4 port 9",
            now
        )
        .is_none());
    }

    #[test]
    fn journal_record() {
        let line = r#"{"__CURSOR":"s=abc","__REALTIME_TIMESTAMP":"1765370221000000","_PID":"30211","MESSAGE":"Accepted password for a from 1.2.3.4 port 9 ssh2"}"#;
        let r = journal_raw(line).unwrap();
        assert_eq!((r.pid, r.pos.cursor.as_deref()), (30211, Some("s=abc")));
        assert_eq!(r.at.timestamp(), 1765370221);
        assert!(journal_raw(
            r#"{"MESSAGE":[1,2],"_PID":"1","__REALTIME_TIMESTAMP":"1","__CURSOR":"c"}"#
        )
        .is_none());
    }

    #[test]
    fn invalid_user_then_failed_is_one_event() {
        let dir = tempfile::tempdir().unwrap();
        let a = SshAudit {
            log: std::sync::Mutex::new(SshLog::open(dir.path()).unwrap()),
            notify: Default::default(),
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let raw = |pid, msg: &str| Raw {
            at: Utc::now(),
            pid,
            msg: msg.into(),
            pos: Position::default(),
        };
        tx.send(raw(5, "Invalid user admin from 1.2.3.4 port 40"))
            .unwrap();
        tx.send(raw(
            5,
            "Failed password for invalid user admin from 1.2.3.4 port 40 ssh2",
        ))
        .unwrap();
        // Different process: kept, flushed when the channel closes.
        tx.send(raw(6, "Invalid user bob from 1.2.3.4 port 41"))
            .unwrap();
        drop(tx);
        process(&a, rx);
        let evs = a.log.lock().unwrap().batch(0);
        assert_eq!(evs.len(), 2, "{evs:?}");
        assert_eq!(
            (evs[0].user.as_str(), evs[0].method.as_str()),
            ("admin", "password")
        );
        assert_eq!(
            (evs[1].user.as_str(), evs[1].method.as_str()),
            ("bob", "none")
        );
    }

    fn ev() -> Parsed {
        p("Accepted password for a from 1.2.3.4 port 9 ssh2")
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn log_push_ack_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = SshLog::open(dir.path()).unwrap();
        let pos = Position {
            cursor: Some("c1".into()),
            file: None,
        };
        for _ in 0..3 {
            l.push(ev(), Utc::now(), 1, Some(pos.clone())).unwrap();
        }
        assert_eq!(
            l.batch(0).iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(l.batch(2).len(), 1);
        assert_eq!(mode(&dir.path().join("sshlog.jsonl")), 0o600);
        assert_eq!(mode(&dir.path().join("ssh_state.json")), 0o600);
        l.ack(2).unwrap();
        drop(l);
        let mut l = SshLog::open(dir.path()).unwrap();
        assert_eq!(l.position(), &pos);
        assert_eq!(l.last_seq(), 3);
        assert_eq!(
            l.batch(0).iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3]
        );
        // Seq is never reused, even after everything is acked.
        l.ack(3).unwrap();
        drop(l);
        let mut l = SshLog::open(dir.path()).unwrap();
        assert!(l.batch(0).is_empty());
        assert_eq!(l.push(ev(), Utc::now(), 1, None).unwrap().seq, 4);
    }

    #[test]
    fn ack_ahead_of_local_advances_last_seq() {
        // Server kept a high watermark after a local wipe/reinstall.
        let dir = tempfile::tempdir().unwrap();
        let mut l = SshLog::open(dir.path()).unwrap();
        assert_eq!(l.last_seq(), 0);
        l.ack(2040).unwrap();
        assert_eq!(l.last_seq(), 2040);
        assert_eq!(l.push(ev(), Utc::now(), 1, None).unwrap().seq, 2041);
        assert_eq!(l.batch(2040).len(), 1);
    }

    #[test]
    fn log_cap_drops_oldest_and_compacts() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = SshLog::open(dir.path()).unwrap();
        // Shrink the test by pre-filling the in-memory queue.
        for _ in 0..MAX_EVENTS {
            l.events.push_back(SshEvent {
                seq: l.state.last_seq + 1,
                at: Utc::now(),
                result: "success".into(),
                user: "a".into(),
                src_ip: "1.2.3.4".into(),
                src_port: 9,
                method: "password".into(),
                key_fingerprint: None,
                reason: None,
                sshd_pid: 1,
            });
            l.state.last_seq += 1;
        }
        l.compact().unwrap();
        l.push(ev(), Utc::now(), 1, None).unwrap();
        assert_eq!(l.events.len(), MAX_EVENTS);
        assert_eq!(l.events.front().unwrap().seq, 2);
        assert_eq!(l.dropped(), 1);
        l.consume_dropped(1);
        assert_eq!(l.dropped(), 0);
        assert_eq!(l.batch(0).len(), MAX_BATCH);
        l.ack(MAX_EVENTS as u64).unwrap();
        assert_eq!(l.file_lines, 1, "acking most events rewrites the file");
        drop(l);
        let l = SshLog::open(dir.path()).unwrap();
        assert_eq!(
            l.batch(0).iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![MAX_EVENTS as u64 + 1]
        );
    }
}

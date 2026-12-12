//! Persistent remote state: `remote.json` (revision and op sequence
//! numbers) and `oplog.jsonl` (local ops not yet acked by the server).
//! Files are written with mode 0600; `remote.json` atomically.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::msg::{Op, Policy};

pub const DEFAULT_DIR: &str = "/var/lib/portguard";
/// Above this many pending ops the log is replaced by one snapshot op.
pub const MAX_OPS: usize = 10_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteState {
    /// Policy revision last applied from (or acked by) the server.
    #[serde(default)]
    pub revision: u64,
    /// True once a `sync` succeeded; modifying cmds need it.
    #[serde(default)]
    pub synced: bool,
    /// Highest op seq ever assigned; never reused.
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub acked_seq: u64,
}

pub struct Store {
    dir: PathBuf,
    pub state: RemoteState,
    pub ops: Vec<Op>,
}

pub(crate) fn open_0600(path: &Path, append: bool) -> Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).write(true).mode(0o600);
    if append {
        o.append(true);
    } else {
        o.truncate(true);
    }
    o.open(path)
        .with_context(|| format!("open {}", path.display()))
}

/// Write `data` to `path` via a temp file + fsync + rename.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = open_0600(&tmp, false)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

impl Store {
    /// Load the state in `dir` (created 0700 if missing). Corrupt oplog
    /// lines are skipped with a warning.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        let sp = dir.join("remote.json");
        let state = match fs::read(&sp) {
            Ok(b) => {
                serde_json::from_slice(&b).with_context(|| format!("parse {}", sp.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => RemoteState::default(),
            Err(e) => return Err(e).with_context(|| format!("read {}", sp.display())),
        };
        let mut ops = Vec::new();
        let lp = dir.join("oplog.jsonl");
        if let Ok(f) = File::open(&lp) {
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<Op>(&line) {
                    Ok(op) if op.seq > state.acked_seq => ops.push(op),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("{}:{}: skipping bad op: {e}", lp.display(), i + 1),
                }
            }
        }
        let mut s = Self { dir, state, ops };
        if let Some(max) = s.ops.iter().map(|o| o.seq).max() {
            s.state.last_seq = s.state.last_seq.max(max);
        }
        Ok(s)
    }

    pub fn save_state(&self) -> Result<()> {
        write_atomic(
            &self.dir.join("remote.json"),
            &serde_json::to_vec(&self.state)?,
        )
    }

    fn oplog_path(&self) -> PathBuf {
        self.dir.join("oplog.jsonl")
    }

    /// Rewrite the whole oplog atomically from `self.ops`.
    fn save_ops(&self) -> Result<()> {
        let mut buf = Vec::new();
        for op in &self.ops {
            serde_json::to_writer(&mut buf, op)?;
            buf.push(b'\n');
        }
        write_atomic(&self.oplog_path(), &buf)
    }

    /// Ops not yet acked by the server, in seq order.
    pub fn pending(&self) -> impl Iterator<Item = &Op> {
        let acked = self.state.acked_seq;
        self.ops.iter().filter(move |o| o.seq > acked)
    }

    /// Assign the next seq and the current revision to `op`, append it to
    /// the log (fsync) and save the state. When the log grows past
    /// [`MAX_OPS`] it is replaced by one snapshot of `current()`.
    /// Returns the op as stored (the snapshot op after compaction).
    pub fn append(&mut self, mut op: Op, current: impl FnOnce() -> Policy) -> Result<Op> {
        if self.ops.len() >= MAX_OPS {
            return self.snapshot(current(), true);
        }
        op.seq = self.state.last_seq + 1;
        op.base_revision = self.state.revision;
        let mut line = serde_json::to_vec(&op)?;
        line.push(b'\n');
        let mut f = open_0600(&self.oplog_path(), true)?;
        f.write_all(&line)?;
        f.sync_all()?;
        self.state.last_seq = op.seq;
        self.ops.push(op.clone());
        self.save_state()?;
        Ok(op)
    }

    /// Append a `snapshot` op holding `policy`. With `replace`, all
    /// earlier ops are dropped first (log compaction).
    pub fn snapshot(&mut self, policy: Policy, replace: bool) -> Result<Op> {
        let op = Op {
            seq: self.state.last_seq + 1,
            at: chrono::Utc::now(),
            source: "snapshot".into(),
            user: None,
            base_revision: self.state.revision,
            request: None,
            expires_at: None,
            policy: Some(policy),
        };
        if replace {
            self.ops.clear();
        }
        self.ops.push(op.clone());
        self.save_ops()?;
        self.state.last_seq = op.seq;
        self.save_state()?;
        Ok(op)
    }

    /// Record the server's ack: drop ops up to `acked_seq` and adopt
    /// `revision`. A stale ack (lower than what we have) is ignored.
    pub fn ack(&mut self, acked_seq: u64, revision: u64) -> Result<()> {
        let acked_seq = acked_seq.min(self.state.last_seq);
        if acked_seq < self.state.acked_seq {
            return Ok(());
        }
        self.state.acked_seq = acked_seq;
        self.state.revision = revision;
        let before = self.ops.len();
        self.ops.retain(|o| o.seq > acked_seq);
        if self.ops.len() != before {
            self.save_ops()?;
        }
        self.save_state()
    }

    /// Set the revision after a successful sync or remote cmd.
    pub fn set_revision(&mut self, revision: u64, synced: bool) -> Result<()> {
        self.state.revision = revision;
        self.state.synced = synced;
        self.save_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::msg::PolicySample;
    use crate::types::Mode;
    use std::os::unix::fs::PermissionsExt;

    fn op() -> Op {
        Op {
            seq: 0,
            at: chrono::Utc::now(),
            source: "pgctl".into(),
            user: Some("root".into()),
            base_revision: 0,
            request: Some(crate::proto::Request::List),
            expires_at: None,
            policy: None,
        }
    }

    fn policy() -> Policy {
        Policy {
            default_mode: Mode::Allow,
            gateway_macs: vec![],
            sample: PolicySample {
                max_sources_per_port: 100,
                max_age: "7d".into(),
                rate: 5,
                access_rate: 5,
            },
            ports: vec![],
        }
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn append_ack_reopen() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.set_revision(7, true).unwrap();
        for _ in 0..3 {
            s.append(op(), policy).unwrap();
        }
        assert_eq!(s.state.last_seq, 3);
        assert_eq!(s.ops[0].base_revision, 7);
        assert_eq!(mode(&d.path().join("oplog.jsonl")), 0o600);
        assert_eq!(mode(&d.path().join("remote.json")), 0o600);

        s.ack(2, 9).unwrap();
        assert_eq!(s.pending().map(|o| o.seq).collect::<Vec<_>>(), vec![3]);
        // Stale ack is ignored.
        s.ack(1, 8).unwrap();
        assert_eq!(s.state.revision, 9);

        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.state.revision, 9);
        assert!(s.state.synced);
        assert_eq!(s.state.acked_seq, 2);
        assert_eq!(s.ops.len(), 1);
        assert_eq!(s.ops[0].seq, 3);
    }

    #[test]
    fn seq_never_reused() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.append(op(), policy).unwrap();
        s.append(op(), policy).unwrap();
        s.ack(2, 1).unwrap();
        assert!(s.ops.is_empty());
        let mut s = Store::open(d.path()).unwrap();
        assert_eq!(s.append(op(), policy).unwrap().seq, 3);
    }

    #[test]
    fn compaction_to_snapshot() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.ops = (1..=MAX_OPS as u64)
            .map(|i| Op { seq: i, ..op() })
            .collect();
        s.state.last_seq = MAX_OPS as u64;
        let o = s.append(op(), policy).unwrap();
        assert_eq!(o.source, "snapshot");
        assert_eq!(o.seq, MAX_OPS as u64 + 1);
        assert_eq!(s.ops.len(), 1);
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.ops.len(), 1);
        assert_eq!(s.ops[0].policy, Some(policy()));
    }

    #[test]
    fn bad_lines_skipped() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.append(op(), policy).unwrap();
        let p = d.path().join("oplog.jsonl");
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"not json\n").unwrap();
        assert_eq!(Store::open(d.path()).unwrap().ops.len(), 1);
    }
}

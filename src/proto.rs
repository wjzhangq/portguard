//! pgctl <-> daemon protocol: one JSON request line, one JSON response
//! line per connection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

use crate::samples::Source;
use crate::types::{Mac, Mode, Net};

/// Max request size accepted by the daemon.
pub const MAX_REQUEST: usize = 16 * 1024;

/// `proc_find` limits: names per request, bytes per name, procs per name.
pub const PROC_FIND_MAX_NAMES: usize = 64;
pub const PROC_FIND_MAX_NAME: usize = 64;
pub const PROC_FIND_MAX_PROCS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    Whitelist,
    Blacklist,
}

impl std::fmt::Display for ListKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ListKind::Whitelist => "whitelist",
            ListKind::Blacklist => "blacklist",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    Ip(Net),
    Mac(Mac),
}

/// Rule selector for `rm`: 1-based index or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Selector {
    Index(usize),
    Value(Target),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    List,
    Stats {
        port: Option<u16>,
    },
    Samples {
        port: Option<u16>,
    },
    Whoami,
    ConfigGet {
        port: u16,
    },
    SetMode {
        port: u16,
        mode: Mode,
        force: bool,
        keep_established: bool,
    },
    SetMacOnly {
        port: u16,
        on: bool,
    },
    Reload,
    ListAdd {
        port: u16,
        kind: ListKind,
        target: Target,
        comment: Option<String>,
        ttl_secs: Option<u64>,
        keep_established: bool,
        force: bool,
    },
    ListRm {
        port: u16,
        kind: ListKind,
        sel: Selector,
        keep_established: bool,
    },
    ListLs {
        port: u16,
        kind: ListKind,
    },
    SampleEnable {
        port: u16,
    },
    SampleDisable {
        port: u16,
    },
    SampleClear {
        port: Option<u16>,
    },
    SampleRate {
        port: u16,
        rate: u32,
    },
    Procs {
        port: Option<u16>,
    },
    /// Recent outbound anomaly alerts.
    Egress {
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Find processes by name (comm or argv0 basename).
    ProcFind {
        names: Vec<String>,
    },
    /// Host CPU, memory, disk, network and GPU snapshot.
    Metrics,
}

impl Request {
    /// Commands that change state need the admin level (PRD 5.3).
    pub fn is_admin(&self) -> bool {
        !matches!(
            self,
            Request::List
                | Request::Stats { .. }
                | Request::Samples { .. }
                | Request::Whoami
                | Request::ConfigGet { .. }
                | Request::ListLs { .. }
                | Request::Procs { .. }
                | Request::Egress { .. }
                | Request::ProcFind { .. }
                | Request::Metrics
        )
    }

    /// Port a modifying command changes, if it targets a single port.
    /// Used to attach a post-change snapshot in remote `cmd_result`.
    pub fn policy_port(&self) -> Option<u16> {
        match self {
            Request::SetMode { port, .. }
            | Request::SetMacOnly { port, .. }
            | Request::ListAdd { port, .. }
            | Request::ListRm { port, .. }
            | Request::SampleEnable { port }
            | Request::SampleDisable { port }
            | Request::SampleRate { port, .. }
            | Request::ConfigGet { port }
            | Request::ListLs { port, .. } => Some(*port),
            Request::SampleClear { port }
            | Request::Stats { port }
            | Request::Samples { port }
            | Request::Procs { port } => *port,
            Request::List
            | Request::Whoami
            | Request::Reload
            | Request::Egress { .. }
            | Request::ProcFind { .. }
            | Request::Metrics => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    None,
    Read,
    Admin,
}

/// Machine-readable error class (protocol.md 2.2). pgctl ignores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidArgument,
    NeedForce,
    ProtectedPort,
    NotManaged,
    NotFound,
    Unavailable,
    UnsupportedArch,
    RevisionMismatch,
    NotSynced,
    UnknownType,
    UnknownCommand,
    Internal,
}

/// An error carrying an [`ErrorCode`]. Display is the message only, so
/// wrapping it does not change what pgctl prints.
#[derive(Debug)]
pub struct CodedError {
    pub code: ErrorCode,
    pub message: String,
}

impl std::fmt::Display for CodedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodedError {}

/// Build an `anyhow::Error` tagged with `code`.
pub fn coded(code: ErrorCode, msg: impl std::fmt::Display) -> anyhow::Error {
    anyhow::Error::new(CodedError {
        code,
        message: msg.to_string(),
    })
}

/// The code of the first [`CodedError`] in `e`'s chain, `invalid_argument`
/// when there is none (plain `bail!` sites are validation errors).
pub fn code_of(e: &anyhow::Error) -> ErrorCode {
    e.chain()
        .find_map(|c| c.downcast_ref::<CodedError>())
        .or_else(|| e.downcast_ref::<CodedError>())
        .map_or(ErrorCode::InvalidArgument, |c| c.code)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    /// The command was refused only because it needs `--force`.
    #[serde(default)]
    pub need_force: bool,
    /// Human-readable lines (warnings, echoed changes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Data>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Data {
    Ports {
        ports: Vec<PortRow>,
    },
    Stats {
        stats: Vec<StatRow>,
    },
    Samples {
        samples: Vec<SampleRow>,
    },
    Whoami {
        uid: u32,
        user: String,
        level: Level,
    },
    Port(PortInfo),
    Rules {
        kind: ListKind,
        rules: Vec<RuleRow>,
    },
    Procs {
        procs: Vec<ProcRow>,
    },
    Egress(EgressInfo),
    ProcFind {
        results: Vec<ProcFindResult>,
    },
    /// Host snapshot. Same fields as `metrics_report.data` (protocol.md 7.12).
    Metrics(crate::metrics::Report),
}

/// Processes matching one `proc_find` name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcFindResult {
    pub name: String,
    /// Sorted by pid, at most `PROC_FIND_MAX_PROCS`.
    pub procs: Vec<FoundProcRow>,
    /// More processes matched than were returned.
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoundProcRow {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
    pub container: Option<String>,
    pub start_time: DateTime<Utc>,
}

/// Egress alert log snapshot (`pgctl egress`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressInfo {
    pub enabled: bool,
    /// Alerts raised since the daemon started.
    pub total: u64,
    /// Alerts evicted because the log was full.
    pub dropped: u64,
    /// Why SSH brute-force detection is unavailable (event subscription failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// Newest alerts, oldest first.
    pub alerts: Vec<crate::egress::Alert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRow {
    pub port: u16,
    pub tcp: bool,
    pub udp: bool,
    pub open: bool,
    pub mode: Mode,
    pub whitelist: usize,
    pub blacklist: usize,
    /// Processes listening on the port (protocol.md 7.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub procs: Vec<ProcRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatRow {
    pub port: u16,
    pub mode: Mode,
    pub allowed: u64,
    pub dropped: u64,
    pub blacklisted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleRow {
    pub port: u16,
    #[serde(flatten)]
    pub source: Source,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleRow {
    pub index: usize,
    pub target: Target,
    pub comment: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub mode: Mode,
    pub configured: bool,
    pub protected: bool,
    pub mac_only: bool,
    pub open: bool,
    /// Non-loopback IPv4 bind addresses (`0.0.0.0` = all interfaces).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binds: Vec<Ipv4Addr>,
    /// `None` when sampling does not apply (not monitor mode).
    pub sampling: Option<SampleState>,
    pub whitelist: Vec<RuleRow>,
    pub blacklist: Vec<RuleRow>,
    /// When the daemon first saw the port listening; `None` when closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_since: Option<DateTime<Utc>>,
    /// Latest logged access (accepted or denied) since the daemon started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_access_at: Option<DateTime<Utc>>,
    /// Source IP of the latest logged access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_access_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleState {
    pub enabled: bool,
    /// Per second, 0 means unlimited.
    pub rate: u32,
    /// NFLOG group in use; `None` when sampling is unavailable.
    #[serde(default)]
    pub nflog_group: Option<u16>,
    /// Reason sampling is unavailable.
    #[serde(default)]
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcRow {
    pub port: u16,
    pub proto: String,
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
    pub container: Option<String>,
    pub via_proxy: bool,
    /// Process start time (RFC 3339 UTC); with `pid`, uniquely identifies an instance.
    pub start_time: DateTime<Utc>,
}

impl Response {
    pub fn ok(data: Option<Data>, messages: Vec<String>) -> Self {
        Self {
            ok: true,
            data,
            messages,
            ..Default::default()
        }
    }
    pub fn err(e: impl std::fmt::Display) -> Self {
        Self {
            error: Some(e.to_string()),
            ..Default::default()
        }
    }
    pub fn err_code(code: ErrorCode, e: impl std::fmt::Display) -> Self {
        Self {
            code: Some(code),
            ..Self::err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_row_serde_includes_start_time() {
        let t: DateTime<Utc> = "2026-12-09T08:00:00Z".parse().unwrap();
        let row = ProcRow {
            port: 80,
            proto: "tcp".into(),
            pid: 1,
            ppid: 0,
            name: "nginx".into(),
            cmdline: "nginx".into(),
            container: None,
            via_proxy: false,
            start_time: t,
        };
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["start_time"], "2026-12-09T08:00:00Z");
        let back: ProcRow = serde_json::from_value(v).unwrap();
        assert_eq!(back.start_time, t);
        assert_eq!(back.pid, 1);
    }
}

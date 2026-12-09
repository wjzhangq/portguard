//! pgctl <-> daemon protocol: one JSON request line, one JSON response
//! line per connection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::samples::Source;
use crate::types::{Mac, Mode, Net};

/// Max request size accepted by the daemon.
pub const MAX_REQUEST: usize = 16 * 1024;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    None,
    Read,
    Admin,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
    /// `None` when sampling does not apply (not monitor mode).
    pub sampling: Option<SampleState>,
    pub whitelist: Vec<RuleRow>,
    pub blacklist: Vec<RuleRow>,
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
}

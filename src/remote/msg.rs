//! Wire types of the remote management protocol (protocol.md v1).
//! Every frame is a JSON text message wrapped in an [`Envelope`].
//! Receivers ignore unknown fields, so no struct denies them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::net::Ipv4Addr;

use crate::proto::{ErrorCode, Request, Response, SampleState, StatRow};
use crate::types::{Mac, Mode, Net};

pub const PROTOCOL: u32 = 1;

/// Max rules per list and comment length accepted from the server.
pub const MAX_RULES: usize = 10_000;
pub const MAX_COMMENT: usize = 256;

/// Message wrapper: `{type, id, reply_to?, ts, data}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub ts: DateTime<Utc>,
    #[serde(default)]
    pub data: Value,
}

impl Envelope {
    pub fn new(kind: &str, data: impl Serialize) -> Self {
        Self {
            kind: kind.to_string(),
            id: new_id(),
            reply_to: None,
            ts: Utc::now(),
            data: serde_json::to_value(data).unwrap_or(Value::Null),
        }
    }

    /// A message answering the envelope with id `to`.
    pub fn reply(kind: &str, to: &str, data: impl Serialize) -> Self {
        Self {
            reply_to: Some(to.to_string()),
            ..Self::new(kind, data)
        }
    }

    /// Parse `data` as `T`.
    pub fn parse<T: serde::de::DeserializeOwned>(&self) -> Result<T, ErrorObj> {
        serde_json::from_value(self.data.clone()).map_err(|e| {
            ErrorObj::new(
                ErrorCode::InvalidArgument,
                format!("invalid {} data: {e}", self.kind),
            )
        })
    }
}

/// Random 128-bit hex id from /dev/urandom (time-based fallback).
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    if !ok {
        let n = Utc::now().timestamp_nanos_opt().unwrap_or_default() as u128;
        b = (n ^ ((std::process::id() as u128) << 64)).to_le_bytes();
    }
    let mut out = String::with_capacity(32);
    for x in b {
        use std::fmt::Write;
        let _ = write!(out, "{x:02x}");
    }
    out
}

/// Random value in `0..n` (for backoff jitter).
pub fn random_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let id = new_id();
    u64::from_str_radix(&id[..16], 16).unwrap_or_default() % n
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    #[serde(default)]
    pub mac: Option<Mac>,
    /// `a.b.c.d/len` strings.
    #[serde(default)]
    pub ipv4: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub sampling: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_unavailable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nflog_group: Option<u16>,
    pub conntrack: bool,
    pub rule_hits: bool,
    #[serde(default)]
    pub procs_report: bool,
    #[serde(default)]
    pub ssh_audit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_audit_unavailable: Option<String>,
    #[serde(default)]
    pub access_events: bool,
    #[serde(default)]
    pub samples_events: bool,
    #[serde(default)]
    pub sessions_report: bool,
    #[serde(default)]
    pub egress_events: bool,
    #[serde(default)]
    pub egress_summary: bool,
    #[serde(default)]
    pub sampling_health: bool,
    #[serde(default)]
    pub upgrade: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_unavailable: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u32,
    pub agent_version: String,
    /// Build target: `amd64` or `arm64` (empty on other targets).
    pub arch: String,
    pub hostname: String,
    /// MAC of the interface holding `client_ip`; the server's client key.
    pub mac: String,
    pub client_ip: String,
    pub interfaces: Vec<Interface>,
    /// Detected + configured default-gateway MACs (lowercase, colon-separated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_macs: Vec<String>,
    /// Detected Docker bridge subnets as `a.b.c.d/len` strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub docker_nets: Vec<String>,
    pub machine_id: String,
    pub boot_id: String,
    pub kernel: String,
    pub revision: u64,
    pub last_seq: u64,
    /// Highest SSH event seq in the local log (0 if none).
    pub ssh_last_seq: u64,
    pub capabilities: Capabilities,
    pub protected_ports: Vec<u16>,
    /// Every remote `cmd` this client accepts (protocol.md 3.1).
    #[serde(default)]
    pub commands: Vec<String>,
}

fn default_stats_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    pub protocol: u32,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub acked_seq: u64,
    #[serde(default = "default_stats_interval")]
    pub stats_interval_secs: u64,
    /// Host metrics push interval. `0` means do not send `metrics_report`.
    /// Only 0, 300 and 3600 are meaningful; anything else is ignored.
    #[serde(default)]
    pub metrics_interval_secs: u64,
    #[serde(default)]
    pub snapshot_required: bool,
    #[serde(default)]
    pub ssh_acked_seq: u64,
}

/// `pending`: the MAC waits for administrator approval (protocol.md 3.3).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pending {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub message: String,
}

/// Max rows in one `procs_report` (protocol.md 7.4).
pub const MAX_PROCS: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcsReport {
    pub procs: Vec<crate::proto::ProcRow>,
    pub truncated: bool,
}

/// One SSH login result (protocol.md 7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEvent {
    pub seq: u64,
    pub at: DateTime<Utc>,
    /// `success` or `failure`.
    pub result: String,
    pub user: String,
    pub src_ip: String,
    pub src_port: u16,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub sshd_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshEvents {
    pub dropped: u64,
    pub events: Vec<SshEvent>,
}

/// Kind of an access event (protocol.md 7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    BlacklistDrop,
    WhitelistMiss,
    WhitelistAccept,
}

/// Sampled accesses of one (port, kind, ip, mac) within a stats interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvent {
    pub port: u16,
    pub kind: AccessKind,
    pub ip: std::net::Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    /// Number of sampled packets, not an estimated total.
    pub samples: u64,
    /// Kernel `limit` rate of the rule that produced this key (packets/s
    /// per rule, not a process-wide global rate).
    pub sample_rate: u32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvents {
    pub dropped: u64,
    pub events: Vec<AccessEvent>,
}

/// Max events in one `access_events` message.
pub const MAX_ACCESS_EVENTS: usize = 1000;

/// One monitor-sample delta within a stats interval (protocol.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleEvent {
    pub port: u16,
    pub ip: std::net::Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    pub count: u64,
    pub blacklisted: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplesEvents {
    pub dropped: u64,
    pub events: Vec<SampleEvent>,
}

/// Max events in one `samples_events` message.
pub const MAX_SAMPLES_EVENTS: usize = 1000;

/// One outbound anomaly alert on the wire: `{seq, kind, dst, dport,
/// count | duration, procs?, ts}`. `procs` is set only for `long_conn`.
pub type EgressEvent = crate::egress::Alert;

/// `egress_events`: alerts with `seq` above the last one sent in this
/// session. `dropped` counts alerts that fell out of the ring buffer
/// before they could be sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressEvents {
    pub dropped: u64,
    pub events: Vec<EgressEvent>,
}

/// Max events in one `egress_events` message.
pub const MAX_EGRESS_EVENTS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAck {
    pub acked_seq: u64,
}

/// A whitelist/blacklist rule on the wire: exactly one of `ip` / `mac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<Net>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySampling {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPort {
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub mac_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub whitelist: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blacklist: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<PolicySampling>,
}

fn default_access_rate() -> u32 {
    5
}

/// Global sampling settings; `max_age` is a humantime string like `7d`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySample {
    pub max_sources_per_port: usize,
    pub max_age: String,
    pub rate: u32,
    /// Packets/s per access-log nftables rule. `0` disables access events.
    /// Omitted in older sync messages → default 5.
    #[serde(default = "default_access_rate")]
    pub access_rate: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub default_mode: Mode,
    #[serde(default)]
    pub gateway_macs: Vec<Mac>,
    pub sample: PolicySample,
    #[serde(default)]
    pub ports: Vec<PolicyPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sync {
    pub revision: u64,
    pub policy: Policy,
    #[serde(default)]
    pub keep_established: bool,
}

/// `{code, message}` error object used inside results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorObj {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorObj {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResult {
    pub ok: bool,
    pub revision: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObj>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdData {
    pub cmd: String,
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub args: Value,
}

/// `cmd upgrade` args (protocol.md 8.6). Remote-only: there is no pgctl
/// `Request` variant because an upgrade is not a policy operation.
/// Unknown fields are ignored so the server can add new ones.
#[derive(Debug, Clone, Deserialize)]
pub struct UpgradeArgs {
    pub upgrade_id: String,
    pub version: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub force: bool,
}

impl UpgradeArgs {
    /// Check fields. `server_host` is the host of `server.url`; the download
    /// must use it. Both `https://` and `http://` are accepted.
    pub fn validate(&self, max_size: u64, server_host: &str) -> Result<(), String> {
        if self.upgrade_id.trim().is_empty() {
            return Err("upgrade_id must not be empty".into());
        }
        if self.version.trim().is_empty() {
            return Err("version must not be empty".into());
        }
        let lower = self.url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err("url must use http:// or https://".into());
        }
        let host = super::http::host_of(&self.url).map_err(|e| format!("url: {e:#}"))?;
        if host != server_host {
            return Err(format!(
                "url host {host} does not match server host {server_host}"
            ));
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("sha256 must be 64 hex characters".into());
        }
        if self.size == 0 || self.size > max_size {
            return Err(format!("size must be between 1 and {max_size}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleSort {
    #[default]
    Count,
    LastSeen,
}

pub const SAMPLES_MAX_LIMIT: usize = 5000;

fn default_limit() -> usize {
    1000
}

/// Paging arguments of the remote `samples` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplesArgs {
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub sort: SampleSort,
}

impl Default for SamplesArgs {
    fn default() -> Self {
        Self {
            limit: default_limit(),
            offset: 0,
            sort: SampleSort::Count,
        }
    }
}

/// Commands the server may send. `whoami` and `reload` are local only.
const REMOTE_CMDS: &[&str] = &[
    "list",
    "stats",
    "samples",
    "config_get",
    "set_mode",
    "set_mac_only",
    "list_add",
    "list_rm",
    "list_ls",
    "sample_enable",
    "sample_disable",
    "sample_clear",
    "sample_rate",
    "procs",
    "egress",
    "proc_find",
    "metrics",
];

/// Remote commands this client accepts, as listed in `hello.commands`:
/// [`REMOTE_CMDS`] plus `upgrade` (handled outside [`decode_cmd`]).
pub fn supported_commands() -> Vec<String> {
    REMOTE_CMDS
        .iter()
        .chain(["metrics_interval", "upgrade"].iter())
        .map(|s| s.to_string())
        .collect()
}

/// `metrics_interval` args. Only 0, 300 and 3600 are accepted.
pub fn metrics_interval(args: &Value) -> Result<u64, ErrorObj> {
    let bad = || ErrorObj::new(ErrorCode::InvalidArgument, "secs must be 0, 300, or 3600");
    let Some(secs) = args.get("secs").and_then(Value::as_u64) else {
        return Err(bad());
    };
    if matches!(secs, 0 | 300 | 3600) {
        Ok(secs)
    } else {
        Err(bad())
    }
}

/// Commands with `force` / `keep_established` flags that default to false.
const FLAG_CMDS: &[(&str, &[&str])] = &[
    ("set_mode", &["force", "keep_established"]),
    ("list_add", &["force", "keep_established"]),
    ("list_rm", &["keep_established"]),
];

/// Convert a remote `cmd` into a [`Request`] by deserializing
/// `{"cmd": cmd, ...args}`, so argument names match pgctl exactly.
/// Missing `force` / `keep_established` flags default to false.
/// `samples` also returns its paging arguments.
pub fn decode_cmd(c: &CmdData) -> Result<(Request, Option<SamplesArgs>), ErrorObj> {
    if !REMOTE_CMDS.contains(&c.cmd.as_str()) {
        return Err(ErrorObj::new(
            ErrorCode::UnknownCommand,
            format!("unknown command {:?}", c.cmd),
        ));
    }
    let bad = |m: String| ErrorObj::new(ErrorCode::InvalidArgument, m);
    let mut obj = match &c.args {
        Value::Null => serde_json::Map::new(),
        Value::Object(m) => m.clone(),
        _ => return Err(bad(format!("{}: args must be an object", c.cmd))),
    };
    let mut paging = None;
    if c.cmd == "samples" {
        let mut a = SamplesArgs::default();
        if let Some(v) = obj.remove("limit") {
            a.limit = serde_json::from_value(v).map_err(|e| bad(format!("limit: {e}")))?;
        }
        if let Some(v) = obj.remove("offset") {
            a.offset = serde_json::from_value(v).map_err(|e| bad(format!("offset: {e}")))?;
        }
        if let Some(v) = obj.remove("sort") {
            a.sort = serde_json::from_value(v).map_err(|e| bad(format!("sort: {e}")))?;
        }
        if a.limit > SAMPLES_MAX_LIMIT {
            return Err(bad(format!("limit cannot exceed {SAMPLES_MAX_LIMIT}")));
        }
        paging = Some(a);
    }
    if let Some((_, flags)) = FLAG_CMDS.iter().find(|(n, _)| *n == c.cmd) {
        for f in *flags {
            obj.entry(f.to_string()).or_insert(Value::Bool(false));
        }
    }
    obj.insert("cmd".into(), Value::String(c.cmd.clone()));
    let req = serde_json::from_value(Value::Object(obj))
        .map_err(|e| bad(format!("invalid {} arguments: {e}", c.cmd)))?;
    Ok((req, paging))
}

/// Result of a remote command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdResult {
    pub ok: bool,
    pub revision: u64,
    #[serde(default)]
    pub messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObj>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

impl CmdResult {
    pub fn from_response(resp: Response, revision: u64) -> Self {
        let error = if !resp.ok {
            let code = if resp.need_force {
                ErrorCode::NeedForce
            } else {
                resp.code.unwrap_or(ErrorCode::InvalidArgument)
            };
            Some(ErrorObj::new(
                code,
                resp.error.unwrap_or_else(|| "command failed".into()),
            ))
        } else {
            None
        };
        let result = resp
            .data
            .map(|d| serde_json::to_value(d).unwrap_or(Value::Null));
        Self {
            ok: resp.ok,
            revision,
            messages: resp.messages,
            error,
            result,
        }
    }
}

/// An op uploaded to the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Op {
    pub seq: u64,
    pub at: DateTime<Utc>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub base_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Request>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
}

/// Ack for uploaded ops.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpAck {
    pub acked_seq: u64,
    pub revision: u64,
    pub results: Vec<OpResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpResult {
    pub seq: u64,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Ports report sent after sync or periodically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortsReport {
    pub revision: u64,
    pub ports: Vec<PortReportRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortReportRow {
    pub port: u16,
    pub tcp: bool,
    pub udp: bool,
    pub open: bool,
    pub mode: Mode,
    pub configured: bool,
    pub protected: bool,
    pub mac_only: bool,
    pub whitelist: usize,
    pub blacklist: usize,
    /// Non-loopback IPv4 bind addresses (`0.0.0.0` = all interfaces).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binds: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<SampleState>,
    /// When the daemon first saw the port listening; absent when closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_since: Option<DateTime<Utc>>,
    /// Latest logged access (accepted or denied) since the daemon started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_access_at: Option<DateTime<Utc>>,
    /// Source IP of the latest logged access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_access_ip: Option<Ipv4Addr>,
}

/// One whitelist rule hit in `stats_report`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleHitRow {
    pub port: u16,
    pub kind: String,
    pub target: crate::proto::Target,
    pub last_hit: DateTime<Utc>,
}

/// Stats report sent periodically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsReport {
    pub boot_id: String,
    pub stats: Vec<StatRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_hits: Vec<RuleHitRow>,
}

/// Inbound session summary for one listening port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPort {
    pub port: u16,
    pub tcp_established: u64,
    pub udp: u64,
    /// Distinct source IPs among counted connections.
    pub sources: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionsReport {
    pub ports: Vec<SessionPort>,
}

/// Per-destination-port row in `egress_summary` (top N by activity).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressDport {
    pub dport: u16,
    pub new_tcp: u64,
    pub new_udp: u64,
    pub established: u64,
}

/// Outbound traffic summary since the previous drain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressSummary {
    pub interval_secs: u64,
    pub new_tcp: u64,
    pub new_udp: u64,
    pub established: u64,
    pub by_dport: Vec<EgressDport>,
}

/// NFLOG / access-log health for one stats interval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamplingHealth {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nflog_group: Option<u16>,
    pub access_rate: u32,
    pub access_events_enabled: bool,
    /// NFLOG socket overruns since the previous report.
    pub overruns: u64,
}

/// An event from the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub event: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Error message from server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMsg {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welcome_pending_defaults() {
        let w: Welcome =
            serde_json::from_value(serde_json::json!({"protocol": 1, "ssh_acked_seq": 7})).unwrap();
        assert_eq!(
            (
                w.ssh_acked_seq,
                w.acked_seq,
                w.stats_interval_secs,
                w.metrics_interval_secs
            ),
            (7, 0, 60, 0)
        );
        let p: Pending =
            serde_json::from_value(serde_json::json!({"client_id": "agt_1", "status": "pending"}))
                .unwrap();
        assert_eq!(p.client_id, "agt_1");
    }

    #[test]
    fn hello_fields() {
        let h = Hello {
            protocol: PROTOCOL,
            agent_version: "x".into(),
            arch: "amd64".into(),
            hostname: "h".into(),
            mac: "00:16:3e:01:02:03".into(),
            client_ip: "10.0.0.5".into(),
            interfaces: vec![],
            gateway_macs: vec!["00:00:5e:00:01:01".into()],
            docker_nets: vec!["172.17.0.0/16".into()],
            machine_id: "m".into(),
            boot_id: "b".into(),
            kernel: "k".into(),
            revision: 1,
            last_seq: 2,
            ssh_last_seq: 3,
            capabilities: Capabilities {
                procs_report: true,
                ssh_audit: false,
                ssh_audit_unavailable: Some("no journald".into()),
                ..Default::default()
            },
            protected_ports: vec![22],
            commands: supported_commands(),
        };
        let v = serde_json::to_value(&h).unwrap();
        assert!(v["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "proc_find"));
        assert_eq!(v["mac"], "00:16:3e:01:02:03");
        assert_eq!(v["arch"], "amd64");
        assert_eq!(v["ssh_last_seq"], 3);
        assert_eq!(v["capabilities"]["procs_report"], true);
        assert_eq!(v["capabilities"]["ssh_audit_unavailable"], "no journald");
        assert!(v.get("token").is_none());
    }

    fn upgrade_args(extra: serde_json::Value) -> serde_json::Value {
        let mut v = serde_json::json!({
            "upgrade_id": "upg_1",
            "version": "0.4.0",
            "arch": "amd64",
            "url": "https://pg.example.com/download/upgrade/t",
            "sha256": "a".repeat(64),
            "size": 10,
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn upgrade_args_ignore_unknown_fields() {
        let a: UpgradeArgs =
            serde_json::from_value(upgrade_args(serde_json::json!({"future": 1}))).unwrap();
        assert_eq!(a.upgrade_id, "upg_1");
        assert!(!a.force);
        assert!(a.validate(100, "pg.example.com").is_ok());
    }

    #[test]
    fn upgrade_args_require_id_and_arch() {
        let mut v = upgrade_args(serde_json::json!({}));
        v.as_object_mut().unwrap().remove("arch");
        assert!(serde_json::from_value::<UpgradeArgs>(v).is_err());
        let a: UpgradeArgs =
            serde_json::from_value(upgrade_args(serde_json::json!({"upgrade_id": " "}))).unwrap();
        assert!(a.validate(100, "pg.example.com").is_err());
    }

    #[test]
    fn upgrade_url_host_must_match_server() {
        let a: UpgradeArgs = serde_json::from_value(upgrade_args(
            serde_json::json!({"url": "https://PG.example.com:8443/x"}),
        ))
        .unwrap();
        assert!(a.validate(100, "pg.example.com").is_ok());
        let e = a.validate(100, "other.example.com").unwrap_err();
        assert!(e.contains("does not match"), "{e}");
        let a: UpgradeArgs = serde_json::from_value(upgrade_args(
            serde_json::json!({"url": "http://pg.example.com/x"}),
        ))
        .unwrap();
        assert!(a.validate(100, "pg.example.com").is_ok());
        let a: UpgradeArgs = serde_json::from_value(upgrade_args(
            serde_json::json!({"url": "ftp://pg.example.com/x"}),
        ))
        .unwrap();
        let e = a.validate(100, "pg.example.com").unwrap_err();
        assert_eq!(e, "url must use http:// or https://");
    }

    #[test]
    fn envelope_roundtrip() {
        let data = serde_json::json!({"foo": "bar"});
        let env = Envelope::new("test", data.clone());
        assert_eq!(env.kind, "test");
        assert_eq!(env.reply_to, None);
        assert_eq!(env.data, data);

        let json = serde_json::to_string(&env).unwrap();
        let parsed: Envelope = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.kind, env.kind);
        assert_eq!(parsed.id, env.id);
        assert_eq!(parsed.data, env.data);
    }

    #[test]
    fn envelope_reply() {
        let env = Envelope::reply("response", "orig-id", serde_json::json!({"ok": true}));
        assert_eq!(env.kind, "response");
        assert_eq!(env.reply_to, Some("orig-id".to_string()));
        assert!(env.id != "orig-id");
    }

    #[test]
    fn decode_cmd_unknown() {
        let cmd = CmdData {
            cmd: "unknown_cmd".to_string(),
            revision: None,
            operator: None,
            args: Value::Null,
        };
        let err = decode_cmd(&cmd).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownCommand);
    }

    #[test]
    fn decode_cmd_local_only() {
        let cmd = CmdData {
            cmd: "whoami".to_string(),
            revision: None,
            operator: None,
            args: Value::Null,
        };
        let err = decode_cmd(&cmd).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownCommand);

        let cmd = CmdData {
            cmd: "reload".to_string(),
            revision: None,
            operator: None,
            args: Value::Null,
        };
        let err = decode_cmd(&cmd).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownCommand);
    }

    #[test]
    fn supported_commands_list() {
        let c = supported_commands();
        for n in REMOTE_CMDS {
            assert!(c.iter().any(|x| x == n), "{n}");
        }
        assert!(c.iter().any(|x| x == "upgrade"));
        assert!(c.iter().any(|x| x == "proc_find"));
        assert!(c.iter().any(|x| x == "metrics"));
        assert!(c.iter().any(|x| x == "metrics_interval"));
        assert!(!c.iter().any(|x| x == "whoami" || x == "reload"));
    }

    #[test]
    fn metrics_interval_values() {
        assert_eq!(
            metrics_interval(&serde_json::json!({"secs": 300})).unwrap(),
            300
        );
        assert_eq!(
            metrics_interval(&serde_json::json!({"secs": 0})).unwrap(),
            0
        );
        assert_eq!(
            metrics_interval(&serde_json::json!({"secs": 60}))
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            metrics_interval(&serde_json::json!({})).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn decode_cmd_metrics() {
        let cmd = CmdData {
            cmd: "metrics".into(),
            revision: None,
            operator: None,
            args: Value::Null,
        };
        let (req, _) = decode_cmd(&cmd).unwrap();
        assert!(matches!(req, Request::Metrics));
        assert!(!req.is_admin());
    }

    #[test]
    fn decode_cmd_proc_find() {
        let cmd = CmdData {
            cmd: "proc_find".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!({"names": ["nginx", "sshd"]}),
        };
        let (req, _) = decode_cmd(&cmd).unwrap();
        match req {
            Request::ProcFind { names } => assert_eq!(names, vec!["nginx", "sshd"]),
            _ => panic!("expected ProcFind"),
        }
        let cmd = CmdData {
            args: Value::Null,
            ..cmd
        };
        assert_eq!(
            decode_cmd(&cmd).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn decode_cmd_flags_defaults() {
        // set_mode without flags should default to false
        let cmd = CmdData {
            cmd: "set_mode".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!({"port": 80, "mode": "allow"}),
        };
        let (req, _) = decode_cmd(&cmd).unwrap();
        match req {
            Request::SetMode {
                port,
                mode,
                force,
                keep_established,
                ..
            } => {
                assert_eq!(port, 80);
                assert_eq!(mode, Mode::Allow);
                assert!(!force);
                assert!(!keep_established);
            }
            _ => panic!("expected SetMode"),
        }
    }

    #[test]
    fn decode_cmd_flags_explicit() {
        let cmd = CmdData {
            cmd: "set_mode".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!({"port": 80, "mode": "allow", "force": true}),
        };
        let (req, _) = decode_cmd(&cmd).unwrap();
        match req {
            Request::SetMode {
                force,
                keep_established,
                ..
            } => {
                assert!(force);
                assert!(!keep_established);
            }
            _ => panic!("expected SetMode"),
        }
    }

    #[test]
    fn decode_cmd_samples_args() {
        let cmd = CmdData {
            cmd: "samples".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!({"port": 80, "limit": 2000, "sort": "last_seen"}),
        };
        let (req, paging) = decode_cmd(&cmd).unwrap();
        let paging = paging.unwrap();
        assert_eq!(paging.limit, 2000);
        assert_eq!(paging.offset, 0);
        assert_eq!(paging.sort, SampleSort::LastSeen);
        match req {
            Request::Samples { port } => {
                assert_eq!(port, Some(80));
            }
            _ => panic!("expected Samples"),
        }
    }

    #[test]
    fn decode_cmd_samples_limit_too_high() {
        let cmd = CmdData {
            cmd: "samples".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!({"port": 80, "limit": 6000}),
        };
        let err = decode_cmd(&cmd).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn decode_cmd_bad_arg() {
        let cmd = CmdData {
            cmd: "set_mode".to_string(),
            revision: None,
            operator: None,
            args: serde_json::json!("not an object"),
        };
        let err = decode_cmd(&cmd).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn cmd_result_from_response_need_force() {
        let resp = Response {
            ok: false,
            error: Some("port is protected".to_string()),
            code: None,
            need_force: true,
            messages: vec![],
            data: None,
        };
        let result = CmdResult::from_response(resp, 10);
        assert!(!result.ok);
        assert_eq!(result.error.as_ref().unwrap().code, ErrorCode::NeedForce);
    }

    #[test]
    fn port_report_row_optional_access_fields() {
        let old = serde_json::json!({
            "port": 80, "tcp": true, "udp": false, "open": true, "mode": "monitor",
            "configured": false, "protected": false, "mac_only": false,
            "whitelist": 0, "blacklist": 0
        });
        let mut row: PortReportRow = serde_json::from_value(old).unwrap();
        assert!(row.listen_since.is_none() && row.last_access_at.is_none());
        let v = serde_json::to_value(&row).unwrap();
        assert!(v.get("listen_since").is_none(), "absent fields are omitted");
        assert!(v.get("last_access_ip").is_none());

        let t: DateTime<Utc> = "2026-12-09T08:00:00Z".parse().unwrap();
        row.listen_since = Some(t);
        row.last_access_at = Some(t);
        row.last_access_ip = Some(Ipv4Addr::new(203, 0, 113, 7));
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["listen_since"], "2026-12-09T08:00:00Z");
        assert_eq!(v["last_access_at"], "2026-12-09T08:00:00Z");
        assert_eq!(v["last_access_ip"], "203.0.113.7");
    }
}

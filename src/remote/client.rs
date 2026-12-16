//! WebSocket session with the management server (protocol.md v1):
//! hello / pending / welcome, op replay, sync, cmd, reports, SSH login
//! events, and reconnect with exponential backoff. The server identifies
//! the client by the MAC of the interface used for the connection.

use super::msg::{
    self, decode_cmd, Capabilities, CmdData, CmdResult, Envelope, ErrorMsg, ErrorObj, Event, Hello,
    Interface, Op, OpAck, Pending, PortReportRow, PortsReport, ProcsReport, SampleSort,
    SamplesArgs, SshAck, SshEvents, StatsReport, SyncResult, Welcome,
};
use super::policy::{apply_sync, policy_of};
use super::ssh::SshAudit;
use super::store::Store;
use crate::backend::Backend;
use crate::metrics::Sampler;
use crate::ops::{Caller, Core, Sys};
use crate::proto::{code_of, Data, ErrorCode, Level, Request};
use crate::types::ServerConfig;
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep_until, timeout, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Shared<T> = Arc<Mutex<T>>;

const MAX_MESSAGE: usize = 1 << 20;
const PING_EVERY: Duration = Duration::from_secs(20);
const READ_DEADLINE: Duration = Duration::from_secs(60);
const PORTS_EVERY: Duration = Duration::from_secs(300);
const PROCS_EVERY: Duration = Duration::from_secs(300);
/// New SSH events are merged for this long before sending.
const SSH_DELAY: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(30);
/// A synced session held this long resets the backoff counter.
const STABLE_AFTER: Duration = Duration::from_secs(60);
const CAP: u64 = 60;
const CAP_LONG: u64 = 300;

pub type SshState = std::result::Result<Arc<SshAudit>, String>;

/// Messages from the daemon to the client task.
#[derive(Debug)]
pub enum ToClient {
    /// A local op already appended to the store; sent if connected.
    Op(Box<Op>),
    /// Listening set or local policy changed: send a `ports_report`.
    PortsChanged,
    /// An `event` to report; dropped while disconnected.
    Event(Event),
    /// Send `event shutdown`, close with 1000 and stop.
    Shutdown(String, oneshot::Sender<()>),
}

pub struct Handle {
    pub tx: mpsc::UnboundedSender<ToClient>,
    pub task: tokio::task::JoinHandle<()>,
}

impl Handle {
    /// Ask the session to say goodbye and stop; gives up after 3 s.
    pub async fn shutdown(self, reason: &str) {
        let (done, wait) = oneshot::channel();
        if self
            .tx
            .send(ToClient::Shutdown(reason.to_string(), done))
            .is_ok()
        {
            let _ = timeout(Duration::from_secs(3), wait).await;
        }
        self.task.abort();
    }
}

/// Start the client task. It reconnects forever until shut down.
/// `ssh` is the SSH audit collector, or why it is unavailable.
pub fn spawn<B, S>(
    core: Shared<Core<B, S>>,
    store: Shared<Store>,
    server: ServerConfig,
    ssh: SshState,
    upgrade: Arc<super::upgrade::Upgrade>,
) -> Handle
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run(core, store, server, ssh, upgrade, rx));
    Handle { tx, task }
}

/// Run `f` on the blocking pool (Core and Store use std mutexes and do
/// file / netlink I/O).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("remote client task panicked")
}

/// One metrics snapshot that cannot fail the caller.
///
/// A panic, a busy sampler, or a wait past [`crate::metrics::COLLECT_TIMEOUT`]
/// becomes `None`. The blocking task is detached on timeout, so a stuck
/// filesystem read does not keep this future (or the session loop) alive.
async fn collect_metrics(sampler: Shared<Sampler>) -> Option<crate::metrics::Report> {
    match timeout(
        crate::metrics::COLLECT_TIMEOUT,
        tokio::task::spawn_blocking(move || crate::metrics::collect_isolated(&sampler)),
    )
    .await
    {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => {
            tracing::error!("metrics collection task panicked: {e}");
            None
        }
        Err(_) => {
            tracing::warn!("metrics collection timed out; policy and other reports continue");
            None
        }
    }
}

/// Exponential backoff with jitter (protocol.md 4.1): uniform in
/// `[delay/2, delay]`, `delay = min(cap, 2^attempt)` seconds.
pub fn backoff(attempt: u32, cap_secs: u64) -> Duration {
    let delay_ms = 1000u64
        .saturating_mul(1u64 << attempt.min(20))
        .min(cap_secs * 1000);
    let half = delay_ms / 2;
    Duration::from_millis(half + msg::random_below(delay_ms - half + 1))
}

/// TLS connector: `None` lets tokio-tungstenite use the bundled webpki roots.
fn connector(server: &ServerConfig) -> Result<Option<Connector>> {
    if !server.insecure || server.url.to_ascii_lowercase().starts_with("ws://") {
        return Ok(None);
    }
    Ok(Some(Connector::Rustls(super::http::tls_config(true)?)))
}

/// Why a connection attempt or session ended.
#[derive(Debug, Default)]
struct End {
    /// When the session became synced, if it did.
    synced_at: Option<Instant>,
    /// Use the 300 s backoff cap (4008, 4011, unsupported_protocol).
    long_cap: bool,
    /// Server asked us to wait at least this long.
    retry_after: Option<u64>,
    /// Daemon shutdown: do not reconnect.
    stop: bool,
}

async fn connect(server: &ServerConfig) -> Result<Ws> {
    let req = server
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| anyhow!("invalid server url: {e}"))?;
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let conn = connector(server)?;
    match timeout(
        CONNECT_TIMEOUT,
        connect_async_tls_with_config(req, Some(cfg), true, conn),
    )
    .await
    {
        Err(_) => Err(anyhow!("connect timed out")),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(WsError::Http(resp))) => Err(anyhow!(
            "server refused upgrade: HTTP {}",
            resp.status().as_u16()
        )),
        Ok(Err(e)) => Err(anyhow!("connect failed: {e}")),
    }
}

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::from(code),
        reason: reason.into(),
    }))
}

fn text(env: &Envelope) -> Message {
    Message::text(serde_json::to_string(env).unwrap_or_default())
}

fn read_trim(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn boot_id() -> String {
    read_trim("/proc/sys/kernel/random/boot_id")
}

pub(crate) fn interfaces() -> Vec<Interface> {
    crate::procfs::interfaces()
        .into_iter()
        .map(|i| Interface {
            name: i.name,
            mac: i.mac,
            ipv4: i.ipv4,
        })
        .collect()
}

/// Detected + configured gateway MACs and Docker bridge nets (string form).
pub(crate) fn topology_of<B: Backend, S: Sys>(c: &Core<B, S>) -> (Vec<String>, Vec<String>) {
    let mut gw = c.sys.gateway_macs();
    gw.extend(c.state.config.gateway_macs.iter().copied());
    gw.sort();
    gw.dedup();
    let gateway_macs = gw.iter().map(|m| m.to_string()).collect();
    let docker_nets = c.sys.docker_nets().iter().map(|n| n.to_string()).collect();
    (gateway_macs, docker_nets)
}

fn local_ip(ws: &Ws) -> String {
    let addr = match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.local_addr(),
        MaybeTlsStream::Rustls(s) => s.get_ref().0.local_addr(),
        _ => return String::new(),
    };
    addr.map(|a| a.ip().to_string()).unwrap_or_default()
}

/// Log a close frame and record which ones need the long backoff cap.
fn on_close(frame: Option<&CloseFrame>, end: &mut End) {
    let Some(f) = frame else {
        tracing::info!("server closed the connection");
        return;
    };
    let code = u16::from(f.code);
    match code {
        4004 => tracing::warn!("server closed the session: approval revoked or client deleted (4004); approval is needed again"),
        4008 => tracing::error!("server does not support protocol {} (4008), upgrade portguard", msg::PROTOCOL),
        4011 => tracing::error!("this machine was rejected by the server administrator (4011)"),
        4003 => tracing::info!("session replaced by a newer connection from this machine (4003)"),
        _ => tracing::info!("server closed the connection: {code} {}", f.reason),
    }
    if matches!(code, 4008 | 4011) {
        end.long_cap = true;
    }
}

/// One connected session.
struct Sess<B: Backend, S: Sys> {
    ws: Ws,
    core: Shared<Core<B, S>>,
    store: Shared<Store>,
    /// Highest op seq sent in this session; channel duplicates are skipped.
    sent_upto: u64,
    stats_every: Duration,
    /// `0` disables `metrics_report`. Otherwise 300 or 3600 seconds.
    metrics_every: Duration,
    /// When the next `metrics_report` is due. `None` while the interval is 0.
    metrics_due: Option<Instant>,
    /// Shared with pgctl so a query and the timer use one previous sample.
    metrics: Shared<Sampler>,
    end: End,
    ssh: SshState,
    /// Highest SSH event seq sent in this session.
    ssh_sent: u64,
    /// A batch waits for `ssh_ack`; the next one goes out after it.
    ssh_inflight: bool,
    /// Highest egress alert seq sent; kept across reconnects by `run`.
    egress_sent: u64,
    /// Send pending SSH events at this time (merges bursts).
    ssh_due: Option<Instant>,
    /// (port, proto, pid, start_time) set of the last `procs_report`.
    procs_last: Option<Vec<ProcKey>>,
    /// (port, last_access_at) pairs of the last `ports_report`.
    access_last: AccessKey,
    upgrade: Arc<super::upgrade::Upgrade>,
    /// Where upgrade downloads may come from.
    download: super::http::Source,
}

/// Per-port last access (time, source) of a report, for change detection.
type AccessKey = Vec<(
    u16,
    Option<(chrono::DateTime<chrono::Utc>, std::net::Ipv4Addr)>,
)>;

/// Identity of one process row in `procs_report` change detection.
type ProcKey = (u16, String, u32, chrono::DateTime<chrono::Utc>);

fn access_key(rep: &PortsReport) -> AccessKey {
    rep.ports
        .iter()
        .map(|r| (r.port, r.last_access_at.zip(r.last_access_ip)))
        .collect()
}

/// MAC of the interface holding `ip`, lowercase with colons.
fn mac_for(ip: &str, ifaces: &[Interface]) -> Option<String> {
    ifaces
        .iter()
        .find(|i| i.ipv4.iter().any(|a| a.split('/').next() == Some(ip)))
        .and_then(|i| i.mac.map(|m| m.to_string()))
}

/// For connections through an interface without a MAC (lo, tun,
/// wireguard): the first other interface by name that has a non-zero MAC.
fn fallback_mac(ifaces: &[Interface]) -> Option<String> {
    let mut v: Vec<&Interface> = ifaces.iter().filter(|i| i.name != "lo").collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v.into_iter()
        .filter_map(|i| i.mac.map(|m| m.to_string()))
        .find(|m| m != "00:00:00:00:00:00")
}

impl<B, S> Sess<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    async fn send(&mut self, env: &Envelope) -> Result<()> {
        tracing::debug!(kind = %env.kind, id = %env.id, "send");
        self.ws.send(text(env)).await?;
        Ok(())
    }

    /// Send a reply the server is waiting on and flush so it leaves the
    /// socket buffer immediately (cmd_result / sync_result).
    async fn send_reply(&mut self, env: &Envelope) -> Result<()> {
        self.send(env).await?;
        self.ws.flush().await?;
        Ok(())
    }

    async fn hello(&mut self) -> Result<()> {
        let client_ip = local_ip(&self.ws);
        let (core, store) = (self.core.clone(), self.store.clone());
        let ssh = self.ssh.clone();
        let (up_ok, up_why) = self.upgrade.capability();
        let hello = blocking(move || {
            let c = core.lock().unwrap();
            let s = store.lock().unwrap();
            let interfaces = interfaces();
            let mac = mac_for(&client_ip, &interfaces)
                .or_else(|| {
                    let m = fallback_mac(&interfaces)?;
                    tracing::warn!(
                        "interface for {client_ip} has no MAC address; identifying as {m}"
                    );
                    Some(m)
                })
                .unwrap_or_default();
            let ssh_last_seq = ssh.as_ref().map_or(0, |a| a.log.lock().unwrap().last_seq());
            let sampling_ok = c.sampling_error.is_none() && c.state.nflog_group.is_some();
            let access_ok = sampling_ok && c.state.config.sample.access_rate > 0;
            let egress_ok = c.egress_error.is_none() && c.state.config.egress.enabled;
            let (gateway_macs, docker_nets) = topology_of(&c);
            Hello {
                mac,
                ssh_last_seq,
                protocol: msg::PROTOCOL,
                agent_version: env!("PORTGUARD_VERSION").to_string(),
                arch: super::upgrade::ARCH.unwrap_or("").to_string(),
                hostname: read_trim("/proc/sys/kernel/hostname"),
                client_ip,
                interfaces,
                gateway_macs,
                docker_nets,
                machine_id: read_trim("/etc/machine-id"),
                boot_id: boot_id(),
                kernel: read_trim("/proc/sys/kernel/osrelease"),
                revision: s.state.revision,
                last_seq: s.state.last_seq,
                capabilities: Capabilities {
                    sampling: sampling_ok,
                    sampling_unavailable: c.sampling_error.clone(),
                    nflog_group: c.state.nflog_group,
                    conntrack: true,
                    rule_hits: access_ok,
                    procs_report: true,
                    ssh_audit: ssh.is_ok(),
                    ssh_audit_unavailable: ssh.as_ref().err().cloned(),
                    access_events: access_ok,
                    samples_events: sampling_ok,
                    sessions_report: true,
                    egress_events: egress_ok,
                    egress_summary: egress_ok,
                    sampling_health: true,
                    upgrade: up_ok,
                    upgrade_unavailable: up_why,
                },
                protected_ports: c.state.config.protected_ports.to_vec(),
                commands: msg::supported_commands(),
            }
        })
        .await;
        if hello.mac.is_empty() {
            return Err(anyhow!(
                "no MAC address found for local address {:?}",
                hello.client_ip
            ));
        }
        tracing::info!(mac = %hello.mac, client_ip = %hello.client_ip, revision = hello.revision, last_seq = hello.last_seq, "connected, sending hello");
        self.send(&Envelope::new("hello", hello)).await
    }
}

/// Result of reading one frame.
enum Read {
    Env(Envelope),
    /// Control frame or ignorable data; the read deadline still resets.
    Other,
    Closed,
}

impl<B, S> Sess<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    /// Read and classify one frame. Bad JSON is logged and skipped;
    /// a binary frame closes the connection with 1003.
    async fn read(&mut self) -> Result<Read> {
        let m = match self.ws.next().await {
            None => return Ok(Read::Closed),
            Some(Err(e)) => return Err(anyhow!("read: {e}")),
            Some(Ok(m)) => m,
        };
        match m {
            Message::Text(t) => match serde_json::from_str::<Envelope>(t.as_str()) {
                Ok(env) => {
                    tracing::debug!(kind = %env.kind, id = %env.id, "recv");
                    Ok(Read::Env(env))
                }
                Err(e) => {
                    tracing::warn!("ignoring malformed message from server: {e}");
                    Ok(Read::Other)
                }
            },
            Message::Binary(_) => {
                let _ = self
                    .ws
                    .send(close_frame(1003, "binary frames are not supported"))
                    .await;
                Err(anyhow!("server sent a binary frame, closed with 1003"))
            }
            Message::Close(f) => {
                on_close(f.as_ref(), &mut self.end);
                Ok(Read::Closed)
            }
            _ => Ok(Read::Other),
        }
    }

    fn on_error(&mut self, env: &Envelope) {
        match env.parse::<ErrorMsg>() {
            Ok(e) => {
                tracing::warn!("server error {}: {}", e.code, e.message);
                if e.retry_after_secs.is_some() {
                    self.end.retry_after = e.retry_after_secs;
                }
                if e.code == "unsupported_protocol" {
                    self.end.long_cap = true;
                }
            }
            Err(e) => tracing::warn!("server error message: {}", e.message),
        }
    }

    /// Wait for `welcome`. After `pending` the connection stays open with
    /// heartbeats only until an administrator approves it. Returns
    /// `Ok(None)` if the daemon shut down meanwhile.
    async fn wait_welcome(
        &mut self,
        rx: &mut mpsc::UnboundedReceiver<ToClient>,
    ) -> Result<Option<Envelope>> {
        let mut welcome_by = Some(Instant::now() + WELCOME_TIMEOUT);
        let mut deadline = Instant::now() + READ_DEADLINE;
        let mut ping = tokio::time::interval_at(Instant::now() + PING_EVERY, PING_EVERY);
        loop {
            let until = welcome_by.map_or(deadline, |w| w.min(deadline));
            tokio::select! {
                r = self.read() => {
                    deadline = Instant::now() + READ_DEADLINE;
                    match r? {
                        Read::Closed => return Err(anyhow!("connection closed before welcome")),
                        Read::Other => {}
                        Read::Env(e) if e.kind == "welcome" => return Ok(Some(e)),
                        Read::Env(e) if e.kind == "pending" => {
                            let p = e.parse::<Pending>().unwrap_or_default();
                            tracing::warn!(client_id = %p.client_id, "waiting for administrator approval on the server");
                            welcome_by = None;
                        }
                        Read::Env(e) if e.kind == "error" => {
                            self.on_error(&e);
                            // not_approved is informational; rejected is followed by 4011.
                            if welcome_by.is_some() {
                                return Err(anyhow!("server sent error instead of welcome"));
                            }
                        }
                        Read::Env(e) => tracing::warn!("ignoring {} before welcome", e.kind),
                    }
                }
                _ = sleep_until(until) => {
                    if welcome_by.is_some_and(|w| Instant::now() >= w) {
                        return Err(anyhow!("no welcome from server within {}s", WELCOME_TIMEOUT.as_secs()));
                    }
                    let _ = self.ws.send(close_frame(4009, "heartbeat timeout")).await;
                    return Err(anyhow!("no data from server for {}s", READ_DEADLINE.as_secs()));
                }
                _ = ping.tick() => self.ws.send(Message::Ping(Vec::new().into())).await?,
                m = rx.recv() => match m {
                    // Ops stay in the store and are replayed after welcome.
                    Some(ToClient::Op(_)) | Some(ToClient::PortsChanged) | Some(ToClient::Event(_)) => {}
                    Some(ToClient::Shutdown(_, done)) => {
                        self.end.stop = true;
                        let _ = self.ws.send(close_frame(1000, "shutdown")).await;
                        let _ = done.send(());
                        return Ok(None);
                    }
                    None => {
                        self.end.stop = true;
                        let _ = self.ws.send(close_frame(1000, "shutdown")).await;
                        return Ok(None);
                    }
                },
            }
        }
    }

    /// Record what the server already has, append a snapshot when asked,
    /// then replay pending ops and SSH events.
    async fn welcome(&mut self, env: Envelope) -> Result<()> {
        let w: Welcome = env.parse().map_err(|e| anyhow!("{}", e.message))?;
        let skew = (chrono::Utc::now() - env.ts).num_seconds();
        if skew.abs() > 30 {
            tracing::warn!(
                "clock differs from the server by {skew}s; rule expiry times may be off"
            );
        }
        if w.stats_interval_secs > 0 {
            self.stats_every = Duration::from_secs(w.stats_interval_secs.max(5));
        }
        self.metrics_every = match w.metrics_interval_secs {
            0 => Duration::ZERO,
            300 | 3600 => Duration::from_secs(w.metrics_interval_secs),
            other => {
                tracing::warn!("ignoring metrics_interval_secs {other}; expected 0, 300, or 3600");
                Duration::ZERO
            }
        };
        self.metrics_due = if self.metrics_every.is_zero() {
            None
        } else {
            Some(Instant::now() + self.metrics_every)
        };
        tracing::info!(client_id = %w.client_id, acked_seq = w.acked_seq, ssh_acked_seq = w.ssh_acked_seq, snapshot = w.snapshot_required, "welcome");
        let (access, samples) = {
            let c = self.core.lock().unwrap();
            (c.access.clone(), c.samples.clone())
        };
        blocking(move || {
            access.lock().unwrap().set_live(true);
            samples.lock().unwrap().set_live(true);
        })
        .await;
        self.ssh_sent = w.ssh_acked_seq;
        if let Ok(a) = self.ssh.clone() {
            let acked = w.ssh_acked_seq;
            blocking(move || a.log.lock().unwrap().ack(acked)).await?;
            self.ssh_due = Some(Instant::now());
        }
        let (core, store) = (self.core.clone(), self.store.clone());
        let ops = blocking(move || -> Result<Vec<Op>> {
            let c = core.lock().unwrap();
            let mut s = store.lock().unwrap();
            if w.acked_seq > s.state.acked_seq {
                let rev = s.state.revision;
                s.ack(w.acked_seq, rev)?;
            }
            if w.snapshot_required {
                s.snapshot(policy_of(&c.state.config, &c.state.sampling), false)?;
            }
            Ok(s.pending().cloned().collect())
        })
        .await?;
        if let Some(ev) = self.upgrade.rolled_back_event() {
            self.send(&Envelope::new("event", ev)).await?;
            self.upgrade.ack_rolled_back();
        }
        if let Some(ev) = self.upgrade.succeeded_event() {
            self.send(&Envelope::new("event", ev)).await?;
            self.upgrade.ack_succeeded();
        }
        self.upgrade_events().await?;
        for op in ops {
            self.send_op(op).await?;
        }
        Ok(())
    }

    /// Send queued upgrade events; unsent ones go back for the next session.
    async fn upgrade_events(&mut self) -> Result<()> {
        let mut evs = self.upgrade.drain().into_iter();
        while let Some(ev) = evs.next() {
            if let Err(e) = self.send(&Envelope::new("event", ev.clone())).await {
                let mut rest = vec![ev];
                rest.extend(evs);
                self.upgrade.requeue(rest);
                return Err(e);
            }
        }
        Ok(())
    }

    async fn send_op(&mut self, op: Op) -> Result<()> {
        if op.seq <= self.sent_upto {
            return Ok(());
        }
        self.sent_upto = op.seq;
        self.send(&Envelope::new("op", op)).await
    }
}

/// Sort and page `samples` rows; returns the total before paging.
fn page_samples(rows: &mut Vec<crate::proto::SampleRow>, a: SamplesArgs) -> usize {
    match a.sort {
        SampleSort::Count => rows.sort_by_key(|x| std::cmp::Reverse(x.source.count)),
        SampleSort::LastSeen => rows.sort_by_key(|x| std::cmp::Reverse(x.source.last_seen)),
    }
    let total = rows.len();
    let end = a.offset.saturating_add(a.limit).min(total);
    let start = a.offset.min(total);
    *rows = rows.drain(start..end).collect();
    total
}

impl<B, S> Sess<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    /// `sync`: replace the whole policy, then report ports and stats.
    /// Returns whether this sync applied successfully (`ok: true`).
    async fn handle_sync(&mut self, env: &Envelope) -> Result<bool> {
        let res = match env.parse::<msg::Sync>() {
            Err(e) => {
                let store = self.store.clone();
                let revision = blocking(move || {
                    let mut s = store.lock().unwrap();
                    let old = s.state.revision;
                    if let Err(err) = s.set_revision(old, false) {
                        tracing::error!("saving remote state: {err:#}");
                    }
                    old
                })
                .await;
                SyncResult {
                    ok: false,
                    revision,
                    warnings: vec![],
                    messages: vec![],
                    error: Some(e),
                }
            }
            Ok(sync) => {
                let (core, store) = (self.core.clone(), self.store.clone());
                blocking(move || {
                    let mut c = core.lock().unwrap();
                    let mut s = store.lock().unwrap();
                    let rev = sync.revision;
                    match apply_sync(&mut c, sync.policy, sync.keep_established) {
                        Ok((warnings, messages)) => {
                            if let Err(e) = s.set_revision(rev, true) {
                                tracing::error!("saving remote state: {e:#}");
                            }
                            SyncResult {
                                ok: true,
                                revision: rev,
                                warnings,
                                messages,
                                error: None,
                            }
                        }
                        Err(e) => {
                            let old = s.state.revision;
                            if let Err(e) = s.set_revision(old, false) {
                                tracing::error!("saving remote state: {e:#}");
                            }
                            let err = ErrorObj::new(code_of(&e), format!("{e:#}"));
                            SyncResult {
                                ok: false,
                                revision: old,
                                warnings: vec![],
                                messages: vec![],
                                error: Some(err),
                            }
                        }
                    }
                })
                .await
            }
        };
        let ok = res.ok;
        if ok {
            tracing::info!(
                revision = res.revision,
                warnings = res.warnings.len(),
                "sync applied"
            );
        } else if let Some(e) = &res.error {
            tracing::warn!("sync failed: {}", e.message);
        }
        self.send_reply(&Envelope::reply("sync_result", &env.id, res))
            .await?;
        self.ports_report().await?;
        self.stats_report().await?;
        Ok(ok)
    }

    async fn handle_upgrade(&mut self, env: &Envelope, cmd: CmdData) -> Result<()> {
        let args = match serde_json::from_value::<msg::UpgradeArgs>(cmd.args.clone()) {
            Ok(a) => a,
            Err(e) => {
                let r = CmdResult {
                    ok: false,
                    revision: self.store.lock().unwrap().state.revision,
                    messages: vec![],
                    error: Some(ErrorObj::new(
                        ErrorCode::InvalidArgument,
                        format!("upgrade args: {e}"),
                    )),
                    result: None,
                };
                return self
                    .send_reply(&Envelope::reply("cmd_result", &env.id, r))
                    .await;
            }
        };
        let r = match self.upgrade.begin(args, &self.download) {
            Ok(id) => CmdResult {
                ok: true,
                revision: self.store.lock().unwrap().state.revision,
                messages: vec![],
                error: None,
                result: Some(serde_json::json!({"state": "accepted", "upgrade_id": id})),
            },
            Err(e) => CmdResult {
                ok: false,
                revision: self.store.lock().unwrap().state.revision,
                messages: vec![],
                error: Some(e),
                result: None,
            },
        };
        self.send_reply(&Envelope::reply("cmd_result", &env.id, r))
            .await
    }

    fn revision(&self) -> u64 {
        self.store.lock().unwrap().state.revision
    }

    /// `cmd metrics`: one snapshot. Does not reset the report timer.
    ///
    /// Collection failure replies `unavailable` and leaves the session up.
    /// The wait is bounded so a stuck read cannot block later commands.
    async fn metrics_query(&mut self, env: &Envelope) -> Result<()> {
        let report = collect_metrics(self.metrics.clone()).await;
        let r = match report {
            Some(report) => CmdResult::from_response(
                crate::proto::Response::ok(Some(Data::Metrics(report)), vec![]),
                self.revision(),
            ),
            None => CmdResult {
                ok: false,
                revision: self.revision(),
                messages: vec![],
                error: Some(ErrorObj::new(
                    ErrorCode::Unavailable,
                    "metrics collection failed",
                )),
                result: None,
            },
        };
        self.send_reply(&Envelope::reply("cmd_result", &env.id, r))
            .await
    }

    /// `cmd metrics_interval`: start, change or stop the push timer.
    async fn metrics_interval(&mut self, env: &Envelope, cmd: &CmdData) -> Result<()> {
        let r = match msg::metrics_interval(&cmd.args) {
            Ok(secs) => {
                self.metrics_every = Duration::from_secs(secs);
                self.metrics_due = if secs == 0 {
                    None
                } else {
                    Some(Instant::now() + self.metrics_every)
                };
                tracing::info!(secs, "metrics report interval");
                CmdResult {
                    ok: true,
                    revision: self.revision(),
                    messages: vec![],
                    error: None,
                    result: None,
                }
            }
            Err(e) => CmdResult {
                ok: false,
                revision: self.revision(),
                messages: vec![],
                error: Some(e),
                result: None,
            },
        };
        self.send_reply(&Envelope::reply("cmd_result", &env.id, r))
            .await
    }

    /// `cmd`: run one command as a remote admin. Policy changes apply to the
    /// kernel before `cmd_result` is sent; the reply is flushed immediately,
    /// then `ports_report` / `stats_report` refresh the server view.
    async fn handle_cmd(&mut self, env: &Envelope) -> Result<()> {
        // `upgrade` is remote-only and changes no policy: no revision, no sync needed.
        if let Ok(c) = env.parse::<CmdData>() {
            match c.cmd.as_str() {
                "upgrade" => return self.handle_upgrade(env, c).await,
                "metrics" => return self.metrics_query(env).await,
                "metrics_interval" => return self.metrics_interval(env, &c).await,
                _ => {}
            }
        }
        let (core, store) = (self.core.clone(), self.store.clone());
        let parsed = env
            .parse::<CmdData>()
            .and_then(|c| decode_cmd(&c).map(|(r, p)| (c, r, p)));
        let (res, changed) = blocking(move || -> (CmdResult, bool) {
            let mut c = core.lock().unwrap();
            let mut s = store.lock().unwrap();
            let cur = s.state.revision;
            let fail = |e: ErrorObj| {
                (
                    CmdResult {
                        ok: false,
                        revision: cur,
                        messages: vec![],
                        error: Some(e),
                        result: None,
                    },
                    false,
                )
            };
            let (cmd, req, paging) = match parsed {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            let modifying = req.is_admin();
            let needs_rev = modifying && !matches!(req, Request::SampleClear { .. });
            if needs_rev {
                if !s.state.synced {
                    return fail(ErrorObj::new(
                        ErrorCode::NotSynced,
                        "policy not synced; send sync first",
                    ));
                }
                if cmd.revision != Some(cur + 1) {
                    return fail(ErrorObj::new(
                        ErrorCode::RevisionMismatch,
                        format!("revision must be {} (current {cur})", cur + 1),
                    ));
                }
            }
            let who = Caller {
                uid: 0,
                user: format!("remote:{}", cmd.operator.as_deref().unwrap_or("server")),
                level: Level::Admin,
                remote: true,
            };
            let port = req.policy_port();
            let mut resp = c.handle(&who, req);
            let mut total = None;
            if let (Some(a), Some(Data::Samples { samples })) = (paging, resp.data.as_mut()) {
                total = Some(page_samples(samples, a));
            }
            // After a successful policy change, attach the port snapshot so
            // the server sees the applied state in cmd_result itself.
            if resp.ok && modifying && resp.data.is_none() {
                if let Some(p) = port {
                    match c.port_info(p) {
                        Ok(info) => resp.data = Some(Data::Port(info)),
                        Err(e) => tracing::warn!("port_info({p}) after cmd: {e:#}"),
                    }
                }
            }
            let mut rev = cur;
            if resp.ok && needs_rev {
                rev = cur + 1;
                if let Err(e) = s.set_revision(rev, true) {
                    tracing::error!("saving remote state: {e:#}");
                }
            }
            let ok = resp.ok;
            let mut r = CmdResult::from_response(resp, rev);
            if let (Some(t), Some(serde_json::Value::Object(m))) = (total, r.result.as_mut()) {
                m.insert("total".into(), t.into());
            }
            (r, ok && modifying)
        })
        .await;
        // Reply first and flush: the server treats this as the authoritative
        // outcome; follow-up reports are best-effort state refresh.
        self.send_reply(&Envelope::reply("cmd_result", &env.id, res))
            .await?;
        if changed {
            self.ports_report().await?;
            self.stats_report().await?;
        }
        Ok(())
    }
}

impl<B, S> Sess<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    fn handle_op_ack(&mut self, env: &Envelope) -> impl std::future::Future<Output = Result<()>> {
        let ack = env.parse::<OpAck>();
        let store = self.store.clone();
        async move {
            let ack = ack.map_err(|e| anyhow!("bad op_ack: {}", e.message))?;
            for r in ack.results.iter().filter(|r| !r.accepted) {
                tracing::warn!(
                    "server rejected op {}: {}",
                    r.seq,
                    r.reason.as_deref().unwrap_or("no reason")
                );
            }
            tracing::debug!(acked_seq = ack.acked_seq, revision = ack.revision, "op_ack");
            blocking(move || store.lock().unwrap().ack(ack.acked_seq, ack.revision)).await
        }
    }

    async fn ports_report(&mut self) -> Result<()> {
        let (core, store) = (self.core.clone(), self.store.clone());
        let rep = blocking(move || {
            let c = core.lock().unwrap();
            let revision = store.lock().unwrap().state.revision;
            let ports = c
                .managed()
                .into_iter()
                .filter_map(|port| {
                    let i = c.port_info(port).ok()?;
                    let o = c.open.get(&port);
                    Some(PortReportRow {
                        port,
                        tcp: o.is_some_and(|o| o.tcp),
                        udp: o.is_some_and(|o| o.udp),
                        open: i.open,
                        mode: i.mode,
                        configured: i.configured,
                        protected: i.protected,
                        mac_only: i.mac_only,
                        whitelist: i.whitelist.len(),
                        blacklist: i.blacklist.len(),
                        binds: i.binds,
                        sampling: i.sampling,
                        listen_since: i.listen_since,
                        last_access_at: i.last_access_at,
                        last_access_ip: i.last_access_ip,
                    })
                })
                .collect();
            PortsReport { revision, ports }
        })
        .await;
        self.access_last = access_key(&rep);
        self.send(&Envelope::new("ports_report", rep)).await?;
        self.procs_report(false).await
    }

    /// Send a `ports_report` if any port's last access changed since the
    /// last one, so `last_access_*` do not wait for the 300 s refresh.
    async fn ports_report_if_accessed(&mut self) -> Result<()> {
        let core = self.core.clone();
        let key = blocking(move || {
            let c = core.lock().unwrap();
            let a = c.access.lock().unwrap();
            c.managed()
                .into_iter()
                .map(|p| (p, a.last_access(p)))
                .collect::<AccessKey>()
        })
        .await;
        if key == self.access_last {
            return Ok(());
        }
        self.ports_report().await
    }

    /// `procs_report` (protocol.md 7.4): sent when the (port, proto, pid,
    /// start_time) set changed since the last one, or always when `force`.
    async fn procs_report(&mut self, force: bool) -> Result<()> {
        let core = self.core.clone();
        let (rep, key) = blocking(move || {
            let c = core.lock().unwrap();
            let open: std::collections::BTreeSet<u16> = c.open.keys().copied().collect();
            let mut procs = crate::ops::proc_rows(c.sys.owners(None));
            procs.retain(|r| open.contains(&r.port));
            let key: Vec<ProcKey> = procs
                .iter()
                .map(|r| (r.port, r.proto.clone(), r.pid, r.start_time))
                .collect();
            let truncated = procs.len() > msg::MAX_PROCS;
            procs.truncate(msg::MAX_PROCS);
            (ProcsReport { procs, truncated }, key)
        })
        .await;
        if !force && self.procs_last.as_ref() == Some(&key) {
            return Ok(());
        }
        self.procs_last = Some(key);
        self.send(&Envelope::new("procs_report", rep)).await
    }

    /// Send the next batch of unsent SSH events, one batch in flight.
    async fn ssh_send(&mut self) -> Result<()> {
        self.ssh_due = None;
        let Ok(a) = self.ssh.clone() else {
            return Ok(());
        };
        if self.ssh_inflight {
            return Ok(());
        }
        let after = self.ssh_sent;
        let a2 = a.clone();
        let batch = blocking(move || {
            let l = a.log.lock().unwrap();
            let events = l.batch(after);
            let dropped = if events.is_empty() { 0 } else { l.dropped() };
            SshEvents { dropped, events }
        })
        .await;
        let Some(last) = batch.events.last().map(|e| e.seq) else {
            return Ok(());
        };
        tracing::debug!(count = batch.events.len(), last, "sending ssh_events");
        self.ssh_sent = last;
        self.ssh_inflight = true;
        let dropped = batch.dropped;
        self.send(&Envelope::new("ssh_events", batch)).await?;
        // Clear only after a successful send so a failed send still reports
        // the same dropped count on the next attempt.
        if dropped > 0 {
            blocking(move || a2.log.lock().unwrap().consume_dropped(dropped)).await;
        }
        Ok(())
    }

    async fn handle_ssh_ack(&mut self, env: &Envelope) -> Result<()> {
        let ack = env
            .parse::<SshAck>()
            .map_err(|e| anyhow!("bad ssh_ack: {}", e.message))?;
        self.ssh_inflight = false;
        if let Ok(a) = self.ssh.clone() {
            blocking(move || a.log.lock().unwrap().ack(ack.acked_seq)).await?;
        }
        self.ssh_send().await
    }

    async fn stats_report(&mut self) -> Result<()> {
        let core = self.core.clone();
        let report = blocking(move || {
            let c = core.lock().unwrap();
            let stats = c.stats(None)?;
            let rule_hits = c
                .rule_hits
                .lock()
                .unwrap()
                .take()
                .into_iter()
                .map(|h| msg::RuleHitRow {
                    port: h.port,
                    kind: h.kind.to_string(),
                    target: h.target,
                    last_hit: h.last_hit,
                })
                .collect();
            Ok::<_, anyhow::Error>(StatsReport {
                boot_id: boot_id(),
                stats,
                rule_hits,
            })
        })
        .await;
        match report {
            Ok(rep) => {
                if let Err(e) = self.send(&Envelope::new("stats_report", rep.clone())).await {
                    if !rep.rule_hits.is_empty() {
                        let core = self.core.clone();
                        let put_back: Vec<_> = rep
                            .rule_hits
                            .into_iter()
                            .map(|h| crate::rule_hits::RuleHit {
                                port: h.port,
                                kind: "whitelist",
                                target: h.target,
                                last_hit: h.last_hit,
                            })
                            .collect();
                        blocking(move || {
                            core.lock()
                                .unwrap()
                                .rule_hits
                                .lock()
                                .unwrap()
                                .merge(put_back)
                        })
                        .await;
                    }
                    return Err(e);
                }
                Ok(())
            }
            Err(e) => {
                tracing::warn!("reading counters for stats_report: {e:#}");
                Ok(())
            }
        }
    }

    /// Drain monitor sample deltas and send them in chunks (like access_events).
    async fn samples_events(&mut self) -> Result<()> {
        let samples = self.core.lock().unwrap().samples.clone();
        let samples2 = samples.clone();
        let (mut dropped, events) = blocking(move || samples.lock().unwrap().take()).await;
        if events.is_empty() && dropped == 0 {
            return Ok(());
        }
        tracing::debug!(count = events.len(), dropped, "sending samples_events");
        let mut rest = events;
        while !rest.is_empty() || dropped > 0 {
            let at = rest.len().min(msg::MAX_SAMPLES_EVENTS);
            let chunk: Vec<_> = rest.drain(..at).collect();
            let batch = msg::SamplesEvents {
                dropped: std::mem::take(&mut dropped),
                events: chunk,
            };
            if let Err(e) = self
                .send(&Envelope::new("samples_events", batch.clone()))
                .await
            {
                let put_back = batch.dropped;
                let mut unsent = batch.events;
                unsent.append(&mut rest);
                blocking(move || samples2.lock().unwrap().merge(put_back, unsent)).await;
                return Err(e);
            }
            if rest.is_empty() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Inbound conntrack summary for listening ports.
    async fn sessions_report(&mut self) -> Result<()> {
        let core = self.core.clone();
        // Snapshot under the Core lock, then dump conntrack without holding it.
        let (listening, local) = blocking(move || {
            let c = core.lock().unwrap();
            let listening: std::collections::BTreeSet<u16> = c.open.keys().copied().collect();
            (listening, crate::procfs::local_ipv4())
        })
        .await;
        let conns = match blocking(crate::conntrack::list_with_state).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("sessions_report: conntrack dump failed: {e:#}");
                return Ok(());
            }
        };
        let rep = msg::SessionsReport {
            ports: crate::conntrack::summarize_sessions(&conns, &listening, &local),
        };
        self.send(&Envelope::new("sessions_report", rep)).await
    }

    /// Outbound NEW / established summary since the previous drain.
    async fn egress_summary(&mut self) -> Result<()> {
        let core = self.core.clone();
        let ok = blocking(move || {
            let c = core.lock().unwrap();
            c.egress_error.is_none() && c.state.config.egress.enabled
        })
        .await;
        if !ok {
            return Ok(());
        }
        let egress = self.core.lock().unwrap().egress.clone();
        let summary = blocking(move || {
            let mut d = egress.lock().unwrap();
            d.take_summary(chrono::Utc::now())
        })
        .await;
        self.send(&Envelope::new("egress_summary", summary)).await
    }

    /// NFLOG / access-log health for this stats interval.
    async fn sampling_health(&mut self) -> Result<()> {
        let core = self.core.clone();
        let health = blocking(move || {
            let c = core.lock().unwrap();
            let overruns = c.access.lock().unwrap().take_overruns();
            let access_rate = c.state.config.sample.access_rate;
            let available = c.sampling_error.is_none() && c.state.nflog_group.is_some();
            msg::SamplingHealth {
                available,
                nflog_group: c.state.nflog_group,
                access_rate,
                access_events_enabled: available && access_rate > 0,
                overruns,
            }
        })
        .await;
        self.send(&Envelope::new("sampling_health", health)).await
    }

    /// Drain sampled access events (protocol.md 7.6) and send them in
    /// chunks; `dropped` goes in the first chunk only. On a failed send,
    /// unsent events (and the remaining `dropped`) are merged back.
    async fn access_events(&mut self) -> Result<()> {
        let access = self.core.lock().unwrap().access.clone();
        let access2 = access.clone();
        let (mut dropped, events) = blocking(move || access.lock().unwrap().take()).await;
        if events.is_empty() && dropped == 0 {
            return Ok(());
        }
        tracing::debug!(count = events.len(), dropped, "sending access_events");
        let mut rest = events;
        while !rest.is_empty() || dropped > 0 {
            let at = rest.len().min(msg::MAX_ACCESS_EVENTS);
            let chunk: Vec<_> = rest.drain(..at).collect();
            let batch = msg::AccessEvents {
                dropped: std::mem::take(&mut dropped),
                events: chunk,
            };
            if let Err(e) = self
                .send(&Envelope::new("access_events", batch.clone()))
                .await
            {
                let put_back = batch.dropped;
                let mut unsent = batch.events;
                unsent.append(&mut rest);
                blocking(move || access2.lock().unwrap().merge(put_back, unsent)).await;
                return Err(e);
            }
            if rest.is_empty() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Send egress alerts newer than `egress_sent` (protocol.md 7.7) in
    /// chunks; `dropped` goes in the first chunk only. The cursor moves
    /// only after a chunk is sent, so a failed send retries next time.
    async fn egress_events(&mut self) -> Result<()> {
        let egress = self.core.lock().unwrap().egress.clone();
        let after = self.egress_sent;
        let (mut dropped, mut rest) =
            blocking(move || egress.lock().unwrap().log.since(after)).await;
        if rest.is_empty() && dropped == 0 {
            return Ok(());
        }
        tracing::debug!(count = rest.len(), dropped, "sending egress_events");
        while !rest.is_empty() || dropped > 0 {
            let at = rest.len().min(msg::MAX_EGRESS_EVENTS);
            let chunk: Vec<_> = rest.drain(..at).collect();
            let last = chunk.last().map(|a| a.seq);
            let batch = msg::EgressEvents {
                dropped: std::mem::take(&mut dropped),
                events: chunk,
            };
            self.send(&Envelope::new("egress_events", batch)).await?;
            if let Some(seq) = last {
                self.egress_sent = seq;
            }
        }
        Ok(())
    }

    /// Unknown types: v1 servers send no other requests, so only log.
    fn unknown(&self, env: &Envelope) {
        tracing::warn!("ignoring unknown message type {:?}", env.kind);
    }
}

impl<B, S> Sess<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    /// Main loop after `welcome`. Returns when the connection ends.
    async fn run_loop(&mut self, rx: &mut mpsc::UnboundedReceiver<ToClient>) -> Result<()> {
        let mut ping = tokio::time::interval(PING_EVERY);
        let mut stats =
            tokio::time::interval_at(Instant::now() + self.stats_every, self.stats_every);
        let mut ports = tokio::time::interval_at(Instant::now() + PORTS_EVERY, PORTS_EVERY);
        let mut procs = tokio::time::interval_at(Instant::now() + PROCS_EVERY, PROCS_EVERY);
        let ssh = self.ssh.clone().ok();
        let up = self.upgrade.clone();
        let never = std::future::pending::<()>();
        tokio::pin!(never);
        let mut deadline = Instant::now() + READ_DEADLINE;
        // Finished snapshots arrive here. Collection runs off this loop so a
        // stuck read cannot delay sync, cmd, or the other reports.
        let (metrics_tx, mut metrics_rx) =
            mpsc::unbounded_channel::<Option<crate::metrics::Report>>();
        let mut metrics_inflight = false;
        loop {
            let ssh_due = self.ssh_due;
            let metrics_due = self.metrics_due;
            // Prefer server frames (sync / cmd) over periodic reports so a
            // policy change is applied and answered as soon as it arrives.
            tokio::select! {
                biased;
                r = self.read() => {
                    deadline = Instant::now() + READ_DEADLINE;
                    match r? {
                        Read::Closed => return Ok(()),
                        Read::Other => {}
                        Read::Env(env) => self.dispatch(&env).await?,
                    }
                }
                _ = sleep_until(deadline) => {
                    let _ = self.ws.send(close_frame(4009, "heartbeat timeout")).await;
                    return Err(anyhow!("no data from server for {}s", READ_DEADLINE.as_secs()));
                }
                m = rx.recv() => match m {
                    Some(ToClient::Op(op)) => self.send_op(*op).await?,
                    Some(ToClient::PortsChanged) => self.ports_report().await?,
                    Some(ToClient::Event(ev)) => self.send(&Envelope::new("event", ev)).await?,
                    Some(ToClient::Shutdown(reason, done)) => {
                        self.end.stop = true;
                        let ev = self.upgrade.shutdown_event(&reason);
                        let _ = self.send(&Envelope::new("event", ev)).await;
                        let _ = self.ws.send(close_frame(1000, "shutdown")).await;
                        let _ = self.ws.flush().await;
                        let _ = done.send(());
                        return Ok(());
                    }
                    None => {
                        self.end.stop = true;
                        let _ = self.ws.send(close_frame(1000, "shutdown")).await;
                        return Ok(());
                    }
                },
                _ = ping.tick() => self.ws.send(Message::Ping(Vec::new().into())).await?,
                _ = stats.tick() => {
                    self.stats_report().await?;
                    self.access_events().await?;
                    self.samples_events().await?;
                    self.sessions_report().await?;
                    self.egress_events().await?;
                    self.egress_summary().await?;
                    self.sampling_health().await?;
                    self.ports_report_if_accessed().await?;
                }
                _ = ports.tick() => self.ports_report().await?,
                _ = procs.tick() => self.procs_report(true).await?,
                report = metrics_rx.recv() => {
                    metrics_inflight = false;
                    if self.metrics_every.is_zero() {
                        tracing::debug!("dropping metrics snapshot; reporting is disabled");
                    } else if let Some(Some(report)) = report {
                        tracing::debug!("sending metrics_report");
                        self.send(&Envelope::new("metrics_report", &report)).await?;
                    }
                }
                _ = sleep_until(metrics_due.unwrap_or(deadline)), if metrics_due.is_some() => {
                    self.metrics_due = if self.metrics_every.is_zero() {
                        None
                    } else {
                        Some(Instant::now() + self.metrics_every)
                    };
                    if metrics_inflight {
                        tracing::warn!("metrics collection still running, skipping this interval");
                    } else {
                        metrics_inflight = true;
                        let sampler = self.metrics.clone();
                        let tx = metrics_tx.clone();
                        tokio::spawn(async move {
                            let report = collect_metrics(sampler).await;
                            let _ = tx.send(report);
                        });
                    }
                }
                _ = async { match &ssh { Some(a) => a.notify.notified().await, None => (&mut never).await } } => {
                    self.ssh_due.get_or_insert(Instant::now() + SSH_DELAY);
                }
                _ = sleep_until(ssh_due.unwrap_or(deadline)), if ssh_due.is_some() => self.ssh_send().await?,
                _ = up.notify.notified() => self.upgrade_events().await?,
            }
        }
    }

    async fn dispatch(&mut self, env: &Envelope) -> Result<()> {
        match env.kind.as_str() {
            "sync" => {
                // Confirm an upgrade only after a successful sync_result, never
                // on a parse/apply failure that left a stale synced flag.
                let ok = self.handle_sync(env).await?;
                if ok && self.end.synced_at.is_none() {
                    self.end.synced_at = Some(Instant::now());
                    if self.upgrade.confirm() {
                        if let Some(ev) = self.upgrade.succeeded_event() {
                            self.send(&Envelope::new("event", ev)).await?;
                            self.upgrade.ack_succeeded();
                        }
                    }
                }
                Ok(())
            }
            "cmd" => self.handle_cmd(env).await,
            "op_ack" => self.handle_op_ack(env).await,
            "ssh_ack" => self.handle_ssh_ack(env).await,
            "error" => {
                self.on_error(env);
                Ok(())
            }
            "welcome" => Ok(()),
            _ => {
                self.unknown(env);
                Ok(())
            }
        }
    }
}

/// Reconnect loop. Never gives up; ends only on shutdown.
async fn run<B, S>(
    core: Shared<Core<B, S>>,
    store: Shared<Store>,
    server: ServerConfig,
    ssh: SshState,
    upgrade: Arc<super::upgrade::Upgrade>,
    mut rx: mpsc::UnboundedReceiver<ToClient>,
) where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    let download = super::http::Source::new(&server);
    let mut attempt: u32 = 0;
    let mut egress_sent: u64 = 0;
    loop {
        let mut end = End::default();
        match connect(&server).await {
            Err(e) => tracing::warn!("connecting to {}: {e:#}", server.url),
            Ok(ws) => {
                let metrics = core.lock().unwrap().metrics.clone();
                let mut s = Sess {
                    ws,
                    core: core.clone(),
                    store: store.clone(),
                    sent_upto: 0,
                    stats_every: Duration::from_secs(60),
                    metrics_every: Duration::ZERO,
                    metrics_due: None,
                    metrics,
                    end,
                    ssh: ssh.clone(),
                    ssh_sent: 0,
                    ssh_inflight: false,
                    egress_sent,
                    ssh_due: None,
                    procs_last: None,
                    access_last: Vec::new(),
                    upgrade: upgrade.clone(),
                    download: download.clone(),
                };
                let r = async {
                    s.hello().await?;
                    match s.wait_welcome(&mut rx).await? {
                        None => Ok(()),
                        Some(env) => {
                            s.welcome(env).await?;
                            s.run_loop(&mut rx).await
                        }
                    }
                }
                .await;
                egress_sent = s.egress_sent;
                {
                    let (access, samples) = {
                        let c = s.core.lock().unwrap();
                        (c.access.clone(), c.samples.clone())
                    };
                    access.lock().unwrap().set_live(false);
                    samples.lock().unwrap().set_live(false);
                }
                if let Err(e) = r {
                    tracing::warn!("remote session ended: {e:#}");
                } else if !s.end.stop {
                    tracing::info!("remote session closed");
                }
                end = std::mem::take(&mut s.end);
                if end.stop {
                    return;
                }
                if end.synced_at.is_some_and(|t| t.elapsed() >= STABLE_AFTER) {
                    attempt = 0;
                }
            }
        }
        let cap = if end.long_cap { CAP_LONG } else { CAP };
        let mut wait = backoff(attempt, cap);
        if let Some(r) = end.retry_after {
            wait = wait.max(Duration::from_secs(r));
        }
        attempt = attempt.saturating_add(1);
        tracing::info!("reconnecting in {:.1}s", wait.as_secs_f64());
        let until = Instant::now() + wait;
        loop {
            tokio::select! {
                _ = sleep_until(until) => break,
                m = rx.recv() => match m {
                    // Ops are already in the store and get replayed on connect.
                    Some(ToClient::Op(_)) | Some(ToClient::PortsChanged) | Some(ToClient::Event(_)) => {}
                    Some(ToClient::Shutdown(_, done)) => {
                        let _ = done.send(());
                        return;
                    }
                    None => return,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_for_local_ip() {
        let ifaces = vec![
            Interface {
                name: "lo".into(),
                mac: None,
                ipv4: vec!["127.0.0.1/8".into()],
            },
            Interface {
                name: "eth0".into(),
                mac: Some("00:16:3E:01:02:03".parse().unwrap()),
                ipv4: vec!["10.0.1.178/24".into()],
            },
        ];
        assert_eq!(
            mac_for("10.0.1.178", &ifaces).as_deref(),
            Some("00:16:3e:01:02:03")
        );
        assert_eq!(mac_for("127.0.0.1", &ifaces), None);
        assert_eq!(mac_for("10.0.1.17", &ifaces), None);
        assert_eq!(fallback_mac(&ifaces).as_deref(), Some("00:16:3e:01:02:03"));
        assert_eq!(fallback_mac(&ifaces[..1]), None);
    }

    #[test]
    fn close_codes_long_cap() {
        for (code, long) in [
            (4011, true),
            (4008, true),
            (4004, false),
            (4003, false),
            (4010, false),
        ] {
            let mut end = End::default();
            on_close(
                Some(&CloseFrame {
                    code: CloseCode::from(code),
                    reason: "".into(),
                }),
                &mut end,
            );
            assert_eq!(end.long_cap, long, "{code}");
        }
    }

    #[test]
    fn backoff_bounds() {
        for _ in 0..200 {
            let d = backoff(0, CAP);
            assert!(
                d >= Duration::from_millis(500) && d <= Duration::from_secs(1),
                "{d:?}"
            );
            let d = backoff(3, CAP);
            assert!(
                d >= Duration::from_secs(4) && d <= Duration::from_secs(8),
                "{d:?}"
            );
            let d = backoff(40, CAP);
            assert!(
                d >= Duration::from_secs(30) && d <= Duration::from_secs(60),
                "{d:?}"
            );
            let d = backoff(40, CAP_LONG);
            assert!(
                d >= Duration::from_secs(150) && d <= Duration::from_secs(300),
                "{d:?}"
            );
        }
    }
}

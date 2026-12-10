//! WebSocket session with the management server (protocol.md v1):
//! hello / welcome, op replay, sync, cmd, reports, and reconnect with
//! exponential backoff. The token is only ever put in the Upgrade
//! request header; it is never logged.

use super::msg::{
    self, decode_cmd, Capabilities, CmdData, CmdResult, Envelope, ErrorMsg, ErrorObj, Event,
    Hello, Interface, Op, OpAck, PortReportRow, PortsReport, SampleSort, SamplesArgs,
    StatsReport, SyncResult, Welcome,
};
use super::policy::{apply_sync, policy_of};
use super::store::Store;
use crate::backend::Backend;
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
use tokio_tungstenite::tungstenite::http::{header::AUTHORIZATION, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Shared<T> = Arc<Mutex<T>>;

const MAX_MESSAGE: usize = 1 << 20;
const PING_EVERY: Duration = Duration::from_secs(20);
const READ_DEADLINE: Duration = Duration::from_secs(60);
const PORTS_EVERY: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(30);
/// A synced session held this long resets the backoff counter.
const STABLE_AFTER: Duration = Duration::from_secs(60);
const CAP: u64 = 60;
const CAP_LONG: u64 = 300;

/// Messages from the daemon to the client task.
#[derive(Debug)]
pub enum ToClient {
    /// A local op already appended to the store; sent if connected.
    Op(Op),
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
        if self.tx.send(ToClient::Shutdown(reason.to_string(), done)).is_ok() {
            let _ = timeout(Duration::from_secs(3), wait).await;
        }
        self.task.abort();
    }
}

/// Start the client task. It reconnects forever until shut down.
pub fn spawn<B, S>(core: Shared<Core<B, S>>, store: Shared<Store>, server: ServerConfig) -> Handle
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run(core, store, server, rx));
    Handle { tx, task }
}

/// Run `f` on the blocking pool (Core and Store use std mutexes and do
/// file / netlink I/O).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("remote client task panicked")
}

/// Exponential backoff with jitter (protocol.md 4.1): uniform in
/// `[delay/2, delay]`, `delay = min(cap, 2^attempt)` seconds.
pub fn backoff(attempt: u32, cap_secs: u64) -> Duration {
    let delay_ms = 1000u64.saturating_mul(1u64 << attempt.min(20)).min(cap_secs * 1000);
    let half = delay_ms / 2;
    Duration::from_millis(half + msg::random_below(delay_ms - half + 1))
}

/// Certificate verifier for `server.insecure: true`: accepts any
/// certificate but still checks handshake signatures.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// TLS connector: `None` lets tokio-tungstenite use the bundled webpki roots.
fn connector(server: &ServerConfig) -> Result<Option<Connector>> {
    if !server.insecure || server.url.to_ascii_lowercase().starts_with("ws://") {
        return Ok(None);
    }
    // ring is the only provider built in; same one tokio-tungstenite uses.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    Ok(Some(Connector::Rustls(Arc::new(cfg))))
}

/// Why a connection attempt or session ended.
#[derive(Debug, Default)]
struct End {
    /// When the session became synced, if it did.
    synced_at: Option<Instant>,
    /// Use the 300 s backoff cap (401/403, 4004, 4008, 4010).
    long_cap: bool,
    /// Server asked us to wait at least this long.
    retry_after: Option<u64>,
    /// Daemon shutdown: do not reconnect.
    stop: bool,
}

async fn connect(server: &ServerConfig) -> Result<Ws, (anyhow::Error, bool)> {
    let mut req = server.url.as_str().into_client_request().map_err(|e| (anyhow!("invalid server url: {e}"), false))?;
    let auth = HeaderValue::from_str(&format!("Bearer {}", server.token))
        .map_err(|_| (anyhow!("server.token contains invalid header characters"), false))?;
    req.headers_mut().insert(AUTHORIZATION, auth);
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let conn = connector(server).map_err(|e| (e, false))?;
    match timeout(CONNECT_TIMEOUT, connect_async_tls_with_config(req, Some(cfg), true, conn)).await {
        Err(_) => Err((anyhow!("connect timed out"), false)),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(WsError::Http(resp))) => {
            let st = resp.status().as_u16();
            let long = st == 401 || st == 403;
            let why = if long { " (token rejected)" } else { "" };
            Err((anyhow!("server refused upgrade: HTTP {st}{why}"), long))
        }
        // Display of tungstenite errors does not include request headers.
        Ok(Err(e)) => Err((anyhow!("connect failed: {e}"), false)),
    }
}

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame { code: CloseCode::from(code), reason: reason.into() }))
}

fn text(env: &Envelope) -> Message {
    Message::text(serde_json::to_string(env).unwrap_or_default())
}

fn read_trim(path: &str) -> String {
    std::fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

fn boot_id() -> String {
    read_trim("/proc/sys/kernel/random/boot_id")
}

pub(crate) fn interfaces() -> Vec<Interface> {
    crate::procfs::interfaces()
        .into_iter()
        .map(|i| Interface { name: i.name, mac: i.mac, ipv4: i.ipv4 })
        .collect()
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
        4004 => tracing::warn!("server closed the session: token revoked (4004)"),
        4008 => tracing::error!("server does not support protocol {} (4008), upgrade portguard", msg::PROTOCOL),
        4010 => tracing::error!("client_ip already used by another machine (4010), check for an IP conflict"),
        4003 => tracing::info!("session replaced by a newer connection from this machine (4003)"),
        _ => tracing::info!("server closed the connection: {code} {}", f.reason),
    }
    if matches!(code, 4004 | 4008 | 4010) {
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
    end: End,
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

    async fn hello(&mut self) -> Result<()> {
        let client_ip = local_ip(&self.ws);
        let (core, store) = (self.core.clone(), self.store.clone());
        let hello = blocking(move || {
            let c = core.lock().unwrap();
            let s = store.lock().unwrap();
            Hello {
                protocol: msg::PROTOCOL,
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                hostname: read_trim("/proc/sys/kernel/hostname"),
                client_ip,
                interfaces: interfaces(),
                machine_id: read_trim("/etc/machine-id"),
                boot_id: boot_id(),
                kernel: read_trim("/proc/sys/kernel/osrelease"),
                revision: s.state.revision,
                last_seq: s.state.last_seq,
                capabilities: Capabilities {
                    sampling: c.sampling_error.is_none() && c.state.nflog_group.is_some(),
                    sampling_unavailable: c.sampling_error.clone(),
                    nflog_group: c.state.nflog_group,
                    conntrack: true,
                    rule_hits: false,
                },
                protected_ports: c.state.config.protected_ports.to_vec(),
            }
        })
        .await;
        tracing::info!(client_ip = %hello.client_ip, revision = hello.revision, last_seq = hello.last_seq, "connected, sending hello");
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
                let _ = self.ws.send(close_frame(1003, "binary frames are not supported")).await;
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

    /// Wait for `welcome`, record what the server already has, append a
    /// snapshot when asked, then replay pending ops.
    async fn welcome(&mut self) -> Result<()> {
        let deadline = Instant::now() + WELCOME_TIMEOUT;
        let env = loop {
            match timeout(deadline - Instant::now(), self.read()).await {
                Err(_) => return Err(anyhow!("no welcome from server within {}s", WELCOME_TIMEOUT.as_secs())),
                Ok(r) => match r? {
                    Read::Closed => return Err(anyhow!("connection closed before welcome")),
                    Read::Other => continue,
                    Read::Env(e) if e.kind == "welcome" => break e,
                    Read::Env(e) if e.kind == "error" => {
                        self.on_error(&e);
                        return Err(anyhow!("server sent error instead of welcome"));
                    }
                    Read::Env(e) => tracing::warn!("ignoring {} before welcome", e.kind),
                },
            }
        };
        let w: Welcome = env.parse().map_err(|e| anyhow!("{}", e.message))?;
        let skew = (chrono::Utc::now() - env.ts).num_seconds();
        if skew.abs() > 30 {
            tracing::warn!("clock differs from the server by {skew}s; rule expiry times may be off");
        }
        if w.stats_interval_secs > 0 {
            self.stats_every = Duration::from_secs(w.stats_interval_secs.max(5));
        }
        tracing::info!(client_id = %w.client_id, acked_seq = w.acked_seq, snapshot = w.snapshot_required, "welcome");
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
        for op in ops {
            self.send_op(op).await?;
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
    async fn handle_sync(&mut self, env: &Envelope) -> Result<()> {
        let res = match env.parse::<msg::Sync>() {
            Err(e) => SyncResult { ok: false, revision: 0, warnings: vec![], messages: vec![], error: Some(e) },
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
                            SyncResult { ok: true, revision: rev, warnings, messages, error: None }
                        }
                        Err(e) => {
                            let old = s.state.revision;
                            if let Err(e) = s.set_revision(old, false) {
                                tracing::error!("saving remote state: {e:#}");
                            }
                            let err = ErrorObj::new(code_of(&e), format!("{e:#}"));
                            SyncResult { ok: false, revision: old, warnings: vec![], messages: vec![], error: Some(err) }
                        }
                    }
                })
                .await
            }
        };
        if res.ok {
            tracing::info!(revision = res.revision, warnings = res.warnings.len(), "sync applied");
        } else if let Some(e) = &res.error {
            tracing::warn!("sync failed: {}", e.message);
        }
        self.send(&Envelope::reply("sync_result", &env.id, res)).await?;
        self.ports_report().await?;
        self.stats_report().await
    }

    /// `cmd`: run one command as a remote admin.
    async fn handle_cmd(&mut self, env: &Envelope) -> Result<()> {
        let (core, store) = (self.core.clone(), self.store.clone());
        let parsed = env.parse::<CmdData>().and_then(|c| decode_cmd(&c).map(|(r, p)| (c, r, p)));
        let (res, changed) = blocking(move || -> (CmdResult, bool) {
            let mut c = core.lock().unwrap();
            let mut s = store.lock().unwrap();
            let cur = s.state.revision;
            let fail = |e: ErrorObj| (CmdResult { ok: false, revision: cur, messages: vec![], error: Some(e), result: None }, false);
            let (cmd, req, paging) = match parsed {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            let modifying = req.is_admin();
            let needs_rev = modifying && !matches!(req, Request::SampleClear { .. });
            if needs_rev {
                if !s.state.synced {
                    return fail(ErrorObj::new(ErrorCode::NotSynced, "policy not synced; send sync first"));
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
            let mut resp = c.handle(&who, req);
            let mut total = None;
            if let (Some(a), Some(Data::Samples { samples })) = (paging, resp.data.as_mut()) {
                total = Some(page_samples(samples, a));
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
        self.send(&Envelope::reply("cmd_result", &env.id, res)).await?;
        if changed {
            self.ports_report().await?;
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
                tracing::warn!("server rejected op {}: {}", r.seq, r.reason.as_deref().unwrap_or("no reason"));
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
                    let o = c.open.get(&port).copied();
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
                        sampling: i.sampling,
                    })
                })
                .collect();
            PortsReport { revision, ports }
        })
        .await;
        self.send(&Envelope::new("ports_report", rep)).await
    }

    async fn stats_report(&mut self) -> Result<()> {
        let core = self.core.clone();
        let stats = blocking(move || core.lock().unwrap().stats(None)).await;
        match stats {
            Ok(stats) => self.send(&Envelope::new("stats_report", StatsReport { boot_id: boot_id(), stats })).await,
            Err(e) => {
                tracing::warn!("reading counters for stats_report: {e:#}");
                Ok(())
            }
        }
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
        let mut stats = tokio::time::interval_at(Instant::now() + self.stats_every, self.stats_every);
        let mut ports = tokio::time::interval_at(Instant::now() + PORTS_EVERY, PORTS_EVERY);
        let mut deadline = Instant::now() + READ_DEADLINE;
        loop {
            tokio::select! {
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
                _ = ping.tick() => self.ws.send(Message::Ping(Vec::new().into())).await?,
                _ = stats.tick() => self.stats_report().await?,
                _ = ports.tick() => self.ports_report().await?,
                m = rx.recv() => match m {
                    Some(ToClient::Op(op)) => self.send_op(op).await?,
                    Some(ToClient::PortsChanged) => self.ports_report().await?,
                    Some(ToClient::Event(ev)) => self.send(&Envelope::new("event", ev)).await?,
                    Some(ToClient::Shutdown(reason, done)) => {
                        self.end.stop = true;
                        let ev = shutdown_event(&reason);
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
            }
        }
    }

    async fn dispatch(&mut self, env: &Envelope) -> Result<()> {
        match env.kind.as_str() {
            "sync" => {
                self.handle_sync(env).await?;
                if self.store.lock().unwrap().state.synced && self.end.synced_at.is_none() {
                    self.end.synced_at = Some(Instant::now());
                }
                Ok(())
            }
            "cmd" => self.handle_cmd(env).await,
            "op_ack" => self.handle_op_ack(env).await,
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

fn shutdown_event(reason: &str) -> Event {
    let mut extra = serde_json::Map::new();
    extra.insert("reason".into(), reason.into());
    Event { event: "shutdown".into(), extra }
}

/// Reconnect loop. Never gives up; ends only on shutdown.
async fn run<B, S>(core: Shared<Core<B, S>>, store: Shared<Store>, server: ServerConfig, mut rx: mpsc::UnboundedReceiver<ToClient>)
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    let mut attempt: u32 = 0;
    loop {
        let mut end = End::default();
        match connect(&server).await {
            Err((e, long)) => {
                tracing::warn!("connecting to {}: {e:#}", server.url);
                end.long_cap = long;
            }
            Ok(ws) => {
                let mut s = Sess { ws, core: core.clone(), store: store.clone(), sent_upto: 0, stats_every: Duration::from_secs(60), end };
                let r = match s.hello().await {
                    Ok(()) => match s.welcome().await {
                        Ok(()) => s.run_loop(&mut rx).await,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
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
    fn backoff_bounds() {
        for _ in 0..200 {
            let d = backoff(0, CAP);
            assert!(d >= Duration::from_millis(500) && d <= Duration::from_secs(1), "{d:?}");
            let d = backoff(3, CAP);
            assert!(d >= Duration::from_secs(4) && d <= Duration::from_secs(8), "{d:?}");
            let d = backoff(40, CAP);
            assert!(d >= Duration::from_secs(30) && d <= Duration::from_secs(60), "{d:?}");
            let d = backoff(40, CAP_LONG);
            assert!(d >= Duration::from_secs(150) && d <= Duration::from_secs(300), "{d:?}");
        }
    }
}

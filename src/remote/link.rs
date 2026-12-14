//! Daemon side of the remote client: records local pgctl / reload ops in
//! the store, reports port, interface and sampling changes, and starts,
//! restarts or stops the session when `server` is added, changed or removed.
//! Lock order: Core, then the link, then the Store.

use super::client::{self, Handle, ToClient};
use super::msg::{Event, Interface, Op};
use super::policy::policy_of;
use super::store::Store;
use crate::backend::Backend;
use crate::ops::{Core, Sys};
use crate::proto::{Request, Response};
use crate::types::ServerConfig;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;

type Shared<T> = Arc<Mutex<T>>;

/// Where local ops go while a server is configured.
pub struct Link {
    pub store: Shared<Store>,
    pub tx: UnboundedSender<ToClient>,
}

/// Shared with pgctl handlers; `None` when no server is configured.
pub type SharedLink = Shared<Option<Link>>;

/// Append `op` to the store and hand it to the session.
fn push<B: Backend, S: Sys>(l: &Link, c: &Core<B, S>, op: Op) {
    let r = l
        .store
        .lock()
        .unwrap()
        .append(op, || policy_of(&c.state.config, &c.state.sampling));
    match r {
        Ok(op) => {
            let _ = l.tx.send(ToClient::Op(Box::new(op)));
            let _ = l.tx.send(ToClient::PortsChanged);
        }
        Err(e) => tracing::error!("record local op: {e:#}"),
    }
}

fn new_op(source: &str, user: Option<String>) -> Op {
    Op {
        seq: 0,
        at: chrono::Utc::now(),
        source: source.into(),
        user,
        base_revision: 0,
        request: None,
        expires_at: None,
        policy: None,
    }
}

/// Record a pgctl request that `c` just handled. Only successful policy
/// changes are recorded; `sample_clear` changes no policy. Call with the
/// Core lock held, right after `Core::handle`.
pub fn record<B: Backend, S: Sys>(
    link: &SharedLink,
    c: &Core<B, S>,
    user: &str,
    req: &Request,
    resp: &Response,
) {
    if !resp.ok || !req.is_admin() || matches!(req, Request::SampleClear { .. }) {
        return;
    }
    let g = link.lock().unwrap();
    let Some(l) = g.as_ref() else { return };
    let op = if matches!(req, Request::Reload) {
        let mut op = new_op("reload", Some(user.into()));
        op.policy = Some(policy_of(&c.state.config, &c.state.sampling));
        op
    } else {
        let mut op = new_op("pgctl", Some(user.into()));
        if let Request::ListAdd {
            ttl_secs: Some(t), ..
        } = req
        {
            let ttl = chrono::Duration::seconds(i64::try_from(*t).unwrap_or(i64::MAX / 1000));
            op.expires_at = op.at.checked_add_signed(ttl);
        }
        op.request = Some(req.clone());
        op
    };
    push(l, c, op);
}

/// Record a config file reload (SIGHUP). Call with the Core lock held.
pub fn record_reload<B: Backend, S: Sys>(link: &SharedLink, c: &Core<B, S>) {
    let g = link.lock().unwrap();
    if let Some(l) = g.as_ref() {
        let mut op = new_op("reload", None);
        op.policy = Some(policy_of(&c.state.config, &c.state.sampling));
        push(l, c, op);
    }
}

fn event(name: &str, key: &str, value: serde_json::Value) -> Event {
    let mut extra = serde_json::Map::new();
    extra.insert(key.into(), value);
    Event {
        event: name.into(),
        extra,
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("remote link task panicked")
}

/// Owned by the daemon main loop.
pub struct Remote<B: Backend, S: Sys> {
    core: Shared<Core<B, S>>,
    /// State directory for remote.json / oplog.jsonl.
    dir: PathBuf,
    pub link: SharedLink,
    server: Option<ServerConfig>,
    handle: Option<Handle>,
    open: Vec<u16>,
    last_failed: Option<String>,
    sampling_error: Option<String>,
    /// Interfaces last reported, and as seen on the previous tick.
    ifaces: Vec<Interface>,
    seen_ifaces: Vec<Interface>,
    /// Gateway MACs + Docker nets last reported / last seen (debounced).
    topology: (Vec<String>, Vec<String>),
    seen_topology: (Vec<String>, Vec<String>),
    /// SSH audit collector, started with the first session and kept for
    /// the daemon's lifetime.
    ssh: Option<client::SshState>,
    /// Upgrade state shared with every session.
    upgrade: Arc<super::upgrade::Upgrade>,
}

impl<B, S> Remote<B, S>
where
    B: Backend + Send + 'static,
    S: Sys + Send + 'static,
{
    pub fn new(core: Shared<Core<B, S>>, dir: PathBuf) -> Self {
        let (open, sampling_error, topology) = {
            let c = core.lock().unwrap();
            let open = c.open.keys().copied().collect();
            let topology = client::topology_of(&c);
            (open, c.sampling_error.clone(), topology)
        };
        let ifaces = client::interfaces();
        Self {
            core,
            dir,
            link: Arc::default(),
            server: None,
            handle: None,
            open,
            last_failed: None,
            sampling_error,
            seen_ifaces: ifaces.clone(),
            ifaces,
            seen_topology: topology.clone(),
            topology,
            ssh: None,
            upgrade: Arc::new(super::upgrade::Upgrade::disabled(
                "not enabled by the daemon",
            )),
        }
    }

    /// Use `up` for upgrade commands instead of the disabled default.
    pub fn with_upgrade(mut self, up: Arc<super::upgrade::Upgrade>) -> Self {
        self.upgrade = up;
        self
    }

    /// Start, restart or stop the session to match `config.server`.
    pub async fn sync_server(&mut self) {
        let core = self.core.clone();
        let want = blocking(move || core.lock().unwrap().state.config.server.clone()).await;
        if want == self.server {
            return;
        }
        if self.handle.is_some() {
            self.stop("server configuration changed").await;
        }
        self.server = want.clone();
        let Some(server) = want else {
            tracing::info!("remote management disabled");
            return;
        };
        let dir = self.dir.clone();
        let store = match blocking(move || Store::open(dir)).await {
            Ok(s) => Arc::new(Mutex::new(s)),
            Err(e) => {
                tracing::error!("remote management disabled: {e:#}");
                return;
            }
        };
        tracing::info!("remote management via {}", server.url);
        let ssh = match &self.ssh {
            Some(s) => s.clone(),
            None => {
                let dir = self.dir.clone();
                let s = blocking(move || super::ssh::start(&dir)).await;
                if let Err(e) = &s {
                    tracing::warn!("ssh login audit unavailable: {e}");
                }
                self.ssh = Some(s.clone());
                s
            }
        };
        let h = client::spawn(
            self.core.clone(),
            store.clone(),
            server,
            ssh,
            self.upgrade.clone(),
        );
        *self.link.lock().unwrap() = Some(Link {
            store,
            tx: h.tx.clone(),
        });
        self.handle = Some(h);
    }

    /// Say goodbye to the server and stop the session, if any.
    pub async fn stop(&mut self, reason: &str) {
        *self.link.lock().unwrap() = None;
        if let Some(h) = self.handle.take() {
            h.shutdown(reason).await;
        }
    }

    /// Run after each `Core::tick` with its result: follow `server` config
    /// changes and report port, apply, sampling, interface and topology changes.
    pub async fn after_tick(&mut self, failed: Option<String>) {
        self.sync_server().await;
        let core = self.core.clone();
        let (open, serr, group, topology) = blocking(move || {
            let c = core.lock().unwrap();
            let open: Vec<u16> = c.open.keys().copied().collect();
            let topology = client::topology_of(&c);
            (
                open,
                c.sampling_error.clone(),
                c.state.nflog_group,
                topology,
            )
        })
        .await;
        let ifaces = blocking(client::interfaces).await;
        let tx = self.handle.as_ref().map(|h| h.tx.clone());
        let send = |m: ToClient| {
            if let Some(tx) = &tx {
                let _ = tx.send(m);
            }
        };
        // A failing apply repeats every tick; report each distinct error once.
        if failed != self.last_failed {
            if let Some(e) = &failed {
                send(ToClient::Event(event(
                    "apply_failed",
                    "error",
                    e.clone().into(),
                )));
            }
            self.last_failed = failed;
        }
        if open != self.open {
            self.open = open;
            send(ToClient::PortsChanged);
        }
        if serr != self.sampling_error {
            send(ToClient::Event(match &serr {
                Some(r) => event("sampling_unavailable", "reason", r.clone().into()),
                None => event("sampling_available", "nflog_group", group.into()),
            }));
            self.sampling_error = serr;
        }
        // Merge changes within 2 s: report a new set once it held for a tick.
        if ifaces != self.seen_ifaces {
            self.seen_ifaces = ifaces;
        } else if ifaces != self.ifaces {
            let v = serde_json::to_value(&ifaces).unwrap_or_default();
            send(ToClient::Event(event(
                "interfaces_changed",
                "interfaces",
                v,
            )));
            self.ifaces = ifaces;
        }
        if topology != self.seen_topology {
            self.seen_topology = topology;
        } else if topology != self.topology {
            let mut extra = serde_json::Map::new();
            extra.insert(
                "gateway_macs".into(),
                serde_json::to_value(&topology.0).unwrap_or_default(),
            );
            extra.insert(
                "docker_nets".into(),
                serde_json::to_value(&topology.1).unwrap_or_default(),
            );
            send(ToClient::Event(Event {
                event: "topology_changed".into(),
                extra,
            }));
            self.topology = topology;
        }
    }
}

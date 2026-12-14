//! Remote client against an in-process mock WebSocket server:
//! hello -> pending -> welcome -> op replay -> cmd before sync -> sync -> cmd checks
//! -> local op upload -> op_ack -> shutdown.

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use portguard::backend::{ChainCounters, MemoryBackend};
use portguard::conntrack::Conn;
use portguard::ops::{Caller, Core, Sys};
use portguard::procfs::{PortOwner, Protos};
use portguard::proto::{Level, Request};
use portguard::remote::link::{self, Remote};
use portguard::remote::msg::Op;
use portguard::remote::store::Store;
use portguard::samples::Samples;
use portguard::state::State;
use portguard::types::{Mac, Mode, Net};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as HsReq, Response as HsResp,
};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

struct FakeSys;

impl Sys for FakeSys {
    fn listening(&self) -> BTreeMap<u16, Protos> {
        BTreeMap::from([(
            80,
            Protos {
                tcp: true,
                udp: false,
                binds: vec![],
            },
        )])
    }
    fn conns(&self) -> Result<Vec<Conn>> {
        Ok(vec![])
    }
    fn kill(&self, _: &Conn) -> Result<()> {
        Ok(())
    }
    fn arp(&self) -> Vec<(Ipv4Addr, Mac)> {
        vec![]
    }
    fn gateway_macs(&self) -> Vec<Mac> {
        vec![]
    }
    fn counters(&self) -> Result<BTreeMap<u16, ChainCounters>> {
        Ok(BTreeMap::new())
    }
    fn owners(&self, _: Option<u16>) -> Vec<PortOwner> {
        vec![]
    }
    fn docker_nets(&self) -> Vec<Net> {
        vec![]
    }
    fn find_procs(&self, names: &[String]) -> Vec<portguard::proto::ProcFindResult> {
        names
            .iter()
            .map(|n| portguard::proto::ProcFindResult {
                name: n.clone(),
                procs: if n == "sshd" {
                    vec![portguard::proto::FoundProcRow {
                        pid: 123,
                        ppid: 1,
                        name: "sshd".into(),
                        cmdline: "/usr/sbin/sshd".into(),
                        container: None,
                        start_time: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
                    }]
                } else {
                    vec![]
                },
                truncated: false,
            })
            .collect()
    }
}

type Ws = WebSocketStream<TcpStream>;

/// Read frames until one of type `kind` arrives; return its envelope.
async fn next(ws: &mut Ws, kind: &str) -> Value {
    let wait = async {
        loop {
            match ws.next().await.expect("stream ended").expect("ws error") {
                Message::Text(t) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == kind {
                        return v;
                    }
                }
                Message::Close(f) => panic!("closed while waiting for {kind}: {f:?}"),
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {kind}"))
}

async fn send(ws: &mut Ws, kind: &str, data: Value) -> String {
    let id = format!("srv-{kind}-{}", rand_id());
    let env = json!({"type": kind, "id": id, "ts": chrono::Utc::now(), "data": data});
    ws.send(Message::Text(env.to_string().into()))
        .await
        .unwrap();
    id
}

fn rand_id() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

async fn cmd(ws: &mut Ws, cmd: &str, revision: Option<u64>, args: Value) -> Value {
    let id = send(
        ws,
        "cmd",
        json!({"cmd": cmd, "revision": revision, "operator": "alice", "args": args}),
    )
    .await;
    let r = next(ws, "cmd_result").await;
    assert_eq!(r["reply_to"], id.as_str());
    r["data"].clone()
}

/// The client sends no credentials (protocol.md 3).
fn no_auth(req: &HsReq, resp: HsResp) -> Result<HsResp, ErrorResponse> {
    assert!(req.headers().get("authorization").is_none());
    Ok(resp)
}

fn leftover_op() -> Op {
    Op {
        seq: 0,
        at: chrono::Utc::now(),
        source: "pgctl".into(),
        user: Some("root".into()),
        base_revision: 0,
        request: Some(Request::SetMacOnly {
            port: 3306,
            on: true,
        }),
        expires_at: None,
        policy: None,
    }
}

fn policy() -> Value {
    json!({
        "default_mode": "monitor",
        "gateway_macs": [],
        "sample": {"max_sources_per_port": 100, "max_age": "1h", "rate": 10},
        "ports": [{"port": 3306, "mode": "deny", "whitelist": [{"ip": "10.0.0.0/8"}]}],
    })
}

type TestCore = Arc<Mutex<Core<MemoryBackend, FakeSys>>>;

/// Core with a config pointing at `addr`, plus one op left in the store.
fn setup(dir: &std::path::Path, addr: std::net::SocketAddr) -> TestCore {
    let path = dir.join("config.yaml");
    let cfg = format!(
        "default_mode: monitor\nserver:\n  url: ws://{addr}/ws\nports:\n  3306:\n    mode: deny\n    whitelist: [{{ ip: 10.0.0.1 }}]\n"
    );
    std::fs::write(&path, cfg).unwrap();
    let mut s = Store::open(dir.join("state")).unwrap();
    s.append(leftover_op(), || unreachable!()).unwrap();
    let (state, _) = State::start(path, MemoryBackend::default(), vec![80], Some(100)).unwrap();
    let samples = Arc::new(Mutex::new(Samples::new(100, Duration::from_secs(3600))));
    let mut core = Core::new(state, FakeSys, samples);
    core.tick();
    Arc::new(Mutex::new(core))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let core = setup(dir.path(), listener.local_addr().unwrap());
    let mut remote = Remote::new(core.clone(), dir.path().join("state"));
    remote.sync_server().await;
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_hdr_async(tcp, no_auth)
        .await
        .unwrap();

    let hello = next(&mut ws, "hello").await;
    assert_eq!(hello["data"]["protocol"], 1);
    assert_eq!(hello["data"]["last_seq"], 1);
    assert_eq!(hello["data"]["revision"], 0);
    assert_eq!(hello["data"]["ssh_last_seq"], 0);
    assert_eq!(hello["data"]["capabilities"]["procs_report"], true);
    assert!(hello["data"]["commands"].is_array(), "{hello}");
    assert!(
        hello["data"]["commands"]
            .as_array()
            .unwrap()
            .contains(&"proc_find".into()),
        "{hello}"
    );
    assert!(hello["data"]["mac"].is_string(), "{hello}");

    // Pending: the client keeps the connection and sends nothing else.
    let hello_id = hello["id"].as_str().unwrap().to_string();
    send(
        &mut ws,
        "pending",
        json!({"client_id": "c-1", "status": "pending"}),
    )
    .await;
    let quiet = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
    assert!(quiet.is_err(), "client sent data while pending: {quiet:?}");
    let welcome = json!({"type": "welcome", "id": "w-1", "reply_to": hello_id, "ts": chrono::Utc::now(),
        "data": {"protocol": 1, "client_id": "c-1", "acked_seq": 0, "ssh_acked_seq": 0, "stats_interval_secs": 60}});
    ws.send(Message::Text(welcome.to_string().into()))
        .await
        .unwrap();
    let op = next(&mut ws, "op").await;
    assert_eq!(op["data"]["seq"], 1);
    assert_eq!(op["data"]["request"]["cmd"], "set_mac_only");

    // Before the first sync only queries are allowed.
    let r = cmd(
        &mut ws,
        "set_mac_only",
        Some(1),
        json!({"port": 3306, "on": false}),
    )
    .await;
    assert_eq!(r["error"]["code"], "not_synced", "{r}");
    let r = cmd(&mut ws, "list", None, json!({})).await;
    assert_eq!(r["ok"], true, "{r}");

    let id = send(
        &mut ws,
        "sync",
        json!({"revision": 5, "keep_established": true, "policy": policy()}),
    )
    .await;
    let r = next(&mut ws, "sync_result").await;
    assert_eq!(r["reply_to"], id.as_str());
    assert_eq!(r["data"]["ok"], true, "{r}");
    assert_eq!(r["data"]["revision"], 5);
    next(&mut ws, "ports_report").await;
    let procs = next(&mut ws, "procs_report").await;
    assert_eq!(procs["data"]["truncated"], false, "{procs}");
    next(&mut ws, "stats_report").await;
    {
        let c = core.lock().unwrap();
        let wl = &c.state.config.ports[&3306].whitelist;
        assert_eq!(wl.len(), 1);
        assert_eq!(wl[0].ip.unwrap().to_string(), "10.0.0.0/8");
    }

    // Modifying commands need revision == current + 1.
    let args = json!({"port": 80, "mode": "deny", "force": false, "keep_established": true});
    let r = cmd(&mut ws, "set_mode", Some(7), args.clone()).await;
    assert_eq!(r["error"]["code"], "revision_mismatch", "{r}");
    let r = cmd(&mut ws, "set_mode", Some(6), args).await;
    assert_eq!(r["error"]["code"], "need_force", "{r}");
    let args = json!({"port": 80, "mode": "deny", "force": true, "keep_established": true});
    let r = cmd(&mut ws, "set_mode", Some(6), args).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["revision"], 6);
    assert_eq!(r["result"]["type"], "port", "{r}");
    assert_eq!(r["result"]["port"], 80);
    assert_eq!(r["result"]["mode"], "deny");
    next(&mut ws, "ports_report").await;
    next(&mut ws, "stats_report").await;
    assert_eq!(
        core.lock().unwrap().state.config.ports[&80].mode,
        Some(Mode::Deny)
    );

    // A local pgctl change is uploaded as an op.
    {
        let mut c = core.lock().unwrap();
        let req = Request::SetMacOnly { port: 80, on: true };
        let caller = Caller {
            uid: 0,
            user: "root".into(),
            level: Level::Admin,
            remote: false,
        };
        let resp = c.handle(&caller, req.clone());
        link::record(&remote.link, &c, "root", &req, &resp);
        assert!(resp.ok, "{:?}", resp.error);
    }
    let op = next(&mut ws, "op").await;
    assert_eq!(op["data"]["seq"], 2, "{op}");
    assert_eq!(op["data"]["base_revision"], 6);
    assert_eq!(op["data"]["user"], "root");
    assert_eq!(op["data"]["request"]["cmd"], "set_mac_only");

    // op_ack is persisted.
    let results = json!([{"seq": 1, "accepted": true}, {"seq": 2, "accepted": true}]);
    send(
        &mut ws,
        "op_ack",
        json!({"acked_seq": 2, "revision": 7, "results": results}),
    )
    .await;
    let mut acked = 0;
    for _ in 0..50 {
        acked = Store::open(dir.path().join("state"))
            .unwrap()
            .state
            .acked_seq;
        if acked == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(acked, 2);

    // Shutdown: event, then close 1000.
    let stop = tokio::spawn(async move { remote.stop("test").await });
    let ev = next(&mut ws, "event").await;
    assert_eq!(ev["data"]["event"], "shutdown");
    assert_eq!(ev["data"]["reason"], "test");
    let close = loop {
        match ws.next().await {
            Some(Ok(Message::Close(f))) => break f,
            Some(Ok(_)) => continue,
            other => panic!("expected close frame, got {other:?}"),
        }
    };
    assert_eq!(u16::from(close.expect("close frame").code), 1000);
    let _ = ws.close(None).await;
    stop.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_upgrade_is_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let core = setup(dir.path(), listener.local_addr().unwrap());
    let mut remote = Remote::new(core.clone(), dir.path().join("state"));
    remote.sync_server().await;
    let reject = |_: &HsReq, _: HsResp| -> Result<HsResp, ErrorResponse> {
        let mut e = ErrorResponse::new(Some("unauthorized".into()));
        *e.status_mut() = 401.try_into().unwrap();
        Err(e)
    };
    let (tcp, _) = listener.accept().await.unwrap();
    assert!(tokio_tungstenite::accept_hdr_async(tcp, reject)
        .await
        .is_err());
    // The client reconnects after a backoff and the next attempt succeeds.
    let (tcp, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("client did not reconnect")
        .unwrap();
    let mut ws = tokio_tungstenite::accept_hdr_async(tcp, no_auth)
        .await
        .unwrap();
    next(&mut ws, "hello").await;
    remote.stop("done").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_logs_and_reconnects_later() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let core = setup(dir.path(), listener.local_addr().unwrap());
    let mut remote = Remote::new(core.clone(), dir.path().join("state"));
    remote.sync_server().await;
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_hdr_async(tcp, no_auth)
        .await
        .unwrap();
    next(&mut ws, "hello").await;
    send(
        &mut ws,
        "error",
        json!({"code": "rejected", "message": "rejected by administrator"}),
    )
    .await;
    let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
        code: CloseCode::from(4011),
        reason: "rejected".into(),
    };
    ws.close(Some(frame)).await.unwrap();
    // The long backoff (>= 1 s here, up to 300 s) means no immediate retry.
    let again = tokio::time::timeout(Duration::from_millis(400), listener.accept()).await;
    assert!(again.is_err(), "client reconnected immediately after 4011");
    remote.stop("done").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proc_find_without_sync() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let core = setup(dir.path(), listener.local_addr().unwrap());
    let mut remote = Remote::new(core.clone(), dir.path().join("state"));
    remote.sync_server().await;
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_hdr_async(tcp, no_auth)
        .await
        .unwrap();

    let hello = next(&mut ws, "hello").await;
    assert!(
        hello["data"]["commands"]
            .as_array()
            .unwrap()
            .contains(&"proc_find".into()),
        "{hello}"
    );

    let hello_id = hello["id"].as_str().unwrap().to_string();
    let welcome = json!({"type": "welcome", "id": "w-1", "reply_to": hello_id, "ts": chrono::Utc::now(),
        "data": {"protocol": 1, "client_id": "c-1", "acked_seq": 0, "ssh_acked_seq": 0, "stats_interval_secs": 60}});
    ws.send(Message::Text(welcome.to_string().into()))
        .await
        .unwrap();

    // proc_find is a query: it works before the first sync.
    let r = cmd(
        &mut ws,
        "proc_find",
        None,
        json!({"names": ["sshd", "nope"]}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let Some(results) = r["result"]["results"].as_array() else {
        panic!("{:?}", r["result"]);
    };
    assert_eq!(r["result"]["type"], "proc_find", "{r}");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["name"], "sshd");
    assert_eq!(results[1]["procs"].as_array().unwrap().len(), 0);
    assert_eq!(results[0]["procs"].as_array().unwrap().len(), 1);
    assert_eq!(results[0]["procs"][0]["pid"], 123);
    assert_eq!(results[0]["procs"][0]["start_time"], "2023-11-14T22:13:20Z");
    remote.stop("done").await;
}

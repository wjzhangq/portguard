//! Server-triggered upgrade against a mock WebSocket server and a mock
//! HTTP file server on 127.0.0.1 (protocol.md 8.x). The "binary" is a shell
//! script that prints a version, so no real executable is replaced.

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use portguard::backend::{ChainCounters, MemoryBackend};
use portguard::conntrack::Conn;
use portguard::ops::{Core, Sys};
use portguard::procfs::{PortOwner, Protos};
use portguard::remote::link::Remote;
use portguard::remote::upgrade::Upgrade;
use portguard::samples::Samples;
use portguard::state::State;
use portguard::types::{Mac, Net};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

struct FakeSys;

impl Sys for FakeSys {
    fn listening(&self) -> BTreeMap<u16, Protos> {
        BTreeMap::new()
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
}

type Ws = WebSocketStream<TcpStream>;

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
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {kind}"))
}

/// Wait for an `event` frame whose `data.event` is `name`.
async fn next_event(ws: &mut Ws, name: &str) -> Value {
    loop {
        let v = next(ws, "event").await;
        if v["data"]["event"] == name {
            return v["data"].clone();
        }
    }
}

async fn send(ws: &mut Ws, kind: &str, data: Value) -> String {
    let id = format!(
        "srv-{kind}-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default() as u64
    );
    let env = json!({"type": kind, "id": id, "ts": chrono::Utc::now(), "data": data});
    ws.send(Message::Text(env.to_string().into()))
        .await
        .unwrap();
    id
}

async fn cmd(ws: &mut Ws, cmd: &str, args: Value) -> Value {
    let id = send(
        ws,
        "cmd",
        json!({"cmd": cmd, "operator": "alice", "args": args}),
    )
    .await;
    let r = next(ws, "cmd_result").await;
    assert_eq!(r["reply_to"], id.as_str());
    r["data"].clone()
}

fn make_script(path: &Path, version: &str) {
    let script = format!("#!/bin/sh\necho portguard {version}");
    std::fs::write(path, script.as_bytes()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// Start core with an `upgrade` wired to the given exe path.
async fn setup_with_upgrade(
    dir: &Path,
    ws_addr: SocketAddr,
    exe: &Path,
) -> (Remote<MemoryBackend, FakeSys>, Arc<Upgrade>) {
    let path = dir.join("config.yaml");
    std::fs::write(&path, format!("server:\n  url: ws://{ws_addr}/ws\n")).unwrap();
    let (state, _) = State::start(path, MemoryBackend::default(), vec![], None).unwrap();
    let samples = Arc::new(Mutex::new(Samples::new(100, Duration::from_secs(3600))));
    let core = Arc::new(Mutex::new(Core::new(state, FakeSys, samples)));
    let upgrade = Arc::new(Upgrade::with_exe(dir, exe));
    let remote = Remote::new(core.clone(), dir.join("state")).with_upgrade(upgrade.clone());
    (remote, upgrade)
}

async fn welcome(ws: &mut Ws, hello_id: &str) {
    let w = json!({"protocol": 1, "client_id": "c-up", "acked_seq": 0, "ssh_acked_seq": 0, "snapshot_required": false, "stats_interval_secs": 0});
    let env = json!({"type": "welcome", "id": "w-1", "reply_to": hello_id, "ts": chrono::Utc::now(), "data": w});
    ws.send(Message::Text(env.to_string().into()))
        .await
        .unwrap();
}

/// Fake HTTP server that returns a fixed body for the first GET.
/// Returns the HTTP port and a task that must be awaited.
async fn http_server(body: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("GET "), "not a GET: {req}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_success_path() {
    let dir = tempfile::tempdir().unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let exe = dir.path().join("portguard");
    make_script(&exe, "0.1.0");
    let (mut remote, upgrade) = setup_with_upgrade(dir.path(), ws_addr, &exe).await;
    remote.sync_server().await;
    let (tcp, _) = ws_listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let hello = next(&mut ws, "hello").await;
    let hello_id = hello["id"].as_str().unwrap().to_string();
    assert_eq!(hello["data"]["capabilities"]["upgrade"], true);
    welcome(&mut ws, &hello_id).await;
    let new_bin = std::fs::read_to_string(&exe).unwrap();
    let new_bin = new_bin.replace("0.1.0", "0.2.0");
    let hash = sha256(new_bin.as_bytes());
    let size = new_bin.len();
    let (http_port, http_task) = http_server(new_bin.into_bytes()).await;
    let url = format!("http://127.0.0.1:{http_port}/portguard-x86_64-musl");
    let r = cmd(
        &mut ws,
        "upgrade",
        json!({"version": "0.2.0", "url": url, "sha256": hash, "size": size, "force": false}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["result"]["state"], "accepted");
    // Do what the daemon does: wait for the exit signal, then stop the session.
    let mut exit = upgrade.subscribe();
    tokio::time::timeout(Duration::from_secs(20), exit.wait_for(|r| r.is_some()))
        .await
        .expect("no exit signal")
        .unwrap();
    let reason = exit.borrow().unwrap();
    assert_eq!(reason, "upgrade");
    let stop = tokio::spawn(async move {
        remote.stop(reason).await;
    });
    let shutdown_ev = next_event(&mut ws, "shutdown").await;
    assert_eq!(shutdown_ev["reason"], "upgrade");
    // The binary is swapped and the marker is pending.
    assert!(dir.path().join("upgrade.json").exists());
    let replaced = std::fs::read_to_string(&exe).unwrap();
    assert!(replaced.contains("0.2.0"));
    http_task.await.unwrap();
    stop.await.unwrap();
}

/// Connect, welcome, and return the session plus the upgrade handle.
async fn connected(dir: &Path, exe: &Path) -> (Ws, Remote<MemoryBackend, FakeSys>, Arc<Upgrade>) {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ws_listener.local_addr().unwrap();
    let (mut remote, upgrade) = setup_with_upgrade(dir, addr, exe).await;
    remote.sync_server().await;
    let (tcp, _) = ws_listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let hello = next(&mut ws, "hello").await;
    welcome(&mut ws, hello["id"].as_str().unwrap()).await;
    (ws, remote, upgrade)
}

/// Push an upgrade whose served body is `body` and whose declared hash is `hash`.
async fn push(
    ws: &mut Ws,
    version: &str,
    body: Vec<u8>,
    hash: String,
) -> (Value, tokio::task::JoinHandle<()>) {
    let size = body.len();
    let (port, task) = http_server(body).await;
    let url = format!("http://127.0.0.1:{port}/pg");
    let r = cmd(
        ws,
        "upgrade",
        json!({"version": version, "url": url, "sha256": hash, "size": size}),
    )
    .await;
    (r, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sha_mismatch_reports_verify() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("portguard");
    make_script(&exe, "0.1.0");
    let (mut ws, mut remote, _up) = connected(dir.path(), &exe).await;
    let body = b"#!/bin/sh\necho portguard 0.2.0\n".to_vec();
    let (r, task) = push(&mut ws, "0.2.0", body, "0".repeat(64)).await;
    assert_eq!(r["ok"], true, "{r}");
    let ev = next_event(&mut ws, "upgrade_failed").await;
    assert_eq!(ev["stage"], "verify", "{ev}");
    assert_eq!(ev["to"], "0.2.0");
    task.await.unwrap();
    assert!(std::fs::read_to_string(&exe).unwrap().contains("0.1.0"));
    assert!(!dir.path().join("portguard.new").exists());
    assert!(!dir.path().join("upgrade.json").exists());
    remote.stop("done").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selftest_failure_keeps_old_binary() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("portguard");
    make_script(&exe, "0.1.0");
    let (mut ws, mut remote, _up) = connected(dir.path(), &exe).await;
    // Prints the wrong version.
    let body = b"#!/bin/sh\necho portguard 9.9.9\n".to_vec();
    let hash = sha256(&body);
    let (r, task) = push(&mut ws, "0.2.0", body, hash).await;
    assert_eq!(r["ok"], true, "{r}");
    let ev = next_event(&mut ws, "upgrade_failed").await;
    assert_eq!(ev["stage"], "selftest", "{ev}");
    task.await.unwrap();
    assert!(std::fs::read_to_string(&exe).unwrap().contains("0.1.0"));
    assert!(!dir.path().join("portguard.new").exists());
    remote.stop("done").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_unavailable_without_capability() {
    let dir = tempfile::tempdir().unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, format!("server:\n  url: ws://{ws_addr}/ws\n")).unwrap();
    let (state, _) = State::start(path, MemoryBackend::default(), vec![], None).unwrap();
    let samples = Arc::new(Mutex::new(Samples::new(100, Duration::from_secs(3600))));
    let core = Arc::new(Mutex::new(Core::new(state, FakeSys, samples)));
    let mut remote = Remote::new(core.clone(), dir.path().join("state"));
    remote.sync_server().await;
    let (tcp, _) = ws_listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let hello = next(&mut ws, "hello").await;
    assert_eq!(hello["data"]["capabilities"]["upgrade"], false);
    welcome(&mut ws, hello["id"].as_str().unwrap()).await;
    let r = cmd(&mut ws, "upgrade", json!({"version": "0.9.9", "url": "http://127.0.0.1:8000/pg", "sha256": "0".repeat(64), "size": 100})).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["code"], "unavailable", "{r}");
    remote.stop("done").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_while_marker_exists() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("portguard");
    make_script(&exe, "0.1.0");
    let (mut ws, mut remote, _up) = connected(dir.path(), &exe).await;
    let m = portguard::remote::upgrade::Marker {
        from: "0.0.9".into(),
        to: "9.0.0".into(),
        sha256: "x".into(),
        old_path: dir.path().join("portguard.old"),
        phase: portguard::remote::upgrade::Phase::Pending,
        starts: 1,
        deadline: chrono::Utc::now(),
        stage: None,
        error: None,
    };
    std::fs::write(
        dir.path().join("upgrade.json"),
        serde_json::to_string(&m).unwrap(),
    )
    .unwrap();
    let r = cmd(&mut ws, "upgrade", json!({"version": "0.2.0", "url": "http://127.0.0.1:1/x", "sha256": "0".repeat(64), "size": 10})).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["code"], "unavailable");
    remote.stop("done").await;
}

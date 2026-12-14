//! Real-kernel check of NftBackend. It changes nftables state, so it only
//! runs when PORTGUARD_NETNS_TEST=1, meant for an isolated namespace:
//!   PORTGUARD_NETNS_TEST=1 unshare -n cargo test --test kernel -- --nocapture

use chrono::Utc;
use portguard::backend::{Backend, NftBackend};
use portguard::config::parse;
use portguard::plan::Plan;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

/// Tests that touch the shared `ip portguard` table must not overlap.
fn table_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn nft_list() -> String {
    let o = Command::new("nft")
        .args(["list", "table", "ip", "portguard"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn plan(y: &str) -> Plan {
    Plan::build(&parse(y, Utc::now()).unwrap().0, &[], Utc::now()).unwrap()
}

#[test]
fn kernel_apply_diff_and_failure() {
    if std::env::var("PORTGUARD_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set PORTGUARD_NETNS_TEST=1 and run under unshare -n");
        return;
    }
    let _guard = table_lock();
    let mut b = NftBackend::new().unwrap();
    let exp = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let a = plan(&format!(
        "ports:\n  3306: {{mode: deny, whitelist: [{{ip: 10.0.0.0/24}}, {{mac: aa:bb:cc:dd:ee:ff}}]}}\n  \
         5900: {{mode: deny, mac_only: true}}\n  \
         8080: {{mode: allow, blacklist: [{{ip: 203.0.113.7, expires_at: '{exp}'}}, {{ip: 255.255.255.255}}]}}\n"
    ));
    b.apply(&a, Utc::now()).unwrap();
    let s = nft_list();
    println!("{s}");
    assert!(s.contains("10.0.0.0/24"));
    assert!(s.contains("aa:bb:cc:dd:ee:ff"));
    assert!(s.contains("203.0.113.7 timeout"));
    assert!(s.contains("jump p3306"));
    assert!(s.contains("hook prerouting"), "{s}");
    assert!(s.contains("fib daddr type unicast accept"), "{s}");

    // Same shape: element diff only.
    let d = plan("ports:\n  3306: {mode: deny, whitelist: [{ip: 10.0.1.0/24}]}\n  5900: {mode: deny, mac_only: true}\n  8080: {mode: allow}\n");
    b.apply(&d, Utc::now()).unwrap();
    let s = nft_list();
    assert!(s.contains("10.0.1.0/24") && !s.contains("10.0.0.0/24") && !s.contains("aa:bb:cc"));

    // A batch the kernel rejects must leave the live table untouched.
    let mut bad = portguard::backend::full_batch(&a, Utc::now());
    bad.push(portguard::netlink::Msg::del_chain(
        "portguard",
        "no_such_chain",
    ));
    let fd = portguard::netlink::open().unwrap();
    let (_, err) = portguard::netlink::send(&fd, &bad).unwrap();
    assert!(err.is_some());
    assert_eq!(nft_list(), s);

    b.destroy().unwrap();
    assert!(nft_list().is_empty());
}

#[test]
fn kernel_nflog_picks_free_group() {
    if std::env::var("PORTGUARD_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set PORTGUARD_NETNS_TEST=1 and run under unshare -n");
        return;
    }
    use portguard::nflog::Listener;
    // Another socket owns group 100; the next free one is used.
    let _other = Listener::bind(100).unwrap();
    let (_l, g) = Listener::bind_any(100, 3).unwrap();
    assert_eq!(g, 101);
    let (_l2, g2) = Listener::bind_any(100, 3).unwrap();
    assert_eq!(g2, 102);
    let e = Listener::bind_any(100, 3).err().unwrap().to_string();
    assert!(e.contains("all in use"), "{e}");
}

fn sh(cmd: &str) -> bool {
    Command::new("sh")
        .args(["-c", cmd])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Kills the client namespace holder on drop.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn kernel_dnat_published_port_is_filtered() {
    if std::env::var("PORTGUARD_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set PORTGUARD_NETNS_TEST=1 and run under unshare -n");
        return;
    }
    let _guard = table_lock();
    // A client in its own namespace reaches this one over a veth pair. Port
    // 18080 is DNATed like `docker run -p 18080:80` to a listener on another
    // local address, so the input hook would only ever see port 80.
    let client = Child(
        Command::new("unshare")
            .args(["-n", "sleep", "60"])
            .spawn()
            .unwrap(),
    );
    let pid = client.0.id();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let c = |cmd: &str| format!("nsenter -t {pid} -n sh -c '{cmd}'");
    assert!(sh(&format!(
        "ip link set lo up && \
         ip link add pgv0 type veth peer name pgv1 netns {pid} && \
         ip addr add 10.99.0.1/24 dev pgv0 && ip link set pgv0 up && \
         ip addr add 10.98.0.2/32 dev lo && \
         {} && \
         nft add table ip pgtest_nat && \
         nft add chain ip pgtest_nat pre '{{ type nat hook prerouting priority dstnat; }}' && \
         nft add rule ip pgtest_nat pre tcp dport 18080 dnat to 10.98.0.2:80",
        c("ip link set lo up && ip addr add 10.99.0.2/24 dev pgv1 && ip link set pgv1 up")
    )));
    let _listener = std::net::TcpListener::bind("10.98.0.2:80").unwrap();
    let connect = || {
        sh(&c(
            "timeout 2 bash -c \"exec 3<>/dev/tcp/10.99.0.1/18080\" 2>/dev/null",
        ))
    };
    assert!(connect(), "DNAT path works without portguard");

    let mut b = NftBackend::new().unwrap();
    b.apply(&plan("ports:\n  18080: {mode: deny}\n"), Utc::now())
        .unwrap();
    assert!(!connect(), "deny must block the published port before DNAT");
    let dropped = portguard::backend::read_counters().unwrap()[&18080].miss;
    assert!(dropped > 0, "drop is counted on the host port");

    b.apply(
        &plan("ports:\n  18080: {mode: deny, whitelist: [{ip: 10.99.0.2}]}\n"),
        Utc::now(),
    )
    .unwrap();
    assert!(connect(), "whitelisted source reaches the published port");

    b.destroy().unwrap();
    sh("nft delete table ip pgtest_nat");
}

/// Full-table replace with `n` deny ports, each with an IP and a MAC entry.
fn apply_ports(n: u16) {
    let mut y = String::from("ports:\n");
    for p in 10000..10000 + n {
        y.push_str(&format!(
            "  {p}: {{mode: deny, whitelist: [{{ip: 10.0.0.0/24}}, {{mac: aa:bb:cc:dd:ee:ff}}]}}\n"
        ));
    }
    let big = plan(&y);
    let msgs = portguard::backend::full_batch(&big, Utc::now());
    let bytes = portguard::netlink::encode_batch(&msgs).len();
    println!("ports {n}: {} messages, {bytes} bytes", msgs.len());
    let mut b = NftBackend::new().unwrap();
    b.apply(&big, Utc::now()).unwrap();
    let s = nft_list();
    assert!(s.contains("jump p10000"));
    assert!(s.contains(&format!("jump p{}", 10000 + n - 1)));
    b.destroy().unwrap();
    assert!(nft_list().is_empty());
}

#[test]
fn kernel_large_batch_fits_socket_buffers() {
    if std::env::var("PORTGUARD_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set PORTGUARD_NETNS_TEST=1 and run under unshare -n");
        return;
    }
    let _guard = table_lock();
    // 100 ports: the batch fits the default send buffer, but its ~1000 ACKs
    // overflow the default receive buffer (used to fail with ENOBUFS).
    apply_ports(100);
    // 400 ports: the batch itself exceeds the default send buffer (used to
    // fail with EMSGSIZE).
    apply_ports(400);
}

#[test]
fn kernel_large_batch_failure_labeled() {
    if std::env::var("PORTGUARD_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set PORTGUARD_NETNS_TEST=1 and run under unshare -n");
        return;
    }
    let _guard = table_lock();
    // One port with a large whitelist gives a single add-elements message of
    // a few hundred KiB. Without the table messages every message fails with
    // ENOENT. Unless NETLINK_CAP_ACK is set, each error reply echoes its
    // request and the big one overflows the receive buffer (ENOBUFS), so the
    // real error is lost.
    let mut y = String::from("ports:\n  10000: {mode: deny, whitelist: [");
    for i in 0..5000u32 {
        y.push_str(&format!("{{ip: 10.{}.{}.1}}, ", i / 250, i % 250));
    }
    y.push_str("]}\n");
    let msgs: Vec<_> = portguard::backend::full_batch(&plan(&y), Utc::now())
        .into_iter()
        .skip(3)
        .collect();
    let biggest = msgs.iter().map(|m| m.attrs.0.len()).max().unwrap();
    println!("{} messages, largest {biggest} bytes", msgs.len());
    let fd = portguard::netlink::open().unwrap();
    let (_, err) = portguard::netlink::send(&fd, &msgs).unwrap();
    let e = err.expect("batch without a table must fail");
    assert!(e.contains("No such file or directory"), "{e}");
    assert!(nft_list().is_empty());
}

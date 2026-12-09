//! Real-kernel check of NftBackend. It changes nftables state, so it only
//! runs when PORTGUARD_NETNS_TEST=1, meant for an isolated namespace:
//!   PORTGUARD_NETNS_TEST=1 unshare -n cargo test --test kernel -- --nocapture

use chrono::Utc;
use portguard::backend::{Backend, NftBackend};
use portguard::config::parse;
use portguard::plan::Plan;
use std::process::Command;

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

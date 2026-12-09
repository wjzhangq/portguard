//! Policy integration tests: State + MemoryBackend + a temp config file.

use portguard::backend::{Backend, MemoryBackend};
use portguard::state::State;
use portguard::types::{Mode, Rule};
use std::fs;
use std::path::PathBuf;

const CFG: &str =
    "default_mode: monitor\nports:\n  3306:\n    mode: deny\n    whitelist: [{ ip: 10.0.0.1 }]\n";

fn setup() -> (tempfile::TempDir, State<MemoryBackend>) {
    let dir = tempfile::tempdir().unwrap();
    let path: PathBuf = dir.path().join("config.yaml");
    fs::write(&path, CFG).unwrap();
    let (s, _) = State::start(path, MemoryBackend::default(), vec![], Some(100)).unwrap();
    (dir, s)
}

fn add_ip(ip: &str) -> impl FnOnce(&mut portguard::types::Config) -> anyhow::Result<()> + '_ {
    move |c| {
        let r = Rule {
            ip: Some(ip.parse().map_err(anyhow::Error::msg)?),
            mac: None,
            comment: None,
            expires_at: None,
        };
        c.ports.get_mut(&3306).unwrap().whitelist.push(r);
        Ok(())
    }
}

fn ips(s: &State<MemoryBackend>) -> usize {
    s.backend.current().unwrap().ports[&3306].ips.len()
}

#[test]
fn commit_applies_then_saves() {
    let (_d, mut s) = setup();
    s.commit(add_ip("10.0.0.2")).unwrap();
    assert_eq!(ips(&s), 2);
    let on_disk = portguard::config::load(&s.path).unwrap();
    assert_eq!(on_disk.config.ports[&3306].whitelist.len(), 2);
    assert_eq!(on_disk.sha256, s.sha256);
}

#[test]
fn apply_failure_changes_nothing() {
    let (_d, mut s) = setup();
    let before = fs::read_to_string(&s.path).unwrap();
    s.backend.fail = true;
    assert!(s.commit(add_ip("10.0.0.2")).is_err());
    assert_eq!(s.config.ports[&3306].whitelist.len(), 1);
    assert_eq!(fs::read_to_string(&s.path).unwrap(), before);
    s.backend.fail = false;
    assert_eq!(ips(&s), 1);
}

#[test]
fn save_conflict_rolls_back_kernel() {
    let (_d, mut s) = setup();
    fs::write(&s.path, format!("{CFG}# edited by hand\n")).unwrap();
    let applies = s.backend.applies;
    let e = s.commit(add_ip("10.0.0.2")).unwrap_err().to_string();
    assert!(e.contains("reload"), "{e}");
    // Applied new plan, then re-applied the old one.
    assert_eq!(s.backend.applies, applies + 2);
    assert_eq!(ips(&s), 1);
    assert_eq!(s.config.ports[&3306].whitelist.len(), 1);
}

#[test]
fn invalid_change_rejected_before_apply() {
    let (_d, mut s) = setup();
    let applies = s.backend.applies;
    // An overlapping whitelist entry fails at plan time.
    assert!(s.commit(add_ip("10.0.0.0/24")).is_err());
    // Blacklist on a deny port fails at validation time.
    let bad = |c: &mut portguard::types::Config| {
        let r = c.ports[&3306].whitelist[0].clone();
        c.ports.get_mut(&3306).unwrap().blacklist.push(r);
        Ok(())
    };
    assert!(s.commit(bad).is_err());
    assert_eq!(s.backend.applies, applies);
}

#[test]
fn reload_failure_keeps_policy() {
    let (_d, mut s) = setup();
    fs::write(&s.path, "ports: {3306: {mode: bogus}}").unwrap();
    assert!(s.reload().is_err());
    assert_eq!(s.config.port_mode(3306), Mode::Deny);
    assert_eq!(ips(&s), 1);
    fs::write(&s.path, "ports: {3306: {mode: allow}}").unwrap();
    s.reload().unwrap();
    assert_eq!(s.backend.current().unwrap().ports[&3306].mode, Mode::Allow);
}

#[test]
fn listening_ports_become_managed() {
    let (_d, mut s) = setup();
    s.set_listening(vec![8080, 8080]).unwrap();
    assert_eq!(
        s.backend.current().unwrap().ports[&8080].mode,
        Mode::Monitor
    );
    s.backend.fail = true;
    assert!(s.set_listening(vec![9090]).is_err());
    assert_eq!(s.listening, vec![8080]);
}

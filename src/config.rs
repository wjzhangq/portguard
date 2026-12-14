//! Configuration loading, validation and atomic write-back (PRD section 3).

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::str::FromStr;

use crate::types::{
    Config, EgressConfig, Mac, Mode, Net, PortConfig, Rule, SampleConfig, SampleCtl, ServerConfig,
};

pub const CONFIG_PATH: &str = "/etc/portguard/config.yaml";
/// Start of the load warning for a blacklist entry that had already expired.
pub const EXPIRED_WARNING: &str = "dropped expired blacklist entry";

/// Result of a successful load: the config, the file hash and warnings
/// (e.g. protected port mode corrected, expired entries dropped).
#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    pub sha256: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    default_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected_ports: Option<Vec<u16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_group: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    gateway_macs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample: Option<RawSample>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ports: BTreeMap<u16, RawPort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<RawServer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    egress: Option<RawEgress>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawEgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_window: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_threshold: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    long_conn: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allow: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    url: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    insecure: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawSampling {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<u32>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawSample {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_sources_per_port: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_age: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_rate: Option<u32>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawPort {
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    mac_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    whitelist: Option<Vec<RawRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blacklist: Option<Vec<RawRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampling: Option<RawSampling>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(data) {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// SHA-256 of the file currently on disk, for conflict detection.
pub fn file_sha256(path: &Path) -> Result<String> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(sha256_hex(&data))
}

pub fn load(path: &Path) -> Result<Loaded> {
    let data = fs::read(path).with_context(|| format!("read config file {}", path.display()))?;
    let text = std::str::from_utf8(&data).context("config file is not valid UTF-8")?;
    let (config, warnings) = parse(text, chrono::Utc::now())?;
    Ok(Loaded {
        config,
        sha256: sha256_hex(&data),
        warnings,
    })
}

fn parse_mode(s: &str, at: &str) -> Result<Mode> {
    Mode::from_str(s).map_err(|e| anyhow!("{at}: {e}"))
}

fn parse_rule(raw: RawRule, at: &str, allow_expiry: bool) -> Result<Rule> {
    let ip = match raw.ip {
        Some(s) => Some(Net::from_str(&s).map_err(|e| anyhow!("{at}: {e}"))?),
        None => None,
    };
    let mac = match raw.mac {
        Some(s) => Some(Mac::from_str(&s).map_err(|e| anyhow!("{at}: {e}"))?),
        None => None,
    };
    if ip.is_some() == mac.is_some() {
        bail!("{at}: each entry must have exactly one of ip or mac");
    }
    let expires_at = match raw.expires_at {
        Some(_) if !allow_expiry => bail!("{at}: expires_at is only allowed in blacklist"),
        Some(s) => Some(
            chrono::DateTime::parse_from_rfc3339(&s)
                .map_err(|e| anyhow!("{at}: invalid RFC 3339 time {s:?}: {e}"))?
                .with_timezone(&chrono::Utc),
        ),
        None => None,
    };
    Ok(Rule {
        ip,
        mac,
        comment: raw.comment,
        expires_at,
    })
}

/// Parse and validate YAML text. `now` is used to drop expired blacklist entries.
pub fn parse(text: &str, now: chrono::DateTime<chrono::Utc>) -> Result<(Config, Vec<String>)> {
    let raw: RawConfig =
        serde_yaml::from_str(text).map_err(|e| anyhow!("YAML parse error: {e}"))?;
    let mut warnings = Vec::new();

    let default_mode = match raw.default_mode.as_deref() {
        Some(s) => parse_mode(s, "default_mode")?,
        None => Mode::Monitor,
    };
    let log_level = raw.log_level.unwrap_or_else(|| "info".into());
    if !["trace", "debug", "info", "warn", "error"].contains(&log_level.as_str()) {
        bail!("log_level: invalid value {log_level:?}");
    }
    let mut gateway_macs = Vec::new();
    for (i, s) in raw.gateway_macs.iter().enumerate() {
        gateway_macs.push(Mac::from_str(s).map_err(|e| anyhow!("gateway_macs[{i}]: {e}"))?);
    }
    let rs = raw.sample.unwrap_or_default();
    let mut sample = SampleConfig::default();
    if let Some(n) = rs.max_sources_per_port {
        sample.max_sources_per_port = n;
    }
    if let Some(s) = rs.max_age {
        sample.max_age = humantime::Duration::from_str(&s)
            .map_err(|e| anyhow!("sample.max_age: invalid duration {s:?}: {e}"))?;
    }
    if let Some(r) = rs.rate {
        sample.rate = r;
    }
    if let Some(r) = rs.access_rate {
        sample.access_rate = r;
    }
    let protected_ports = raw.protected_ports.unwrap_or_else(|| vec![22]);

    let mut ports = BTreeMap::new();
    for (port, rp) in raw.ports {
        let at = format!("ports.{port}");
        if port == 0 {
            bail!("{at}: port must be in 1-65535");
        }
        if rp.whitelist.is_some() && rp.blacklist.is_some() {
            bail!("{at}: cannot have both whitelist and blacklist");
        }
        let mut mode = match rp.mode.as_deref() {
            Some(s) => Some(parse_mode(s, &format!("{at}.mode"))?),
            None => None,
        };
        let effective = mode.unwrap_or(default_mode);
        if effective.uses_whitelist() && rp.blacklist.is_some() {
            bail!("{at}: {effective} mode only allows whitelist");
        }
        if !effective.uses_whitelist() && rp.whitelist.is_some() {
            bail!("{at}: {effective} mode only allows blacklist");
        }
        let mut pc = PortConfig {
            mode,
            mac_only: rp.mac_only,
            ..Default::default()
        };
        for (i, r) in rp.whitelist.unwrap_or_default().into_iter().enumerate() {
            let rule = parse_rule(r, &format!("{at}.whitelist[{}]", i + 1), false)?;
            if pc.mac_only && rule.is_ip() {
                bail!(
                    "{at}.whitelist[{}]: mac_only port cannot have IP rules",
                    i + 1
                );
            }
            if !pc.whitelist.iter().any(|x| x.value() == rule.value()) {
                pc.whitelist.push(rule);
            }
        }
        for (i, r) in rp.blacklist.unwrap_or_default().into_iter().enumerate() {
            let rule = parse_rule(r, &format!("{at}.blacklist[{}]", i + 1), true)?;
            if pc.mac_only && rule.is_ip() {
                bail!(
                    "{at}.blacklist[{}]: mac_only port cannot have IP rules",
                    i + 1
                );
            }
            if rule.expires_at.is_some_and(|t| t <= now) {
                warnings.push(format!("{at}: {EXPIRED_WARNING} {}", rule.value()));
                continue;
            }
            if !pc.blacklist.iter().any(|x| x.value() == rule.value()) {
                pc.blacklist.push(rule);
            }
        }
        if protected_ports.contains(&port) && effective != Mode::Allow {
            warnings.push(format!(
                "{at}: protected port mode is {effective}, reset to allow"
            ));
            if !pc.whitelist.is_empty() {
                warnings.push(format!("{at}: whitelist of protected port dropped"));
                pc.whitelist.clear();
            }
            mode = Some(Mode::Allow);
            pc.mode = mode;
        }
        if pc.mode.unwrap_or(default_mode) != Mode::Deny && pc.mac_only {
            warnings.push(format!("{at}: mac_only disabled for non-deny mode"));
            pc.mac_only = false;
        }
        if let Some(rs) = rp.sampling {
            if pc.mode.unwrap_or(default_mode) == Mode::Monitor {
                pc.sampling = Some(SampleCtl {
                    enabled: rs.enabled.unwrap_or(true),
                    rate: rs.rate,
                });
            } else {
                warnings.push(format!("{at}: sampling ignored for non-monitor mode"));
            }
        }
        ports.insert(port, pc);
    }

    let server = match raw.server {
        Some(s) => {
            let lower = s.url.to_ascii_lowercase();
            if !(lower.starts_with("ws://") || lower.starts_with("wss://")) {
                bail!("server.url: must start with ws:// or wss://");
            }
            Some(ServerConfig {
                url: s.url,
                insecure: s.insecure,
            })
        }
        None => None,
    };

    let egress = parse_egress(raw.egress.unwrap_or_default())?;

    let config = Config {
        default_mode,
        protected_ports,
        log_level,
        socket: raw
            .socket
            .unwrap_or_else(|| "/run/portguard/portguard.sock".into()),
        read_group: raw.read_group.unwrap_or_else(|| "portguard".into()),
        admin_group: raw.admin_group.unwrap_or_else(|| "portguard-admin".into()),
        gateway_macs,
        sample,
        ports,
        server,
        egress,
    };
    Ok((config, warnings))
}

fn parse_egress(re: RawEgress) -> Result<EgressConfig> {
    let mut e = EgressConfig::default();
    if let Some(b) = re.enabled {
        e.enabled = b;
    }
    let dur = |s: &str, at: &str| -> Result<humantime::Duration> {
        let d = humantime::Duration::from_str(s)
            .map_err(|err| anyhow!("{at}: invalid duration {s:?}: {err}"))?;
        if d.as_secs() == 0 {
            bail!("{at}: must be at least 1s");
        }
        Ok(d)
    };
    if let Some(s) = re.ssh_window {
        e.ssh_window = dur(&s, "egress.ssh_window")?;
    }
    if let Some(n) = re.ssh_threshold {
        if n == 0 {
            bail!("egress.ssh_threshold: must be greater than 0");
        }
        e.ssh_threshold = n;
    }
    if let Some(s) = re.long_conn {
        e.long_conn = dur(&s, "egress.long_conn")?;
    }
    for (i, s) in re.allow.iter().enumerate() {
        let n = Net::from_str(s).map_err(|err| anyhow!("egress.allow[{}]: {err}", i + 1))?;
        if !e.allow.contains(&n) {
            e.allow.push(n);
        }
    }
    Ok(e)
}

impl Config {
    /// Effective mode of a port: protected ports are always `allow`,
    /// configured ports use their own mode, others use `default_mode`.
    pub fn port_mode(&self, port: u16) -> Mode {
        if self.protected_ports.contains(&port) {
            return Mode::Allow;
        }
        self.ports
            .get(&port)
            .and_then(|p| p.mode)
            .unwrap_or(self.default_mode)
    }
}

fn to_raw_rule(r: &Rule) -> RawRule {
    RawRule {
        ip: r.ip.map(|n| n.to_string()),
        mac: r.mac.map(|m| m.to_string()),
        comment: r.comment.clone(),
        expires_at: r
            .expires_at
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    }
}

/// Serialize the config to YAML text (comments are not preserved).
pub fn to_yaml(c: &Config) -> Result<String> {
    let ports = c
        .ports
        .iter()
        .map(|(port, p)| {
            let list = |v: &Vec<Rule>| -> Option<Vec<RawRule>> {
                (!v.is_empty()).then(|| v.iter().map(to_raw_rule).collect())
            };
            let raw = RawPort {
                mode: p.mode.map(|m| m.to_string()),
                mac_only: p.mac_only,
                whitelist: list(&p.whitelist),
                blacklist: list(&p.blacklist),
                sampling: p.sampling.map(|s| RawSampling {
                    enabled: Some(s.enabled),
                    rate: s.rate,
                }),
            };
            (*port, raw)
        })
        .collect();
    let raw = RawConfig {
        default_mode: Some(c.default_mode.to_string()),
        protected_ports: Some(c.protected_ports.clone()),
        log_level: Some(c.log_level.clone()),
        socket: Some(c.socket.clone()),
        read_group: Some(c.read_group.clone()),
        admin_group: Some(c.admin_group.clone()),
        gateway_macs: c.gateway_macs.iter().map(|m| m.to_string()).collect(),
        sample: Some(RawSample {
            max_sources_per_port: Some(c.sample.max_sources_per_port),
            max_age: Some(c.sample.max_age.to_string()),
            rate: Some(c.sample.rate),
            access_rate: Some(c.sample.access_rate),
        }),
        ports,
        server: c.server.as_ref().map(|s| RawServer {
            url: s.url.clone(),
            insecure: s.insecure,
        }),
        egress: Some(RawEgress {
            enabled: Some(c.egress.enabled),
            ssh_window: Some(c.egress.ssh_window.to_string()),
            ssh_threshold: Some(c.egress.ssh_threshold),
            long_conn: Some(c.egress.long_conn.to_string()),
            allow: c.egress.allow.iter().map(|n| n.to_string()).collect(),
        }),
    };
    Ok(serde_yaml::to_string(&raw)?)
}

/// Atomically write the config back: temp file in the same directory,
/// fsync, then rename. If `expected_sha256` is given and the file on disk
/// no longer matches (manual edit without reload), refuse to overwrite.
/// Returns the SHA-256 of the newly written file.
pub fn save(path: &Path, c: &Config, expected_sha256: Option<&str>) -> Result<String> {
    if let Some(expected) = expected_sha256 {
        if path.exists() && file_sha256(path)? != expected {
            bail!("config file was edited manually without reload, run pgctl reload first");
        }
    }
    let text = to_yaml(c)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("create directory {}", dir.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("invalid config path"))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        // Set 0600 permissions when server is configured
        if c.server.is_some() {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    Ok(sha256_hex(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> chrono::DateTime<chrono::Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    const SAMPLE: &str = r#"
default_mode: monitor
gateway_macs: [00:00:5E:00:01:01]
sample: { max_sources_per_port: 10, max_age: 1h, rate: 0 }
ports:
  22:
    mode: allow
    blacklist:
      - ip: 203.0.113.7
        expires_at: 2026-12-10T00:00:00Z
      - ip: 203.0.113.8
        expires_at: 2026-12-01T00:00:00Z
  3306:
    mode: deny
    whitelist:
      - ip: 192.168.1.10
        comment: app
      - ip: 10.0.0.0/24
      - mac: aa:bb:cc:dd:ee:ff
  5900:
    mode: deny
    mac_only: true
    whitelist: [{ mac: 11:22:33:44:55:66 }]
"#;

    #[test]
    fn parse_sample_and_drop_expired() {
        let (c, w) = parse(SAMPLE, now()).unwrap();
        assert_eq!(c.default_mode, Mode::Monitor);
        assert_eq!(c.protected_ports, vec![22]);
        assert_eq!(c.gateway_macs[0].to_string(), "00:00:5e:00:01:01");
        assert_eq!(c.sample.rate, 0);
        assert_eq!(c.ports[&22].blacklist.len(), 1);
        assert_eq!(c.ports[&3306].whitelist.len(), 3);
        assert!(c.ports[&5900].mac_only);
        assert_eq!(w.len(), 1);
        assert_eq!(c.port_mode(80), Mode::Monitor);
    }

    #[test]
    fn validation_errors() {
        let bad = [
            "ports: {80: {mode: deny, blacklist: [{ip: 1.2.3.4}]}}",
            "ports: {80: {mode: allow, whitelist: [{ip: 1.2.3.4}]}}",
            "ports: {80: {whitelist: [{ip: 1.2.3.4}]}}",
            "ports: {80: {mode: deny, whitelist: [], blacklist: []}}",
            "ports: {80: {mode: deny, mac_only: true, whitelist: [{ip: 1.2.3.4}]}}",
            "ports: {80: {mode: deny, whitelist: [{ip: 1.2.3.4, mac: aa:bb:cc:dd:ee:ff}]}}",
            "ports: {80: {mode: deny, whitelist: [{}]}}",
            "ports: {80: {mode: deny, whitelist: [{ip: 1.2.3.4, expires_at: 2027-01-01T00:00:00Z}]}}",
            "ports: {80: {mode: bogus}}",
            "unknown_key: 1",
        ];
        for b in bad {
            assert!(parse(b, now()).is_err(), "should fail: {b}");
        }
    }

    #[test]
    fn protected_port_forced_allow() {
        let (c, w) = parse(
            "ports: {22: {mode: deny, whitelist: [{ip: 1.2.3.4}]}}",
            now(),
        )
        .unwrap();
        assert_eq!(c.ports[&22].mode, Some(Mode::Allow));
        assert!(c.ports[&22].whitelist.is_empty());
        assert_eq!(w.len(), 2);
        let (c, _) = parse("default_mode: deny", now()).unwrap();
        assert_eq!(c.port_mode(22), Mode::Allow);
        assert_eq!(c.port_mode(80), Mode::Deny);
    }

    #[test]
    fn save_roundtrip_and_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let (c, _) = parse(SAMPLE, now()).unwrap();
        let h1 = save(&path, &c, None).unwrap();
        assert_eq!(file_sha256(&path).unwrap(), h1);
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.sha256, h1);
        assert_eq!(
            loaded.config.ports[&3306].whitelist,
            c.ports[&3306].whitelist
        );
        assert_eq!(loaded.config.sample.max_age.to_string(), "1h");
        // Same hash: write allowed.
        let h2 = save(&path, &c, Some(&h1)).unwrap();
        // Manual edit: write refused.
        fs::write(&path, "default_mode: deny\n").unwrap();
        assert!(save(&path, &c, Some(&h2)).is_err());
    }

    const REMOTE: &str = r#"
server: { url: "wss://pg.example.com/ws" }
ports:
  8080:
    mode: monitor
    sampling: { enabled: false }
  9090:
    mode: monitor
    sampling: { rate: 50 }
  3306:
    mode: deny
    sampling: { rate: 10 }
    whitelist: [{ ip: 10.0.0.1 }]
"#;

    #[test]
    fn parse_server_and_sampling() {
        let (c, w) = parse(REMOTE, now()).unwrap();
        let s = c.server.as_ref().unwrap();
        assert_eq!(s.url, "wss://pg.example.com/ws");
        assert!(!s.insecure);
        assert_eq!(
            c.ports[&8080].sampling,
            Some(SampleCtl {
                enabled: false,
                rate: None
            })
        );
        assert_eq!(
            c.ports[&9090].sampling,
            Some(SampleCtl {
                enabled: true,
                rate: Some(50)
            })
        );
        // Dropped with a warning on a non-monitor port.
        assert_eq!(c.ports[&3306].sampling, None);
        assert!(w.iter().any(|w| w.contains("sampling ignored")), "{w:?}");
    }

    #[test]
    fn server_validation() {
        let bad = [
            "server: { url: \"https://x/ws\" }",
            "server: { url: \"wss://x/ws\", token: t }",
            "server: { url: \"wss://x/ws\", extra: 1 }",
            "ports: {80: {mode: monitor, sampling: {bogus: 1}}}",
        ];
        for b in bad {
            assert!(parse(b, now()).is_err(), "should fail: {b}");
        }
        let (c, _) = parse("server: { url: \"WS://x/ws\", insecure: true }", now()).unwrap();
        assert!(c.server.unwrap().insecure);
    }

    #[test]
    fn save_server_mode_0600_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let (c, _) = parse(REMOTE, now()).unwrap();
        save(&path, &c, None).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.config.server, c.server);
        assert_eq!(loaded.config.ports[&8080].sampling, c.ports[&8080].sampling);
        assert_eq!(loaded.config.ports[&9090].sampling, c.ports[&9090].sampling);
    }

    #[test]
    fn parse_egress_defaults_and_values() {
        let (c, _) = parse("", now()).unwrap();
        assert_eq!(c.egress, EgressConfig::default());
        let (c, _) = parse(
            "egress: { enabled: false, ssh_window: 2m, ssh_threshold: 3, long_conn: 30m, \
             allow: [203.0.113.0/24, 198.51.100.7, 203.0.113.9/24] }",
            now(),
        )
        .unwrap();
        let e = &c.egress;
        assert!(!e.enabled);
        assert_eq!(e.ssh_window.as_secs(), 120);
        assert_eq!(e.ssh_threshold, 3);
        assert_eq!(e.long_conn.as_secs(), 1800);
        let allow: Vec<String> = e.allow.iter().map(|n| n.to_string()).collect();
        assert_eq!(allow, ["203.0.113.0/24", "198.51.100.7"]);
    }

    #[test]
    fn egress_validation() {
        let bad = [
            "egress: { ssh_threshold: 0 }",
            "egress: { ssh_window: 0s }",
            "egress: { long_conn: soon }",
            "egress: { allow: [10.0.0.0/33] }",
            "egress: { bogus: 1 }",
        ];
        for b in bad {
            assert!(parse(b, now()).is_err(), "should fail: {b}");
        }
    }

    #[test]
    fn save_egress_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let (c, _) = parse("egress: { long_conn: 2h, allow: [198.51.100.0/24] }", now()).unwrap();
        save(&path, &c, None).unwrap();
        assert_eq!(load(&path).unwrap().config.egress, c.egress);
    }
}

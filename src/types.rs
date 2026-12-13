//! Core value types shared by the daemon and CLI: mode, MAC, IPv4 net.

use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Port mode, see PRD 2.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Deny,
    Allow,
    Monitor,
}

impl Mode {
    /// `deny` uses a whitelist; `allow` / `monitor` use a blacklist.
    pub fn uses_whitelist(self) -> bool {
        self == Mode::Deny
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Deny => "deny",
            Mode::Allow => "allow",
            Mode::Monitor => "monitor",
        })
    }
}

impl FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "deny" => Ok(Mode::Deny),
            "allow" => Ok(Mode::Allow),
            "monitor" => Ok(Mode::Monitor),
            _ => Err(format!(
                "invalid mode {s:?}, expected deny / allow / monitor"
            )),
        }
    }
}

/// Ethernet MAC address, displayed lowercase `aa:bb:cc:dd:ee:ff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl FromStr for Mac {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("invalid MAC address {s:?}");
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(err());
        }
        let mut out = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            if p.len() != 2 {
                return Err(err());
            }
            out[i] = u8::from_str_radix(p, 16).map_err(|_| err())?;
        }
        Ok(Mac(out))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// IPv4 address or CIDR. A bare IP is stored as /32 and displayed without
/// the prefix. Host bits are cleared (`10.0.0.5/24` becomes `10.0.0.0/24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Net(pub Ipv4Net);

impl Net {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.0.contains(&ip)
    }

    /// Inclusive address range as integers.
    pub fn range(&self) -> (u32, u32) {
        (u32::from(self.0.network()), u32::from(self.0.broadcast()))
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        let (a1, b1) = self.range();
        let (a2, b2) = other.range();
        a1 <= b2 && a2 <= b1
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.prefix_len() == 32 {
            write!(f, "{}", self.0.addr())
        } else {
            write!(f, "{}", self.0)
        }
    }
}

impl FromStr for Net {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.contains(':') {
            return Err(format!(
                "{s:?} is not an IPv4 address, only IPv4 is supported"
            ));
        }
        let net = if s.contains('/') {
            s.parse::<Ipv4Net>()
                .map_err(|_| format!("invalid IPv4 CIDR {s:?}"))?
        } else {
            let ip: Ipv4Addr = s
                .parse()
                .map_err(|_| format!("invalid IPv4 address {s:?}"))?;
            Ipv4Net::new(ip, 32).unwrap()
        };
        Ok(Net(net.trunc()))
    }
}

impl Serialize for Net {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A single whitelist/blacklist rule: either IP or MAC, optional comment, optional expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub ip: Option<Net>,
    pub mac: Option<Mac>,
    pub comment: Option<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl Rule {
    pub fn is_ip(&self) -> bool {
        self.ip.is_some()
    }

    pub fn is_mac(&self) -> bool {
        self.mac.is_some()
    }

    pub fn value(&self) -> String {
        if let Some(ip) = self.ip {
            ip.to_string()
        } else if let Some(mac) = self.mac {
            mac.to_string()
        } else {
            unreachable!()
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ip) = self.ip {
            write!(f, "{}", ip)?;
            if let Some(ref comment) = self.comment {
                write!(f, " ({})", comment)?;
            }
        } else if let Some(mac) = self.mac {
            write!(f, "{}", mac)?;
            if let Some(ref comment) = self.comment {
                write!(f, " ({})", comment)?;
            }
        }
        if let Some(exp) = self.expires_at {
            write!(f, " [expires: {}]", exp.to_rfc3339())?;
        }
        Ok(())
    }
}

/// Port configuration for a single port.
#[derive(Debug, Clone, Default)]
pub struct PortConfig {
    pub mode: Option<Mode>,
    pub mac_only: bool,
    pub whitelist: Vec<Rule>,
    pub blacklist: Vec<Rule>,
    /// Sampling configuration for monitor ports. None means use sample.rate.
    /// This is set by remote sync; runtime overrides from pgctl take precedence.
    pub sampling: Option<SampleCtl>,
}

/// Full configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub default_mode: Mode,
    pub protected_ports: Vec<u16>,
    pub log_level: String,
    pub socket: String,
    pub read_group: String,
    pub admin_group: String,
    pub gateway_macs: Vec<Mac>,
    pub sample: SampleConfig,
    pub ports: std::collections::BTreeMap<u16, PortConfig>,
    /// Remote management server; `None` disables the remote client.
    pub server: Option<ServerConfig>,
    pub egress: EgressConfig,
}

/// Sampling setting of one monitor port. `rate: None` uses `sample.rate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleCtl {
    pub enabled: bool,
    pub rate: Option<u32>,
}

impl Default for SampleCtl {
    fn default() -> Self {
        Self {
            enabled: true,
            rate: None,
        }
    }
}

/// Remote management server connection settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// `ws://` or `wss://` URL.
    pub url: String,
    /// Skip TLS certificate verification (self-signed servers).
    pub insecure: bool,
}

/// Sampling configuration.
#[derive(Debug, Clone)]
pub struct SampleConfig {
    pub max_sources_per_port: usize,
    pub max_age: humantime::Duration,
    pub rate: u32,
    /// Packets per second for access event sampling. 0 disables access logging.
    pub access_rate: u32,
}

impl Default for SampleConfig {
    fn default() -> Self {
        SampleConfig {
            max_sources_per_port: 1000,
            max_age: humantime::Duration::from_str("7d").unwrap(),
            rate: 100,
            access_rate: 5,
        }
    }
}

/// Outbound anomaly detection configuration (alert only, never blocks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressConfig {
    pub enabled: bool,
    /// Sliding window for outbound SSH connection counting.
    pub ssh_window: humantime::Duration,
    /// New connections to one destination within `ssh_window` that raise an alert.
    pub ssh_threshold: u32,
    /// Minimum lifetime of an outbound TCP connection that raises an alert.
    pub long_conn: humantime::Duration,
    /// Extra whitelisted destinations, on top of the built-in private ranges.
    pub allow: Vec<Net>,
}

impl Default for EgressConfig {
    fn default() -> Self {
        EgressConfig {
            enabled: true,
            ssh_window: humantime::Duration::from_str("60s").unwrap(),
            ssh_threshold: 5,
            long_conn: humantime::Duration::from_str("1h").unwrap(),
            allow: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_roundtrip_lowercase() {
        let m: Mac = "AA:BB:cc:DD:ee:0F".parse().unwrap();
        assert_eq!(m.to_string(), "aa:bb:cc:dd:ee:0f");
        assert!("aa:bb:cc:dd:ee".parse::<Mac>().is_err());
        assert!("aa:bb:cc:dd:ee:gg".parse::<Mac>().is_err());
    }

    #[test]
    fn net_parse_and_display() {
        let n: Net = "192.168.1.10".parse().unwrap();
        assert_eq!(n.to_string(), "192.168.1.10");
        let n: Net = "10.0.0.5/24".parse().unwrap();
        assert_eq!(n.to_string(), "10.0.0.0/24");
        assert!(n.contains("10.0.0.200".parse().unwrap()));
        assert!("::1".parse::<Net>().is_err());
        assert!("10.0.0.0/33".parse::<Net>().is_err());
    }

    #[test]
    fn net_overlap() {
        let a: Net = "10.0.0.0/24".parse().unwrap();
        let b: Net = "10.0.0.7".parse().unwrap();
        let c: Net = "10.0.1.0/24".parse().unwrap();
        assert!(a.overlaps(&b));
        assert!(!a.overlaps(&c));
    }
}

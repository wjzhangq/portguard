//! Daemon policy state: the config in effect, its file hash and the backend.
//! Every change goes kernel first, then disk; a failure at any step leaves
//! the previous config live in both places.

use anyhow::{Context, Result};
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::backend::Backend;
use crate::config;
use crate::plan::Plan;
use crate::proto::{coded, ErrorCode};
use crate::types::Config;
pub use crate::types::SampleCtl;

pub struct State<B: Backend> {
    pub path: PathBuf,
    pub config: Config,
    pub sha256: String,
    pub backend: B,
    pub listening: Vec<u16>,
    /// Runtime sampling overrides per port (`pgctl sample ...`), not saved.
    pub sampling: BTreeMap<u16, SampleCtl>,
    /// NFLOG group the daemon is bound to; `None` when sampling is
    /// unavailable, in which case no log rules are installed.
    pub nflog_group: Option<u16>,
    /// The file still holds blacklist entries that were dropped as expired
    /// at load time; the next save removes them.
    pub expired_on_disk: bool,
    /// Whether any successful `backend.apply` since the last
    /// [`Self::take_cleared_counters`] reported that kernel counters were zeroed.
    cleared_counters: bool,
}

fn has_expired(warnings: &[String]) -> bool {
    warnings.iter().any(|w| w.contains(config::EXPIRED_WARNING))
}

/// Plan for `cfg` with the NFLOG group and sampling overrides applied.
/// Precedence (highest wins):
///   1. Runtime sampling overrides (State.sampling from pgctl)
///   2. Config per-port sampling (PortConfig.sampling)
///   3. Global sample.rate from Config.sample
pub fn build_plan(
    cfg: &Config,
    listening: &[u16],
    nflog_group: Option<u16>,
    sampling: &BTreeMap<u16, SampleCtl>,
    now: chrono::DateTime<Utc>,
) -> Result<Plan> {
    let mut plan = Plan::build(cfg, listening, now)?;
    let Some(group) = nflog_group else {
        // No NFLOG group: no sampling and no access logging.
        plan.ports.values_mut().for_each(|pp| {
            pp.sample = None;
            pp.access_rate = None;
        });
        return Ok(plan);
    };
    plan.nflog_group = group;
    // Access events are only useful with a server; a rate of 0 disables them.
    let access_rate =
        (cfg.server.is_some() && cfg.sample.access_rate > 0).then_some(cfg.sample.access_rate);
    for (port, pp) in plan.ports.iter_mut() {
        pp.access_rate = access_rate;
        // Only monitor ports carry a base rate (cfg.sample.rate).
        let Some(rate) = pp.sample else { continue };
        let ctl = sampling
            .get(port)
            .or_else(|| cfg.ports.get(port).and_then(|p| p.sampling.as_ref()));
        if let Some(ctl) = ctl {
            pp.sample = ctl.enabled.then(|| ctl.rate.unwrap_or(rate));
        }
    }
    Ok(plan)
}

impl<B: Backend> State<B> {
    /// Load the config and install it. Returns the state and load warnings.
    /// `nflog_group` is the bound sampling group, `None` disables sampling.
    pub fn start(
        path: PathBuf,
        mut backend: B,
        listening: Vec<u16>,
        nflog_group: Option<u16>,
    ) -> Result<(Self, Vec<String>)> {
        let loaded = config::load(&path)?;
        let plan = build_plan(
            &loaded.config,
            &listening,
            nflog_group,
            &BTreeMap::new(),
            Utc::now(),
        )?;
        backend
            .apply(&plan, Utc::now())
            .context("apply initial rules")?;
        let s = Self {
            path,
            config: loaded.config,
            sha256: loaded.sha256,
            backend,
            listening,
            sampling: BTreeMap::new(),
            nflog_group,
            expired_on_disk: has_expired(&loaded.warnings),
            cleared_counters: false,
        };
        Ok((s, loaded.warnings))
    }

    /// True if any apply since the previous take reported cleared counters.
    pub fn take_cleared_counters(&mut self) -> bool {
        std::mem::take(&mut self.cleared_counters)
    }

    fn apply_plan(&mut self, plan: &Plan, now: chrono::DateTime<Utc>) -> Result<()> {
        let outcome = self
            .backend
            .apply(plan, now)
            .map_err(|e| coded(ErrorCode::Internal, format!("{e:#}")))?;
        self.cleared_counters |= outcome.counters_cleared;
        Ok(())
    }

    /// Apply a change made by `f`: validate, apply to the kernel, then save.
    /// If saving fails (I/O error or the file was edited by hand), the
    /// previous plan is re-applied so kernel and file stay in agreement.
    pub fn commit(&mut self, f: impl FnOnce(&mut Config) -> Result<()>) -> Result<Vec<String>> {
        let mut draft = self.config.clone();
        f(&mut draft)?;
        let now = Utc::now();
        // Round-trip through YAML so commits get exactly the load-time checks.
        let (new, warnings) = config::parse(&config::to_yaml(&draft)?, now)?;
        let plan = build_plan(&new, &self.listening, self.nflog_group, &self.sampling, now)?;
        let old = self.backend.current().cloned();
        self.apply_plan(&plan, now)?;
        let saved = config::save(&self.path, &new, Some(&self.sha256))
            .map_err(|e| coded(ErrorCode::Internal, format!("{e:#}")));
        match saved {
            Ok(sha) => {
                self.config = new;
                self.sha256 = sha;
                self.expired_on_disk = false;
                Ok(warnings)
            }
            Err(e) => {
                if let Some(old) = old {
                    if let Err(r) = self.apply_plan(&old, Utc::now()) {
                        return Err(
                            e.context(format!("rolling back kernel rules also failed: {r:#}"))
                        );
                    }
                }
                Err(e)
            }
        }
    }

    /// Re-read the file. On any error the current policy stays in effect.
    pub fn reload(&mut self) -> Result<Vec<String>> {
        let loaded = config::load(&self.path)?;
        let now = Utc::now();
        let plan = build_plan(
            &loaded.config,
            &self.listening,
            self.nflog_group,
            &self.sampling,
            now,
        )?;
        self.apply_plan(&plan, now)?;
        self.config = loaded.config;
        self.sha256 = loaded.sha256;
        self.expired_on_disk = has_expired(&loaded.warnings);
        Ok(loaded.warnings)
    }

    /// Update the listening port list (new listeners become managed ports).
    pub fn set_listening(&mut self, mut ports: Vec<u16>) -> Result<()> {
        ports.sort_unstable();
        ports.dedup();
        if ports == self.listening {
            return Ok(());
        }
        let now = Utc::now();
        let plan = build_plan(&self.config, &ports, self.nflog_group, &self.sampling, now)?;
        self.apply_plan(&plan, now)?;
        self.listening = ports;
        Ok(())
    }

    /// Change the sampling override of a port and apply it.
    pub fn set_sampling(&mut self, port: u16, ctl: SampleCtl) -> Result<()> {
        let mut sampling = self.sampling.clone();
        sampling.insert(port, ctl);
        let now = Utc::now();
        let plan = build_plan(
            &self.config,
            &self.listening,
            self.nflog_group,
            &sampling,
            now,
        )?;
        self.apply_plan(&plan, now)?;
        self.sampling = sampling;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> chrono::DateTime<Utc> {
        "2026-12-09T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn sampling_precedence() {
        let yaml = r#"
sample: { rate: 5 }
ports:
  80: { mode: monitor }
  81: { mode: monitor, sampling: { enabled: false } }
  82: { mode: monitor, sampling: { rate: 50 } }
  83: { mode: allow }
"#;
        let (cfg, _) = config::parse(yaml, now()).unwrap();
        let none = BTreeMap::new();
        let p = build_plan(&cfg, &[], Some(100), &none, now()).unwrap();
        assert_eq!(p.ports[&80].sample, Some(5));
        assert_eq!(p.ports[&81].sample, None);
        assert_eq!(p.ports[&82].sample, Some(50));
        assert_eq!(p.ports[&83].sample, None);

        // Runtime overrides win over config sampling.
        let mut rt = BTreeMap::new();
        rt.insert(
            81,
            SampleCtl {
                enabled: true,
                rate: None,
            },
        );
        rt.insert(
            82,
            SampleCtl {
                enabled: false,
                rate: None,
            },
        );
        rt.insert(
            83,
            SampleCtl {
                enabled: true,
                rate: Some(1),
            },
        );
        let p = build_plan(&cfg, &[], Some(100), &rt, now()).unwrap();
        assert_eq!(p.ports[&81].sample, Some(5));
        assert_eq!(p.ports[&82].sample, None);
        // Non-monitor ports are never sampled.
        assert_eq!(p.ports[&83].sample, None);

        // No NFLOG group: nothing is sampled.
        let p = build_plan(&cfg, &[], None, &none, now()).unwrap();
        assert!(p.ports.values().all(|pp| pp.sample.is_none()));
    }

    #[test]
    fn access_rate_needs_server_and_group() {
        let base = "ports:\n  80: { mode: allow }\n  81: { mode: deny }\n";
        let server = "server: { url: \"wss://pg.example.com/ws\" }\n";
        let none = BTreeMap::new();
        let rates = |yaml: &str, group: Option<u16>| -> Vec<Option<u32>> {
            let (cfg, _) = config::parse(yaml, now()).unwrap();
            let p = build_plan(&cfg, &[], group, &none, now()).unwrap();
            p.ports.values().map(|pp| pp.access_rate).collect()
        };

        // Default rate applies to every port kind.
        let with_server = format!("{server}{base}");
        assert!(rates(&with_server, Some(100)).iter().all(|r| *r == Some(5)));
        // Configured rate is used as is.
        let custom = format!("{server}sample: {{ access_rate: 20 }}\n{base}");
        assert!(rates(&custom, Some(100)).iter().all(|r| *r == Some(20)));
        // Disabled without a server, without a group, or with rate 0.
        assert!(rates(base, Some(100)).iter().all(Option::is_none));
        assert!(rates(&with_server, None).iter().all(Option::is_none));
        let off = format!("{server}sample: {{ access_rate: 0 }}\n{base}");
        assert!(rates(&off, Some(100)).iter().all(Option::is_none));
    }
}

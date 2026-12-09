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
use crate::types::Config;

pub struct State<B: Backend> {
    pub path: PathBuf,
    pub config: Config,
    pub sha256: String,
    pub backend: B,
    pub listening: Vec<u16>,
    /// Runtime sampling overrides per port (`pgctl sample ...`), not saved.
    pub sampling: BTreeMap<u16, SampleCtl>,
    /// The file still holds blacklist entries that were dropped as expired
    /// at load time; the next save removes them.
    pub expired_on_disk: bool,
}

fn has_expired(warnings: &[String]) -> bool {
    warnings.iter().any(|w| w.contains(config::EXPIRED_WARNING))
}

/// Sampling override of one monitor port. `rate: None` uses `sample.rate`.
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

/// Plan for `cfg` with the sampling overrides applied.
pub fn build_plan(
    cfg: &Config,
    listening: &[u16],
    sampling: &BTreeMap<u16, SampleCtl>,
    now: chrono::DateTime<Utc>,
) -> Result<Plan> {
    let mut plan = Plan::build(cfg, listening, now)?;
    for (port, pp) in plan.ports.iter_mut() {
        if let (Some(rate), Some(ctl)) = (pp.sample, sampling.get(port)) {
            pp.sample = ctl.enabled.then(|| ctl.rate.unwrap_or(rate));
        }
    }
    Ok(plan)
}

impl<B: Backend> State<B> {
    /// Load the config and install it. Returns the state and load warnings.
    pub fn start(
        path: PathBuf,
        mut backend: B,
        listening: Vec<u16>,
    ) -> Result<(Self, Vec<String>)> {
        let loaded = config::load(&path)?;
        let plan = Plan::build(&loaded.config, &listening, Utc::now())?;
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
            expired_on_disk: has_expired(&loaded.warnings),
        };
        Ok((s, loaded.warnings))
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
        let plan = build_plan(&new, &self.listening, &self.sampling, now)?;
        let old = self.backend.current().cloned();
        self.backend.apply(&plan, now)?;
        match config::save(&self.path, &new, Some(&self.sha256)) {
            Ok(sha) => {
                self.config = new;
                self.sha256 = sha;
                self.expired_on_disk = false;
                Ok(warnings)
            }
            Err(e) => {
                if let Some(old) = old {
                    if let Err(r) = self.backend.apply(&old, Utc::now()) {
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
        let plan = build_plan(&loaded.config, &self.listening, &self.sampling, now)?;
        self.backend.apply(&plan, now)?;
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
        let plan = build_plan(&self.config, &ports, &self.sampling, now)?;
        self.backend.apply(&plan, now)?;
        self.listening = ports;
        Ok(())
    }

    /// Change the sampling override of a port and apply it.
    pub fn set_sampling(&mut self, port: u16, ctl: SampleCtl) -> Result<()> {
        let mut sampling = self.sampling.clone();
        sampling.insert(port, ctl);
        let now = Utc::now();
        let plan = build_plan(&self.config, &self.listening, &sampling, now)?;
        self.backend.apply(&plan, now)?;
        self.sampling = sampling;
        Ok(())
    }
}

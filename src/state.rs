//! Daemon policy state: the config in effect, its file hash and the backend.
//! Every change goes kernel first, then disk; a failure at any step leaves
//! the previous config live in both places.

use anyhow::{Context, Result};
use chrono::Utc;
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
        backend.apply(&plan, Utc::now()).context("apply initial rules")?;
        let s = Self {
            path,
            config: loaded.config,
            sha256: loaded.sha256,
            backend,
            listening,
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
        let plan = Plan::build(&new, &self.listening, now)?;
        let old = self.backend.current().cloned();
        self.backend.apply(&plan, now)?;
        match config::save(&self.path, &new, Some(&self.sha256)) {
            Ok(sha) => {
                self.config = new;
                self.sha256 = sha;
                Ok(warnings)
            }
            Err(e) => {
                if let Some(old) = old {
                    if let Err(r) = self.backend.apply(&old, Utc::now()) {
                        return Err(e.context(format!("rolling back kernel rules also failed: {r:#}")));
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
        let plan = Plan::build(&loaded.config, &self.listening, now)?;
        self.backend.apply(&plan, now)?;
        self.config = loaded.config;
        self.sha256 = loaded.sha256;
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
        let plan = Plan::build(&self.config, &ports, now)?;
        self.backend.apply(&plan, now)?;
        self.listening = ports;
        Ok(())
    }
}

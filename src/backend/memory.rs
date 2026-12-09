use anyhow::{bail, Result};
use chrono::{DateTime, Utc};

use super::Backend;
use crate::plan::Plan;

/// In-memory backend for tests. Set `fail` to make the next applies fail.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    pub applied: Option<Plan>,
    pub fail: bool,
    pub applies: usize,
}

impl Backend for MemoryBackend {
    fn apply(&mut self, plan: &Plan, _now: DateTime<Utc>) -> Result<()> {
        if self.fail {
            bail!("memory backend: injected failure");
        }
        self.applied = Some(plan.clone());
        self.applies += 1;
        Ok(())
    }

    fn destroy(&mut self) -> Result<()> {
        self.applied = None;
        Ok(())
    }

    fn current(&self) -> Option<&Plan> {
        self.applied.as_ref()
    }
}

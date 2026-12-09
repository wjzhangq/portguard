use anyhow::{bail, Result};
use chrono::{DateTime, Utc};

use super::{ApplyOutcome, Backend};
use crate::plan::Plan;

/// In-memory backend for tests. Set `fail` to make the next applies fail.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    pub applied: Option<Plan>,
    pub fail: bool,
    pub applies: usize,
    /// When true, the next same-shape apply reports `counters_cleared`
    /// (simulates incremental update falling back to a full table replace).
    pub force_full_replace: bool,
}

impl Backend for MemoryBackend {
    fn apply(&mut self, plan: &Plan, _now: DateTime<Utc>) -> Result<ApplyOutcome> {
        if self.fail {
            bail!("memory backend: injected failure");
        }
        let same = self.applied.as_ref().is_some_and(|c| c.same_shape(plan));
        let force = std::mem::take(&mut self.force_full_replace);
        let counters_cleared = !same || force;
        self.applied = Some(plan.clone());
        self.applies += 1;
        Ok(ApplyOutcome { counters_cleared })
    }

    fn destroy(&mut self) -> Result<()> {
        self.applied = None;
        Ok(())
    }

    fn current(&self) -> Option<&Plan> {
        self.applied.as_ref()
    }
}

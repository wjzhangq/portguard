//! Where a `Plan` gets applied. `NftBackend` talks to the kernel;
//! `MemoryBackend` records plans so policy logic is testable without root.

use anyhow::Result;
use chrono::{DateTime, Utc};

use crate::plan::Plan;

mod memory;
mod nft;

pub use memory::MemoryBackend;
pub use nft::{
    diff_batch, full_batch, read_counters, ChainCounters, NftBackend, LOG_PREFIX,
    TABLE,
};

/// Result of a successful [`Backend::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// True when the apply replaced the table in a way that zeroed kernel
    /// counters (full replace). Callers must fold pre-apply counters into
    /// their running totals so `pgctl stats` stays continuous.
    pub counters_cleared: bool,
}

pub trait Backend {
    /// Make the kernel match `plan`. On error the previously applied state
    /// must still be in effect (no half-applied policy).
    fn apply(&mut self, plan: &Plan, now: DateTime<Utc>) -> Result<ApplyOutcome>;
    /// Remove everything this backend installed.
    fn destroy(&mut self) -> Result<()>;
    /// The last successfully applied plan.
    fn current(&self) -> Option<&Plan>;
}

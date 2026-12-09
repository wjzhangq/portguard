//! portguard: nftables-based IPv4 inbound port access control.
//!
//! The daemon (`portguard`) owns the `ip portguard` nftables table and
//! serves the CLI (`pgctl`) over a Unix socket. See `prd.md` for the spec.

pub mod backend;
pub mod config;
pub mod install;
pub mod netlink;
pub mod plan;
pub mod state;
pub mod types;

//! portguard: nftables-based IPv4 inbound port access control.
//!
//! The daemon (`portguard`) owns the `ip portguard` nftables table and
//! serves the CLI (`pgctl`) over a Unix socket. See `prd.md` for the spec.

pub mod access;
pub mod auth;
pub mod backend;
pub mod config;
pub mod conntrack;
pub mod daemon;
pub mod egress;
pub mod install;
pub mod metrics;
pub mod netlink;
pub mod nflog;
pub mod ops;
pub mod plan;
pub mod procfs;
pub mod proto;
pub mod remote;
pub mod rule_hits;
pub mod samples;
pub mod state;
pub mod types;

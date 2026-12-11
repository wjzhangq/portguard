//! Remote management protocol client.
//! Connects out to a management server via WebSocket and implements protocol.md v1.

pub mod client;
pub mod http;
pub mod link;
pub mod msg;
pub mod policy;
pub mod ssh;
pub mod store;
pub mod upgrade;

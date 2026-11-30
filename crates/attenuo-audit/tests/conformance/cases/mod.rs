//! The cases, by concern. Each is `pub fn name(f: &dyn Factory)`; `main.rs` lists them.

pub mod approvals;
pub mod audit_chain;
pub mod labels;
pub mod leases;
pub mod limits;
pub mod outbox;
pub mod pending_records;
pub mod race;
pub mod replay;
pub mod run_state;
pub mod selectors;
pub mod signed_log;
pub mod spans;
pub mod two_handles;
pub mod windows;

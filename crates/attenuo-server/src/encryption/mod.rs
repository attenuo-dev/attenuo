//! Customer-held encryption keys in the server (ADR-0040): the key ring of each tenant.
//!
//! **Not reachable yet.** `[encryption]` is refused at start
//! ([`crate::config::EncryptionSection::refuse_at_start`]) until plan PR 7 turns sealing on.
//! Only the tests start a server that has it.
//!
//! The section, the key it names (the KEK) and the check of a stored key with it are in
//! `attenuo-encryption`, which the offline commands use without a server.
//!
//! The parts:
//!
//! - [`ring::KeyRing`]: one tenant's keys. It makes a data key (DEK) at the first seal of the
//!   process, and its timer keeps one spare made ahead of need (so a process that runs the
//!   timer makes a spare DEK even if it seals nothing, at most one per half
//!   `dek_max_age_seconds` per node name). It makes an index key per epoch, retires keys at
//!   their limits, drops every key the key service cannot give back past the cache's bound,
//!   and reads keys back from their rows to open what they sealed, each checked against the
//!   commitment in the tenant's audit chain.
//! - [`ring::ChainCommitments`]: where the ring finds a key's commitment in the chain.
//! - [`ring::KeyRecord`]: the clear key record (`encryption.dek_created`,
//!   `encryption.index_key_created`) the ring hands out until it is told that the chain holds
//!   it. It goes into the chain before anything sealed under its key.
//! - [`chain_keys::ChainKeys`]: both of these over the audit log.
//! - [`sealer::RingSealer`]: what a store seals, opens and looks up column values with, over
//!   the tenant's ring. It has the records of the ring's keys written to the chain first,
//!   through a [`sealer::KeyRecorder`].
//! - `record_sealer`: the same sealer as the audit log uses it, for whole records.
//! - [`service::Encryption`]: the keys of one running server, what its stores seal with: a ring
//!   for each term, the platform's rows, and the timer's work.
//! - [`rewrap`]: every key of the tenant wrapped again with the newest version of the KEK.
//! - [`measure`]: the metrics.
//! - [`outage`]: when the keys cannot be used: the state, and the records about it.
//! - `run_limits`: whether the keys of the run limits open, asked at a start and a takeover.
//! - [`offline`]: the key, and a key ring, for the commands that turn encryption on and wrap the
//!   keys again on a stopped store.
//! - `restore` (Postgres): which replaced keys the command `store restore-keys` puts back.
//! - [`start`]: which stores and configs a server does not start with. Two of its rules are in
//!   force already: a server without `[encryption]` refuses a store that holds sealed content,
//!   and one where turning encryption on began.
//! - [`of_server`]: what a server keeps of all this while it runs.

pub mod chain_keys;
pub mod measure;
pub mod of_server;
pub mod offline;
pub mod outage;
mod record_sealer;
pub mod restore;
pub mod rewrap;
pub mod ring;
mod run_limits;
pub mod sealer;
pub mod service;
pub mod start;

// Postgres only: the file says so (`#![cfg(feature = "postgres")]`).
#[cfg(test)]
pub(crate) mod cluster_tests;
#[cfg(test)]
mod import_tests;
#[cfg(test)]
mod read_page_tests;
#[cfg(test)]
pub(crate) mod record_sealer_tests;
#[cfg(test)]
mod rewrap_tests;
#[cfg(test)]
mod ring_tests;
#[cfg(test)]
mod ring_value_tests;
#[cfg(test)]
mod sealer_tests;
#[cfg(test)]
mod shown_entry_tests;
#[cfg(test)]
mod start_tests;
#[cfg(test)]
pub(crate) mod store_tests;

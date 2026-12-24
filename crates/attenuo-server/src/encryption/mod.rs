//! Customer-held encryption keys in the server (ADR-0040): the key ring of each tenant.
//!
//! **Not reachable yet.** `[encryption]` is refused at start
//! ([`crate::config::EncryptionSection::refuse_at_start`]) until plan PR 7 turns sealing on,
//! and nothing in the server builds a [`ring::KeyRing`]: its tests build one with a fake key
//! service. The audit writer (plan PR 5) and the lease store (plan PR 6) are its users.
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
//! - [`wrapper::build_wrapper`]: the KEK an `[encryption]` section names.
//! - [`import_check`]: the check of a stored key with a KEK, for a store that is imported and
//!   for an auditor who opens exports offline.

pub mod chain_keys;
pub mod import_check;
mod record_sealer;
pub mod ring;
pub mod sealer;
pub mod wrapper;

#[cfg(test)]
mod import_tests;
#[cfg(test)]
mod read_page_tests;
#[cfg(test)]
pub(crate) mod record_sealer_tests;
#[cfg(test)]
mod ring_tests;
#[cfg(test)]
mod ring_value_tests;
#[cfg(test)]
mod sealer_tests;
#[cfg(test)]
mod shown_entry_tests;
#[cfg(test)]
pub(crate) mod store_tests;

//! Key wrapping for customer-held encryption keys (ADR-0040,
//! `docs/decisions/0040-customer-held-encryption-keys.md`).
//!
//! Stored content is sealed under data keys (DEKs) that attenuo makes. A key encryption key
//! (KEK), held in a local file or in the customer's key management service, wraps each DEK.
//! This crate holds the parts that talk to the KEK, and nothing in attenuo uses it yet:
//!
//! - [`KeyWrapper`]: wrap, unwrap and rewrap a 32-byte key under a KEK, bound to a
//!   [`WrapContext`] (tenant, key id, purpose). Every failure is a [`WrapError`] of one of three
//!   classes ([`ErrorClass`]): the service could not be used, attenuo's own credential was
//!   refused, or this tenant's key was refused. Only the last withdraws keys.
//! - [`FileWrapper`]: the `file` backend. The KEK is 32 random bytes in base64 in a file that
//!   only the server's account can read. The file is read again every `cache_seconds`; a file
//!   that is gone or holds another key is a key-class error.
//! - [`KeyCache`]: unwrapped keys per tenant. A key is used without a call for `cache_seconds`
//!   after its last good call, kept through an outage or a refused credential for at most
//!   `max_unavailable_seconds`, and dropped at once, with every other key of its tenant, on a
//!   key-class error. Both times are measured on a clock that counts while the host is
//!   suspended, and a move of the wall clock by more than the bound drops a key too
//!   ([`Clock`]).
//! - [`process::mark_not_dumpable`]: on Linux, keeps the process's memory out of core dumps
//!   and away from debuggers of the same account.
//!
//! Key bytes are zeroed when dropped and never printed: `Debug` shows `[redacted]`, and no
//! error message holds key bytes or the contents of a key file.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

mod cache;
mod clock;
mod file;
pub mod process;
#[cfg(feature = "testing")]
pub mod testing;
mod wrapper;

pub use cache::{CacheConfig, CacheConfigError, KeyCache, UnwrappedKey};
pub use clock::{Clock, ClockReading, SystemClock};
pub use file::{FileWrapper, MAX_KEY_FILE_BYTES};
pub use wrapper::{
    ContextError, ErrorClass, KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind,
    Wrapped, KEY_LEN, WRAP_AAD_V1,
};

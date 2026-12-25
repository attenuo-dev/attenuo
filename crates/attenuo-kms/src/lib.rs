//! Key wrapping for customer-held encryption keys (ADR-0040,
//! `docs/decisions/0040-customer-held-encryption-keys.md`).
//!
//! Stored content is sealed under data keys (DEKs) that attenuo makes. A key encryption key
//! (KEK), held in a local file or in the customer's key management service, wraps each DEK.
//! This crate holds the parts that talk to the KEK. The server's external signer uses the Vault
//! client; the server's key ring uses the wrappers and the cache, and no running server builds
//! one yet:
//!
//! - [`KeyWrapper`]: wrap, unwrap and rewrap a 32-byte key under a KEK, bound to a
//!   [`WrapContext`] (tenant, key id, purpose). Every failure is a [`WrapError`] of one of three
//!   classes ([`ErrorClass`]): the service could not be used, attenuo's own credential was
//!   refused, or this tenant's key was refused. Only the last withdraws keys.
//! - [`FileWrapper`]: the `file` backend. The KEK is 32 random bytes in base64 in a file
//!   owned by the server's account and open to nobody else, or owned by root and readable
//!   only by its group. The file is read again at every call; a file that is
//!   gone or holds another key is a key-class error. Replace the file atomically (rename).
//! - [`KeyCache`]: unwrapped keys per tenant. A key is used without a call for `cache_seconds`
//!   after its last good call, kept through an outage or a refused credential for at most
//!   `max_unavailable_seconds`, and dropped at once, with every other key of its tenant, on a
//!   key-class error. Both times are measured on a clock that counts while the host is
//!   suspended, and a move of the wall clock by more than the bound drops a key too
//!   ([`Clock`]). The bounds hold only for keys the cache gives out: a caller that keeps a
//!   [`KeyHandle`], or anything derived from its key, across requests uses the key through
//!   [`KeyCache::with_key`], or checks [`KeyCache::is_current`] before each use.
//!   Requests that find the same key due share one call. After the service could not be used,
//!   or refused attenuo's credential, it is left alone for [`RETRY_PAUSE`] for that tenant; an
//!   answer that is not valid pauses only the wrapped key it was for.
//! - [`vault::VaultWrapper`]: the `vault` backend. The KEK is a Transit key in HashiCorp Vault
//!   (1.13 or later) and never leaves it. [`vault::VaultClient`] is the HTTP client under it.
//! - [`ca_file`]: the CA certificates of a `ca_pem_path` file, for a service whose certificate no
//!   public CA signed.
//! - [`process::mark_not_dumpable`]: on Linux, keeps the process's memory out of core dumps
//!   and away from debuggers of the same account. The program calls it once at start.
//!
//! No key is printed: `Debug` shows `[redacted]`, and attenuo writes no key bytes, contents of
//! a key file, token or wrapped key into an error message. Vault's own words are quoted in one,
//! but not when they repeat the start of the token, or of the key a wrapper sent. The heap
//! buffers this crate keeps keys in (the file backend's KEK, the cache's keys, the Vault
//! client's token, request body and answer) are zeroed when dropped. Other copies are not: the
//! buffers of the HTTP and TLS libraries and the pieces an answer arrives in are not zeroed, a
//! key returned by value (the `Zeroizing` array `unwrap` returns) is zeroed where it ends up
//! but may leave copies where it was moved from, `ring`'s key objects and its HKDF intermediate
//! key are not zeroed, and the base64 decoding of the key file does not run in constant time.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

mod blocking;
pub mod ca_file;
mod cache;
mod clock;
mod file;
pub mod net;
pub mod process;
#[cfg(feature = "testing")]
pub mod testing;
pub mod vault;
mod wrapper;

pub use cache::{
    CacheConfig, CacheConfigError, KeyCache, KeyHandle, OwnKey, UnwrappedKey, RETRY_PAUSE,
};
pub use clock::{Clock, ClockReading, SystemClock};
#[cfg(feature = "testing")]
pub use file::BeforeRead;
pub use file::{read_private_file, FileWrapper, MAX_KEY_FILE_BYTES};
pub use wrapper::{
    ContextError, ErrorClass, KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind,
    Wrapped, KEY_LEN, WRAP_AAD_V1,
};

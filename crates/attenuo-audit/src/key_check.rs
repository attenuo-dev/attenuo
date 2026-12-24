//! The check of a key row against the KEK that will have to unwrap it, for a command that
//! moves an encrypted store (ADR-0040 section 8, plan PR 8): `attenuo store import` asks it of
//! every key row before it writes anything.
//!
//! This crate stores wrapped keys and knows no key service. The server crate implements
//! [`KeyCheck`] over the KEK its config names, and gives it to the import.
//!
//! A [`KeyRefusal`] says what is wrong with the key in words of its own, with the fixed name of
//! the cause. It holds no key bytes, and no text of the key service: the caller puts the tenant
//! and the key's id beside it.

use std::time::Instant;

use attenuo_core::TenantId;

use crate::key_rows::KeyRow;

/// Unwraps a stored key with the KEK of the store the row goes to, and holds the key to the
/// row's commitment.
pub trait KeyCheck: Send + Sync {
    /// Unwrap the key of `row`, a key row of `tenant`, and check that it is the key the row's
    /// commitment names. The key is dropped before this returns. `deadline` is the end of the
    /// caller's whole check: one call may have a shorter time of its own, and never a longer one.
    ///
    /// It may call a key service: call it with no transaction open on the store that is
    /// written, and with no lock held that anybody else waits for.
    ///
    /// # Errors
    ///
    /// A [`KeyRefusal`] when the row is of another KEK, does not unwrap, or holds another key
    /// than its commitment names, and when the key service gave no answer.
    fn check(&self, tenant: &TenantId, row: &KeyRow, deadline: Instant) -> Result<(), KeyRefusal>;
}

/// Why a key row is not usable with a KEK. The sentence goes after the key's id and tenant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyRefusal {
    /// The row names another KEK (another backend, or another reference) than this one, and
    /// this one does not unwrap the key. A row with another reference whose key unwraps is no
    /// refusal: a KEK that was moved or renamed is the same KEK.
    #[error(
        "is wrapped under the KEK `{row_reference}` of backend `{row_backend}`, and the \
         target's KEK, `{reference}` of backend `{backend}`, does not unwrap it (`{cause}`)"
    )]
    OtherKek {
        /// The backend the row names.
        row_backend: String,
        /// The reference the row names.
        row_reference: String,
        /// The backend of the target's KEK.
        backend: String,
        /// The reference of the target's KEK.
        reference: String,
        /// `other_backend`, with which the target's KEK was not asked; else as in
        /// [`KeyRefusal::NotUnwrapped`].
        cause: &'static str,
    },
    /// The KEK does not unwrap the key: it is another KEK under the same reference, the
    /// wrapped key was changed or moved, or the key service refuses the use of the KEK.
    #[error("does not unwrap under the target's KEK (`{cause}`)")]
    NotUnwrapped {
        /// The fixed name of the cause: `unwrap_refused` is about the wrapped key, and
        /// `key_denied`, `key_not_found` and `key_disabled` are about the KEK.
        cause: &'static str,
    },
    /// The key unwraps, and is not the key its row's commitment names.
    #[error("unwraps to another key than its commitment names")]
    OtherKey,
    /// The key service gave no answer on the key, so nothing is known of it.
    #[error(
        "could not be checked: the target's key service did not answer, or refused attenuo's \
         own credential (`{cause}`)"
    )]
    Unavailable {
        /// The fixed name of the cause: `unavailable`, `timeout`, `bad_response` or
        /// `credential_refused`.
        cause: &'static str,
    },
}

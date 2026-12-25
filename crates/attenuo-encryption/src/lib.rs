//! The customer-held key of an attenuo deployment, as its config names it (ADR-0040,
//! `docs/decisions/0040-customer-held-encryption-keys.md`): what a server and an offline command
//! have in common before there is a store or a key ring.
//!
//! - [`section`]: the `[encryption]` section and its checks.
//! - [`wrapper`]: the key encryption key (KEK) of the section, opened now for a command
//!   ([`build_wrapper`]), or at its first use for a server that starts without it
//!   ([`OpeningWrapper`]).
//! - [`mod@key_check`]: the check of a stored key with the KEK, for a store that is imported and for
//!   an auditor who opens exports offline ([`KekCheck`]).
//!
//! There is one reader of the section and one way from it to a key, so no command reads a
//! section in another way than a server does. The crate needs nothing of the server: `attenuo audit verify
//! --open` opens a log with it, `attenuo-audit` and `attenuo-kms`.
//!
//! **No server starts with the section yet** ([`EncryptionSection::refuse_at_start`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

pub mod key_check;
pub mod section;
pub mod wrapper;

pub use key_check::{key_check, KekCheck};
pub use section::{EncryptionBackend, EncryptionSection, EncryptionVaultSection};
pub use wrapper::{build_wrapper, OpeningWrapper};

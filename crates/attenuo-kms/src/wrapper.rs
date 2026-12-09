//! The [`KeyWrapper`] interface, the context a key is wrapped in, and its errors.

use std::fmt;
use std::time::Instant;

use attenuo_core::jcs;
use attenuo_core::tenant::{TenantId, DEFAULT_TENANT, PLATFORM};
use zeroize::Zeroizing;

/// The length of every key this crate wraps: a DEK or an index key.
pub const KEY_LEN: usize = 32;

/// The first element of a wrapped key's associated data.
pub const WRAP_AAD_V1: &str = "attenuo-dek-wrap-v1";

/// The longest key id: 64 characters of `A-Z a-z 0-9 - _`, as in the sealing module.
const MAX_ID_LEN: usize = 64;

/// What a wrapped key is for. It is part of the wrap context, so a key wrapped as one kind
/// never unwraps as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// A data key, which seals records and values.
    Dek,
    /// An index key, which makes keyed tags.
    Index,
}

impl KeyPurpose {
    /// The name stored in a key row's `purpose` column and bound in the associated data.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dek => "dek",
            Self::Index => "index",
        }
    }
}

/// Why a [`WrapContext`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ContextError {
    /// The tenant is not a valid tenant name, `default` or `platform`.
    #[error("invalid tenant name in a key wrap context")]
    Tenant,
    /// The key id is not 1 to 64 of `A-Z a-z 0-9 - _`.
    #[error("invalid key id in a key wrap context")]
    KeyId,
}

/// What a key is wrapped for: its tenant, its id and its purpose. A backend binds all three
/// to the wrapped key (the `file` backend as AES-GCM associated data), so a wrapped key moved
/// to another tenant, id or purpose does not unwrap.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WrapContext {
    tenant: String,
    key_id: String,
    purpose: KeyPurpose,
}

impl WrapContext {
    /// The context of key `key_id` of `tenant`, for `purpose`.
    ///
    /// # Errors
    ///
    /// [`ContextError::Tenant`] for a tenant that is not a valid name, `default` or
    /// `platform`; [`ContextError::KeyId`] for an id that is not 1 to 64 of
    /// `A-Z a-z 0-9 - _`.
    pub fn new(tenant: &str, key_id: &str, purpose: KeyPurpose) -> Result<Self, ContextError> {
        if !(tenant == DEFAULT_TENANT || tenant == PLATFORM || TenantId::parse(tenant).is_ok()) {
            return Err(ContextError::Tenant);
        }
        let id_ok = !key_id.is_empty()
            && key_id.len() <= MAX_ID_LEN
            && key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !id_ok {
            return Err(ContextError::KeyId);
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            key_id: key_id.to_owned(),
            purpose,
        })
    }

    /// The tenant the key belongs to.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The key's id.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// What the key is for.
    pub fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    /// The associated data of a key wrapped by `backend` under KEK version `kek_version`:
    /// the canonical JSON of
    /// `["attenuo-dek-wrap-v1", backend, kek_version, tenant, key_id, purpose]`, the version
    /// as a JSON number. A backend that binds associated data binds all of it, so a wrapped
    /// key does not unwrap as another backend's, another version's, or for another tenant,
    /// id or purpose.
    pub fn associated_data(&self, backend: &str, kek_version: u32) -> Vec<u8> {
        jcs::to_vec(&(
            WRAP_AAD_V1,
            backend,
            kek_version,
            self.tenant.as_str(),
            self.key_id.as_str(),
            self.purpose.as_str(),
        ))
        .expect("strings and a number have a canonical JSON form")
    }
}

/// A key wrapped under a KEK, as a key row stores it: the KEK version that wrapped it and the
/// backend's bytes. It holds no key in the clear.
#[derive(Clone, PartialEq, Eq)]
pub struct Wrapped {
    kek_version: u32,
    blob: Vec<u8>,
}

impl Wrapped {
    /// A wrapped key as read back from a key row.
    pub fn new(kek_version: u32, blob: Vec<u8>) -> Self {
        Self { kek_version, blob }
    }

    /// The version of the KEK that wrapped it (always 1 for the `file` backend).
    pub fn kek_version(&self) -> u32 {
        self.kek_version
    }

    /// The backend's bytes, to store.
    pub fn as_bytes(&self) -> &[u8] {
        &self.blob
    }
}

impl fmt::Debug for Wrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wrapped")
            .field("kek_version", &self.kek_version)
            .field("len", &self.blob.len())
            .finish()
    }
}

/// The three classes of [`WrapError`]. Only [`ErrorClass::Key`] withdraws keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// The key service could not be used. Cached keys are kept within the bound.
    Service,
    /// attenuo's own identity at the key service was refused. That hits every tenant that
    /// uses the same credential, so it is treated like an outage, not a withdrawal: cached
    /// keys are kept within the bound.
    Credential,
    /// This tenant's key was refused, is gone or is disabled. Every cached key of the tenant
    /// is dropped at once.
    Key,
}

impl ErrorClass {
    /// Whether an error of this class withdraws the tenant's cached keys.
    pub fn withdraws_keys(self) -> bool {
        matches!(self, Self::Key)
    }

    /// `service`, `credential` or `key`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Credential => "credential",
            Self::Key => "key",
        }
    }
}

/// What went wrong with a wrap, unwrap or rewrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WrapErrorKind {
    /// Service class: the key service cannot be reached or did not answer usefully, or the
    /// `file` backend cannot read its file for another reason than one of the key class.
    Unavailable,
    /// Service class: the deadline passed. A backend checks the deadline between steps; a
    /// read that hangs in the operating system (a stuck network filesystem) is not
    /// interrupted.
    Timeout,
    /// Service class: the key service answered something that is not a valid answer.
    BadResponse,
    /// Credential class: attenuo's own credential at the key service was refused.
    CredentialRefused,
    /// Key class: the credential works but this key is refused. For the `file` backend, the
    /// file is no longer one attenuo may use (owner, mode, type, size or contents).
    KeyDenied,
    /// Key class: the key is gone. For the `file` backend, the file is missing or now holds
    /// another key.
    KeyNotFound,
    /// Key class: the key exists but is disabled.
    KeyDisabled,
    /// Key class: the wrapped key does not unwrap under this KEK and context (another
    /// tenant, id or purpose, another KEK, or changed bytes).
    UnwrapRefused,
}

impl WrapErrorKind {
    /// The class of this kind.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Unavailable | Self::Timeout | Self::BadResponse => ErrorClass::Service,
            Self::CredentialRefused => ErrorClass::Credential,
            Self::KeyDenied | Self::KeyNotFound | Self::KeyDisabled | Self::UnwrapRefused => {
                ErrorClass::Key
            }
        }
    }

    /// The kind's name, for logs and metrics: `unavailable`, `timeout`, `bad_response`,
    /// `credential_refused`, `key_denied`, `key_not_found`, `key_disabled`,
    /// `unwrap_refused`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::BadResponse => "bad_response",
            Self::CredentialRefused => "credential_refused",
            Self::KeyDenied => "key_denied",
            Self::KeyNotFound => "key_not_found",
            Self::KeyDisabled => "key_disabled",
            Self::UnwrapRefused => "unwrap_refused",
        }
    }
}

impl fmt::Display for WrapErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed wrap, unwrap or rewrap: its kind and a sentence for the operator. The sentence
/// names the backend's key reference and the cause; it never holds key bytes, a token or
/// the contents of a key file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind} ({class} error): {detail}", class = kind.class().as_str())]
pub struct WrapError {
    kind: WrapErrorKind,
    detail: String,
}

impl WrapError {
    /// An error of `kind` with the operator's sentence `detail`. A backend writes `detail`
    /// from fixed text, its key reference and the system's error; never from a key, a token
    /// or what a key file holds.
    pub fn new(kind: WrapErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// What went wrong.
    pub fn kind(&self) -> WrapErrorKind {
        self.kind
    }

    /// The class of what went wrong.
    pub fn class(&self) -> ErrorClass {
        self.kind.class()
    }

    /// The operator's sentence.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// A key encryption key (KEK): it wraps and unwraps 32-byte keys, bound to a [`WrapContext`].
///
/// A backend must tell the three classes of [`WrapError`] apart (see [`ErrorClass`]): a
/// refused credential must never be reported as a refused key, since one expired shared
/// credential would then withdraw every tenant's keys at once.
pub trait KeyWrapper: Send + Sync {
    /// The backend's name: `file`; later `vault`, `aws-kms`, `gcp-kms`.
    fn backend(&self) -> &'static str;

    /// A printable reference to the KEK (a file path, a key name). Holds no secret.
    fn key_ref(&self) -> &str;

    /// Wrap `key` for `ctx`.
    ///
    /// # Errors
    ///
    /// A [`WrapError`] of the class that fits; [`WrapErrorKind::Timeout`] once `deadline`
    /// has passed.
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError>;

    /// Unwrap `wrapped`, which must have been wrapped for `ctx`.
    ///
    /// # Errors
    ///
    /// [`WrapErrorKind::UnwrapRefused`] when it was wrapped for another context or under
    /// another KEK, or was changed; otherwise as [`KeyWrapper::wrap`].
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError>;

    /// Wrap the key inside `wrapped` again, for the same `ctx`, without returning it to the
    /// caller: under the newest version of the KEK where the backend has versions. A backend
    /// with one version (the `file` backend) wraps it again under the same key with a new
    /// nonce. Whether the key is ever in attenuo's memory depends on the backend: the `file`
    /// backend unwraps it in this process.
    ///
    /// # Errors
    ///
    /// As [`KeyWrapper::unwrap`].
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_its_class() {
        use WrapErrorKind as K;
        for k in [K::Unavailable, K::Timeout, K::BadResponse] {
            assert_eq!(k.class(), ErrorClass::Service, "{k}");
        }
        assert_eq!(K::CredentialRefused.class(), ErrorClass::Credential);
        for k in [
            K::KeyDenied,
            K::KeyNotFound,
            K::KeyDisabled,
            K::UnwrapRefused,
        ] {
            assert_eq!(k.class(), ErrorClass::Key, "{k}");
        }
        assert!(ErrorClass::Key.withdraws_keys());
        assert!(!ErrorClass::Credential.withdraws_keys());
        assert!(!ErrorClass::Service.withdraws_keys());
    }

    #[test]
    fn the_context_is_checked_and_bound() {
        let ctx = WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap();
        assert_eq!(
            ctx.associated_data("file", 1),
            br#"["attenuo-dek-wrap-v1","file",1,"acme","dek-1","dek"]"#
        );
        assert_eq!(
            ctx.associated_data("vault", 12),
            br#"["attenuo-dek-wrap-v1","vault",12,"acme","dek-1","dek"]"#
        );
        assert!(WrapContext::new("acme", &"x".repeat(64), KeyPurpose::Dek).is_ok());
        assert!(WrapContext::new("default", "ix_2", KeyPurpose::Index).is_ok());
        assert!(WrapContext::new("platform", "a", KeyPurpose::Index).is_ok());
        assert_eq!(
            WrapContext::new("Not A Tenant", "d", KeyPurpose::Dek),
            Err(ContextError::Tenant)
        );
        for bad in ["", "a b", "a/b", &"x".repeat(65)] {
            assert_eq!(
                WrapContext::new("acme", bad, KeyPurpose::Dek),
                Err(ContextError::KeyId),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_error_text_names_kind_and_class() {
        let e = WrapError::new(WrapErrorKind::CredentialRefused, "the token was refused");
        assert_eq!(
            e.to_string(),
            "credential_refused (credential error): the token was refused"
        );
    }
}

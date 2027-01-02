//! The sign-ins of users at the tools behind attenuo (ADR-0046 section 8): the table
//! `user_connections`, one row per tenant, provider and user, holding the credential the
//! provider gave when the user signed in there.
//!
//! **Nothing uses it yet.** No server makes, reads or lists a connection, and no configuration
//! turns it on. The pages where a user signs in, the use of a credential and the tools of an
//! operator are later steps of the plan (`docs/design/per-user-credentials-plan.md`).
//!
//! **Sealed always.** The credential and the user are stored only sealed under the tenant's
//! customer-held keys (ADR-0040), and the user is found by a keyed tag. There was never a clear
//! row here, so a clear value is refused when it is read, whatever the tenant's
//! `values_sealed_at` says. For a tenant without keys, every method that has to write, find or
//! open such a value fails with [`SealingFault::NotConfigured`], which names `[encryption]`, and
//! writes nothing. The memory store never seals, so it keeps no connection and answers in the
//! same way. The platform has no users of tools and no rows: every method refuses it.
//!
//! **The user** is an issuer and a user key ([`ConnectionUser`]): the key is the claim the
//! identity provider is configured with (`sub`, or `oid`), so it need not be the subject. Its tag
//! covers both, as one JSON array, under a field of its own.
//!
//! **One connection per tenant, provider and user.** A new sign-in replaces an older one as a
//! whole, under a new id. Tags are made per index key, so the row of one user can be stored under
//! an older key, or under one another process just made. Every lookup covers all of them, and
//! `crate::sealed_connections` says how each method holds this while a key is made beside it.
//!
//! **The provider is sealed too.** The column `provider` is clear, for the lookups, and both sealed
//! values name the provider they were made for. Whoever opens a value compares the two, so a row
//! whose column was changed, or that was stored again under another provider's name, is refused
//! ([`SealingFault::Refused`]) and its token never goes to that provider. What is answered with
//! no value opened has the provider of the column, which nothing proves then: a deletion, and a
//! list for a user who does not open.
//!
//! **Changing a row takes its id and version** ([`ConnectionRef`]). The version goes up by one at
//! each change and an id is never used twice, so a caller that read a row, and then refreshed its
//! token, learns whether the row is still the one it read. **Every change counts**, also one that
//! leaves the token as it was: a step that seals a row again under a new key raises the version
//! too. A caller that is told [`ConnectionChange::Changed`] therefore reads the row again and
//! compares the tokens before it drops the one it wanted to store.
//!
//! **A deletion names what went** ([`DeletedConnection`]): the id, the provider and the state of
//! each row, also when it fails after it deleted some. A row that is deleted is named by one call
//! only. An answer to a commit that did not arrive is the exception: rows may be gone then that
//! nobody names. The error says so ([`AuditError::ConnectionsDeletedInPart`], with nothing it
//! knows of), so any other error of a deletion means that nothing was deleted.
//!
//! # Limits
//!
//! - **An older value of the same row opens** (ADR-0040 section 1, "Rollback of a sealed cell").
//!   What a value is bound to is its tenant, table, column and row id, not its version. Whoever
//!   can write the database can put back an older credential of the same row. When the provider
//!   replaces the refresh token at each use, the older one was used: the provider refuses it, and
//!   may end the whole grant, so the user has to sign in again. With a provider that does not
//!   replace it, the older value is as good as the newest. In both cases it is a credential of the
//!   same user, provider and tenant, never one of another.
//! - **So does a whole row that was put back.** Whoever can write the database can store a row of
//!   an older copy again, past the guards or after a deletion: of a user whose connections were
//!   all deleted, or one that was marked for a new sign-in, as connected. Its id, tag and values
//!   belong together, so nothing here tells it from the row it was. Ending the token at the
//!   provider is what ends it for good.
//! - Whoever can write the database past its guards can also delete a row or change its tag, so
//!   that the user's row is not found. A read opens the user too and never gives a row to another
//!   user.
//! - A deleted row is gone from the table. Its sealed text can stay in free pages, in the
//!   write-ahead log and in backups, and opens there with the tenant's key as long as that key
//!   lives.
//! - The credential's token is wiped from memory when it is dropped. Its `data` is not, so no
//!   secret belongs there; nor are the buffers of the parser and of the database's driver, which
//!   see the sealed text only, but for a token with an escaped character, which the parser copies.
//!
//! [`UserConnectionsIn`] is what a store implements. Every method names its tenant and reads or
//! changes only that tenant's rows. The conformance suite runs its cases on each store
//! (`tests/conformance/sealing/connections.rs`, and `cases/user_connections.rs` for a store with
//! no keys).

use std::fmt;

use attenuo_core::TenantId;
use attenuo_token::subject::check_subject;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::{AuditError, SealingFault};
use crate::key_rows::valid_key_id;

/// The schema version that adds the table, in SQLite and in Postgres.
pub(crate) const USER_CONNECTIONS_SCHEMA: u32 = 32;

/// The longest issuer of a user, in bytes.
const MAX_ISSUER: usize = 2048;
/// The largest token, in bytes. Refresh tokens are opaque and differ by provider: those of the
/// large identity providers are up to a few KB.
pub const MAX_CONNECTION_TOKEN: usize = 16 * 1024;
/// The most that is kept beside a token ([`ConnectionCredential::data`]), in bytes of its JSON
/// text.
pub const MAX_CONNECTION_DATA: usize = 8 * 1024;
/// How many levels [`ConnectionCredential::data`] may have: the object itself is one, and each
/// object or array inside another adds one. The parser that reads a stored value back takes 128
/// in all, so what is stored within this limit can be read.
pub const MAX_CONNECTION_DATA_DEPTH: usize = 32;
/// The most connections one page of a list holds, whatever was asked for.
pub const MAX_CONNECTIONS_LISTED: usize = 500;
/// The most connections one call of
/// [`delete_provider_connections`](UserConnectionsIn::delete_provider_connections) deletes,
/// whatever was asked for.
pub const MAX_CONNECTIONS_DELETED: usize = 500;

fn invalid(what: &str) -> AuditError {
    AuditError::Storage(format!("a user connection cannot have this {what}"))
}

/// The error of a method that needs the tenant's keys, for a tenant without any.
pub(crate) fn not_configured() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::NotConfigured,
        detail: "users' connections are stored only sealed, and this tenant has no key: it takes \
                 an `[encryption]` section"
            .into(),
    }
}

/// The time `at` in UTC, when the stores can hold it: a time of the years 1 to 9999.
pub(crate) fn stored_time(at: OffsetDateTime) -> Result<OffsetDateTime, AuditError> {
    crate::delegated_keys::in_stored_years(at)
        .ok_or_else(|| invalid("time: it is not of the years 1 to 9999"))
}

/// Whether `value` has at most `levels` levels: a value that is no object and no array has none.
fn within(value: &Value, levels: usize) -> bool {
    match value {
        Value::Object(members) => levels > 0 && members.values().all(|v| within(v, levels - 1)),
        Value::Array(items) => levels > 0 && items.iter().all(|v| within(v, levels - 1)),
        _ => true,
    }
}

/// Refuse a tenant that has no users of tools.
pub(crate) fn check_tenant(tenant: &TenantId) -> Result<(), AuditError> {
    if tenant.is_platform() {
        return Err(AuditError::Storage(
            "the platform has no users of tools and no connections".into(),
        ));
    }
    Ok(())
}

/// Refuse a provider that is not named as a configured one is.
pub(crate) fn check_provider(provider: &str) -> Result<(), AuditError> {
    if valid_key_id(provider) {
        Ok(())
    } else {
        Err(invalid(
            "provider: 1 to 64 letters, digits, `-` or `_` name one",
        ))
    }
}

/// Whether `id` is of the form of a connection's id, so that it can be one.
pub(crate) fn valid_connection_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The id of a connection that is about to be stored: 16 random bytes in lowercase hex. The caller
/// of [`put_user_connection`](UserConnectionsIn::put_user_connection) makes it, so that it can
/// name the connection in a record before there is one. [`random`](Self::random) alone makes one,
/// and it is good for one call.
#[derive(Debug, PartialEq, Eq)]
pub struct NewConnectionId(String);

impl NewConnectionId {
    /// A new id.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the system gives no random bytes.
    pub fn random() -> Result<Self, AuditError> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| AuditError::Storage("no random bytes for a connection's id".into()))?;
        Ok(Self(hex::encode(bytes)))
    }

    /// The id, as the row will have it.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }

    /// Tests: the id `id`, which a row may have already.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests(id: &str) -> Self {
        Self(id.to_owned())
    }
}

/// Who a connection belongs to: the issuer of the identity provider the user signs in with, and
/// the user key there. `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionUser {
    issuer: String,
    key: String,
}

impl fmt::Debug for ConnectionUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionUser([redacted])")
    }
}

impl ConnectionUser {
    /// The user with the key `key` at `issuer`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for an issuer that is empty, over 2048 bytes or holds a control
    /// character, and for a key that breaks a rule of
    /// [`check_subject`]. The text names the rule, never a value.
    pub fn new(issuer: impl Into<String>, key: impl Into<String>) -> Result<Self, AuditError> {
        let (issuer, key) = (issuer.into(), key.into());
        if issuer.is_empty() || issuer.len() > MAX_ISSUER || issuer.chars().any(char::is_control) {
            return Err(invalid(
                "issuer: it is empty, over 2048 bytes or holds a control character",
            ));
        }
        if let Err(why) = check_subject(&key) {
            return Err(invalid(&format!("user key: {why}")));
        }
        Ok(Self { issuer, key })
    }

    /// The issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The user key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// What the user's tag is made of: the canonical JSON array of issuer and key, so that the
    /// place where one ends and the other begins is part of it.
    pub(crate) fn tag_value(&self) -> String {
        attenuo_core::jcs::to_string(&[&self.issuer, &self.key])
            .expect("two strings have a canonical JSON form")
    }
}

/// What kind of token a [`ConnectionCredential`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A refresh token: it is exchanged for access tokens.
    RefreshToken,
    /// An access token that does not expire, from a provider that gives nothing else.
    AccessToken,
}

impl CredentialKind {
    /// The code in the sealed value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }

    /// The kind of the code `text`.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::RefreshToken, Self::AccessToken]
            .into_iter()
            .find(|k| k.as_str() == text)
    }
}

/// What a provider gave attenuo to act for a user: a token, its kind, and what belongs to it.
/// The token is wiped from memory when this is dropped, and `Debug` shows nothing of it.
#[derive(Clone)]
pub struct ConnectionCredential {
    kind: CredentialKind,
    token: Zeroizing<String>,
    data: Map<String, Value>,
}

impl fmt::Debug for ConnectionCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionCredential([redacted])")
    }
}

impl ConnectionCredential {
    /// The credential `token` of the kind `kind`. `data` is what a later use of the token needs
    /// (the scopes that were granted, for example), and holds no secret.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a token that is empty, over [`MAX_CONNECTION_TOKEN`] or not of
    /// printable ASCII characters (RFC 6749 appendix A.12 and A.17), and for `data` over
    /// [`MAX_CONNECTION_DATA`] or [`MAX_CONNECTION_DATA_DEPTH`]. The text names the rule, never a
    /// value or its length.
    pub fn new(
        kind: CredentialKind,
        token: Zeroizing<String>,
        data: Map<String, Value>,
    ) -> Result<Self, AuditError> {
        if token.is_empty() || token.len() > MAX_CONNECTION_TOKEN {
            return Err(invalid("token: it is empty or over 16384 bytes"));
        }
        if !token.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(invalid(
                "token: it holds a character other than printable ASCII",
            ));
        }
        if !data
            .values()
            .all(|v| within(v, MAX_CONNECTION_DATA_DEPTH - 1))
        {
            return Err(invalid("data: it is nested more than 32 levels deep"));
        }
        let out = Self { kind, token, data };
        if out.data_len()? > MAX_CONNECTION_DATA {
            return Err(invalid("data: it is over 8192 bytes"));
        }
        Ok(out)
    }

    /// The bytes of the JSON text of `data`.
    pub(crate) fn data_len(&self) -> Result<usize, AuditError> {
        Ok(serde_json::to_string(&self.data)?.len())
    }

    /// What kind of token it is.
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The token.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// What belongs to the token.
    pub fn data(&self) -> &Map<String, Value> {
        &self.data
    }
}

/// A connection as it was at one moment: a change names it, and is made only while the row is
/// still that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRef {
    /// The connection's id: 32 lowercase hex digits, random, made by the store. It says nothing
    /// about the user or the provider.
    pub id: String,
    /// 1 for a new connection, and one more at each change.
    pub version: u64,
}

/// Whether a connection can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    /// It holds a credential.
    Connected,
    /// The provider refused its credential, which was dropped: the user has to sign in again.
    SignInNeeded,
}

impl ConnectionState {
    /// The code in the column `state`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::SignInNeeded => "sign_in_needed",
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, AuditError> {
        [Self::Connected, Self::SignInNeeded]
            .into_iter()
            .find(|s| s.as_str() == text)
            .ok_or_else(|| AuditError::Storage("a user connection is in an unknown state".into()))
    }
}

/// One user's connection at one provider, opened.
#[derive(Debug, Clone)]
pub struct UserConnection {
    /// Its id and version, for a change.
    pub at: ConnectionRef,
    /// The provider, as it is configured.
    pub provider: String,
    /// Whose it is.
    pub user: ConnectionUser,
    /// The credential, or `None` when the user has to sign in again
    /// ([`ConnectionState::SignInNeeded`]).
    pub credential: Option<ConnectionCredential>,
    /// When the user signed in.
    pub created_at: OffsetDateTime,
    /// When it last changed.
    pub updated_at: OffsetDateTime,
}

/// A connection that was deleted, as its row was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedConnection {
    /// The id it had.
    pub id: String,
    /// The provider that the row named. No value is opened for a deletion, so this is the clear
    /// column and not the sealed name.
    pub provider: String,
    /// Whether it held a credential.
    pub state: ConnectionState,
}

/// What a sign-in stored, and what it replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutConnection {
    /// The new connection.
    pub at: ConnectionRef,
    /// The older connections of the user at the provider, which are gone: none at a first
    /// sign-in and one at a later one. More than one only when a process stopped in the middle of
    /// a sign-in, or when another process signed the user in at the same moment.
    pub replaced: Vec<DeletedConnection>,
}

/// Why a sign-in was not stored, and what became of its connection.
#[derive(Debug, thiserror::Error)]
pub enum PutError {
    /// The new connection is not there and cannot appear any more: nothing was written, or it was
    /// rolled back or deleted again, and a deletion that finds none proves that none will come.
    #[error("the connection was not stored: {0}")]
    NotStored(#[source] AuditError),
    /// The new connection may be there, or may still appear: the answer to its commit did not
    /// arrive, or a step after it failed, and the store could not take it back.
    #[error("it is not known whether the connection was stored: {0}")]
    NotKnown(#[source] AuditError),
}

impl PutError {
    /// What failed.
    pub fn error(&self) -> &AuditError {
        match self {
            Self::NotStored(e) | Self::NotKnown(e) => e,
        }
    }

    /// Whether the new connection is known not to be there, for good.
    pub fn is_not_stored(&self) -> bool {
        matches!(self, Self::NotStored(_))
    }
}

impl From<PutError> for AuditError {
    fn from(e: PutError) -> Self {
        match e {
            PutError::NotStored(e) | PutError::NotKnown(e) => e,
        }
    }
}

/// What one call deleted of a provider's connections.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ProviderDeletion {
    /// What went.
    pub deleted: Vec<DeletedConnection>,
    /// Whether others may be left: the same call is to be made again.
    pub more: bool,
}

/// What a change by [`ConnectionRef`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ConnectionChange {
    /// It is made and durable. The connection as it is now.
    Done(ConnectionRef),
    /// Nothing was written: the connection is there and was changed since it was read, by a
    /// newer credential, because the user has to sign in again, or because the same credential
    /// was sealed again. Read it again, and compare the token before one that was not stored is
    /// dropped.
    Changed,
    /// Nothing was written: there is no such connection. It was deleted, or the user signed in
    /// anew, which makes another one.
    Gone,
}

/// The user of a listed connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListedUser {
    /// Who it is.
    Known(ConnectionUser),
    /// The key of the stored user cannot be had now, or was withdrawn, or the tenant has none
    /// configured.
    KeyUnusable,
    /// What is stored for the user is not a value that may be read: it was changed, it was sealed
    /// for another provider than the row's, or its key is damaged or refused by the key service.
    /// Nobody can use such a connection.
    Refused,
}

/// A connection of one user, for a list of that user's own: no credential, and nothing about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionOfUser {
    /// Its id and version.
    pub at: ConnectionRef,
    /// The provider, as it is configured.
    pub provider: String,
    /// Whether it can be used.
    pub state: ConnectionState,
    /// Where it stands in the order in which the tenant's connections were stored: one that is
    /// stored later has a higher number, whatever the clock said, and no number is given twice.
    pub position: i64,
    /// When the user signed in.
    pub created_at: OffsetDateTime,
    /// When it last changed.
    pub updated_at: OffsetDateTime,
}

/// A connection in a list: no credential, and nothing about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedConnection {
    /// The connection's id, for [`delete_connection`](UserConnectionsIn::delete_connection).
    pub id: String,
    /// The provider, as it is configured. It is compared with the sealed name when the user is
    /// known, and only then.
    pub provider: String,
    /// Whether it can be used.
    pub state: ConnectionState,
    /// Whose it is.
    pub user: ListedUser,
    /// When the user signed in.
    pub created_at: OffsetDateTime,
    /// When it last changed.
    pub updated_at: OffsetDateTime,
}

/// A page of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPage {
    /// The connections, in the order of their ids, which is no order a person would know.
    pub connections: Vec<ListedConnection>,
    /// What to ask for the next page with, or `None` when this is the last one.
    pub next: Option<String>,
}

/// The connections of the tenants' users (module docs). A method reads or changes only the rows
/// of the tenant it names: a connection of one tenant is unknown to every other.
///
/// The methods that write, find or open a sealed value can call the key service. No lock of the
/// store is held and no transaction is open then.
///
/// # Errors
///
/// Every method can fail on a store fault, as listed on [`LeaseStore`](crate::LeaseStore), and
/// refuses the platform. A fault that was the answer to a commit does not say that nothing was
/// written: whoever changed a connection reads it again. Where connections may have been deleted
/// then, the error is [`AuditError::ConnectionsDeletedInPart`], which names those that are known
/// to be gone. No error names a user, a token or a length.
pub trait UserConnectionsIn: Send + Sync {
    /// Keep the credential of `user`, who signed in at `provider` at the time `at`. An older
    /// connection of the same user at the same provider is replaced as a whole: the new one has
    /// the id `id` and version 1. When this returns it is durable, and it is the user's only one.
    ///
    /// Whether another process stored a connection of the user under an index key made
    /// meanwhile is looked up once more after the commit. When that cannot be done the new
    /// connection is taken back and the call fails. **What it replaced stays gone**: a user who
    /// had a working connection has none after a sign-in that failed in this way. The new
    /// connection is taken back too when the answer to its commit did not arrive: the store waits
    /// until that commit has ended, as a deletion does (see
    /// [`delete_connection`](Self::delete_connection)). When that fails as well, it can stay, or
    /// still come, until the next sign-in or a deletion, which is logged. The caller is told with
    /// [`PutError::NotKnown`], and can delete it by its id until that is no error.
    ///
    /// # Errors
    ///
    /// [`PutError::NotStored`] when the new connection is not there and cannot appear any more, and
    /// [`PutError::NotKnown`] when that is not sure. The error inside is
    /// [`AuditError::Sealing`]: of kind [`SealingFault::NotConfigured`] for a tenant without keys,
    /// and any other when the keys cannot be had or one index key cannot be used: an older
    /// connection of the user may then be stored under it. [`AuditError::Storage`] for a provider
    /// that is not named as one can be, and for an `id` that a row has already, which stays as it
    /// is. [`AuditError::ConnectionsDeletedInPart`] when it failed after it had replaced a
    /// connection, with what it replaced, or when it may have.
    fn put_user_connection(
        &self,
        tenant: &TenantId,
        id: NewConnectionId,
        provider: &str,
        user: &ConnectionUser,
        credential: &ConnectionCredential,
        at: OffsetDateTime,
    ) -> Result<PutConnection, PutError>;

    /// Whether a credential could be stored for `tenant` now: its keys to seal with were got
    /// ready, and the store began and ended a write transaction, which on Postgres only the
    /// leader can. To be asked before a refresh token is used up at its provider, since the new
    /// one is lost when it cannot be stored.
    ///
    /// It is no promise for the write that follows. A key can go out or be withdrawn, another
    /// node can take the lead, and the connection can be changed or deleted right after it. Nor
    /// does it look at the index keys, all of which a sign-in needs. It writes no connection and
    /// changes none. Getting the keys ready can make a new data key, as before any write.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the keys cannot be had, or there are none, and the fence's
    /// errors on Postgres.
    fn ready_to_store_connection(&self, tenant: &TenantId) -> Result<(), AuditError>;

    /// The connection of `user` at `provider`, or `None`. Of more than one, which a process that
    /// stopped between two steps of a sign-in can leave, it is the newest.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] as [`put_user_connection`](Self::put_user_connection), and of kind
    /// [`SealingFault::Refused`] for a stored value that does not open, is clear, or is another
    /// user's or of another provider.
    fn user_connection(
        &self,
        tenant: &TenantId,
        provider: &str,
        user: &ConnectionUser,
    ) -> Result<Option<UserConnection>, AuditError>;

    /// The connection `id`, with its credential, or `None`. For whoever has the id only, to end
    /// the credential at its provider before the connection is deleted. It needs the data key and
    /// no index key: the user in the answer is the one that is sealed in the row, and the row's
    /// tag is not compared with it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the keys cannot be had, or there are none, and of kind
    /// [`SealingFault::Refused`] for a stored value that does not open, is clear, or was sealed
    /// for another provider than the row's.
    fn connection_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<UserConnection>, AuditError>;

    /// The connections of `user`, one for each provider, in the order of the providers' names. The
    /// column of the credential is not read, and nothing here says how long it is. Of more than
    /// one at a provider it is the newest, as in [`user_connection`](Self::user_connection).
    ///
    /// # Errors
    ///
    /// As [`user_connection`](Self::user_connection), also when the user of only one of the rows
    /// does not open, or is another one or of another provider: a connection is never left out
    /// without a word.
    fn connections_of_user(
        &self,
        tenant: &TenantId,
        user: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError>;

    /// As [`connections_of_user`](Self::connections_of_user), with every connection at a provider,
    /// the newest first. More than one is there only when a process stopped between the two steps
    /// of a sign-in. For whoever deletes all of them and ends each at its provider.
    ///
    /// # Errors
    ///
    /// As [`connections_of_user`](Self::connections_of_user).
    fn all_connections_of_user(
        &self,
        tenant: &TenantId,
        user: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError>;

    /// Put `credential`, which `provider` gave, in the place of the one in the connection `of`, at
    /// the time `at`, if that connection still has its version: of two calls with one version, one
    /// is made. The user, the provider and the id stay. `provider` is sealed with the credential,
    /// so it is the caller's word and not that of the row's clear column. The row has to name the
    /// same one: a connection of that id at another provider is [`ConnectionChange::Gone`]. A
    /// connection whose user has to sign in again takes no
    /// credential ([`ConnectionChange::Changed`]): a sign-in makes a new one.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the keys cannot be had, or there are none, and
    /// [`AuditError::Storage`] for a provider that is not named as one can be. After an error of
    /// the commit the credential can be stored all the same, on Postgres also a little later than
    /// the error: a read right after it can still answer the older one. The same call made again
    /// waits for that commit, and then says [`ConnectionChange::Changed`] when it was made.
    fn replace_connection_credential(
        &self,
        tenant: &TenantId,
        provider: &str,
        of: &ConnectionRef,
        credential: &ConnectionCredential,
        at: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError>;

    /// The provider refused the credential of the connection `of`: drop it from the row and mark
    /// the connection as one whose user has to sign in again, if it still has its version. Needs
    /// no key.
    ///
    /// # Errors
    ///
    /// A store fault. After one of the commit, the connection can be marked all the same, on
    /// Postgres also a little later. The same call made again says so, as for
    /// [`replace_connection_credential`](Self::replace_connection_credential).
    fn mark_connection_sign_in_needed(
        &self,
        tenant: &TenantId,
        of: &ConnectionRef,
        at: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError>;

    /// Delete the connection `id`: what it was, or `None` when there is none. Needs no key.
    ///
    /// This and the two other deletions wait on Postgres for the sign-ins and deletions of the
    /// tenant that the server is still at, also for a sign-in whose caller already has an error.
    /// So "none" is never the answer while such a sign-in can still store one. The wait ends after
    /// `lock_timeout` or `statement_timeout`, the shorter of the two (5 s each by default). The
    /// call then fails with a store fault, and is to be made again. On SQLite no commit goes on
    /// after its call has ended, but one whose sync failed can still be in the file, where the
    /// next process finds it. A deletion that finds nothing writes to the file all the same, which
    /// ends that. So "none" holds after a restart too.
    ///
    /// # Errors
    ///
    /// [`AuditError::ConnectionsDeletedInPart`] when the answer to the commit did not arrive: it
    /// may be gone. After any other store fault it is there.
    fn delete_connection(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<DeletedConnection>, AuditError>;

    /// Delete every connection of `user`, at every provider: which there were. When this
    /// returns, none that was stored before the call is left, under whatever index key it was
    /// stored, nor can one of a sign-in come that had failed before the call: it waits as
    /// [`delete_connection`](Self::delete_connection) does. A sign-in that is still going on can
    /// store one afterwards: the caller has to end it first.
    ///
    /// With an index key that cannot be used it opens the user of each connection of the tenant
    /// that it could not tell otherwise. That takes the data key only. One that does not open
    /// stays, since it may be another user's: it can be deleted by its id or with its provider.
    ///
    /// # Errors
    ///
    /// [`AuditError::ConnectionsDeletedInPart`] when some may be left, with those that went, and
    /// when the answer to a commit did not arrive, so that more may be gone than it names. Any
    /// other error came before anything was deleted: [`AuditError::Sealing`] when there are no
    /// keys or it cannot be read which there are, or a store fault.
    fn delete_user_connections(
        &self,
        tenant: &TenantId,
        user: &ConnectionUser,
    ) -> Result<Vec<DeletedConnection>, AuditError>;

    /// Delete at most `limit` connections (at least 1 and at most [`MAX_CONNECTIONS_DELETED`]) at
    /// `provider`, of any users of the tenant. Needs no key. It is to be called until
    /// [`more`](ProviderDeletion::more) is false: each call is one transaction, so neither the
    /// answer nor the time a lock is held grows with the number of users. Each call waits as
    /// [`delete_connection`](Self::delete_connection) does. A sign-in that is still going on can
    /// store a connection after the last call.
    ///
    /// # Errors
    ///
    /// [`AuditError::ConnectionsDeletedInPart`] when the answer to the commit did not arrive: this
    /// call may have deleted as many as it was asked for. After any other store fault it deleted
    /// nothing. What the calls before it deleted stays deleted, and their answers named it. The
    /// same call goes on where they ended.
    fn delete_provider_connections(
        &self,
        tenant: &TenantId,
        provider: &str,
        limit: usize,
    ) -> Result<ProviderDeletion, AuditError>;

    /// At most `limit` connections of the tenant (at least 1 and at most
    /// [`MAX_CONNECTIONS_LISTED`]), after `after`, the [`next`](ConnectionPage::next) of the page
    /// before. The column of the credential is not read, and nothing here says how long it is. A
    /// connection whose user cannot be opened is listed all the same ([`ListedUser`]), so this
    /// works without keys too.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn list_connections(
        &self,
        tenant: &TenantId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ConnectionPage, AuditError>;
}

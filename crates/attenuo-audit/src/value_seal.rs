//! Sealed column values under customer-held keys (ADR-0040 sections 1 and 6, plan PR 6): what
//! a store needs to write, read and look up the values of its tables that hold content or an
//! identity.
//!
//! **Not reachable yet.** No operator can turn this on: `[encryption]` is refused at start
//! until plan PR 7, and only the tests give a store its sealing. The lease store and the
//! outbox use this module (see `sealed_rows`), and so do the console's sessions (see
//! `sealed_console`) and the connections of users (see `sealed_connections`).
//!
//! # Interfaces
//!
//! This crate knows nothing of key services. The server gives a store a [`ValueSealing`],
//! which gives the [`TenantSealer`] of a tenant, or `None` for a tenant that is not
//! encrypted.
//!
//! - [`TenantSealer::prepare`] does every call that can block: it gets or makes the data key
//!   and the index key, and has their key records written to the tenant's audit chain. The key
//!   rows live in the same store as the values, so **no store lock may be held and no
//!   transaction may be open** when it is called, nor for [`TenantSealer::open`],
//!   [`TenantSealer::tag_under`], [`TenantSealer::lookup_tags`] and
//!   [`TenantSealer::lookup_each`].
//! - The [`ReadySealer`] it gives works in memory only, so it is safe under a store's lock or
//!   inside a transaction. It is for one operation. An error of kind
//!   [`SealingFault::Unavailable`] from it means its keys are no longer in use (dropped, or a
//!   data key at its limit of encryptions): end the transaction, prepare again and run the
//!   operation once more.
//!
//! # What is sealed
//!
//! [`SEALED_COLUMNS`] lists every column. A **value** column holds a value envelope
//! ([`ValueEnvelope`]) of its content. A **tag** column holds only a keyed tag, so that a
//! lookup by equality still uses its index; the value it stands for, and the id of the index
//! key the tag was made under, are in the envelope of the row's **carrier** column. A cell's
//! associated data names the tenant, the table, the column and the row key given in the
//! table below, so an envelope opens in its own cell only.
//!
//! | Table | Row key |
//! |---|---|
//! | `approvals` | `id` |
//! | `notice_outbox` | `event_id` |
//! | `lease_subjects` | `id` |
//! | `hop_limits` | `lease` |
//! | `leases` | `id` |
//! | `console_sessions` | `id_sha256`, in lowercase hex |
//! | `user_connections` | `id` |
//!
//! `approvals` has another primary key on SQLite (`position`) and `notice_outbox` on both
//! stores (`id`); the database gives both numbers at the insert, after the value is sealed.
//! The columns used here are unique and never change.
//!
//! # Read rules
//!
//! [`stored_form`] decides what a stored text is, given whether the tenant has a sealer and
//! whether its values are all sealed (`encryption_state.values_sealed_at`):
//!
//! - An envelope needs a sealer. With none it is an error, never content.
//! - A broken envelope is an error, with a sealer or without, and never read as content: a
//!   JSON object whose own `sealed` member names a sealed form, or a text that is not JSON and
//!   starts as a value envelope does or carries its mark. Valid JSON that holds the mark, or an envelope,
//!   anywhere else is clear.
//! - Any other text is clear. With a sealer it is accepted only while the tenant's values are
//!   not all sealed yet.
//! - A tag column is clear only when its carrier is. A tag is checked against the value the
//!   carrier opens to, made again under the index key the carrier names.
//! - `user_connections` never held a clear row: a clear value there is refused at any time, with
//!   a sealer or without, and one is never written. Its two carriers hold the name of the
//!   provider too, and one that names another than the row does is refused.
//!
//! `approvals.arguments` is the one cell whose whole text a caller chooses, so its form says
//! nothing. With no sealer, and with one while the tenant's values are not all sealed yet, it is
//! told apart by its row's `call_hash`: a value there that does not have the form of a tag means the
//! arguments are clear, whatever they look like, also a whole envelope. The server computes that
//! column, and clear rows are read in that time anyway, so whoever writes the table gains
//! nothing by it. Once every value is sealed the rules above hold for this cell too.
//!
//! [`ValueWriter`] refuses to store any other clear value that these rules would refuse to
//! read, so a value that looks like an envelope fails its own write and not a later read.
//!
//! # Limits
//!
//! An older value of the same cell opens (ADR-0040 section 1, "Rollback of a sealed cell"),
//! and a column that may be `NULL` can be set to `NULL` without a trace in the row: whoever
//! writes the table can do both. The audit chain holds the evidence of each change.

use std::fmt;
use std::sync::Arc;

use attenuo_core::tenant::TenantId;
use attenuo_core::{DelegationChain, UntrustedArg};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::approval::{Approval, ApprovalLabel};
use crate::budget::HopLimit;
use crate::console::{claims_from_text, claims_text};
use crate::error::{AuditError, SealingFault};
use crate::seal::{Cell, KeyPart, SealError, TagField, ValueEnvelope, SEALED_VALUE_V1};
use crate::user_connections::{
    not_configured, ConnectionCredential, ConnectionUser, CredentialKind,
};

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
#[cfg(test)]
mod tests;

// ------------------------------------------------------------------------------------------
// Interfaces.
// ------------------------------------------------------------------------------------------

/// Which tenants' values a store seals, and with what.
pub trait ValueSealing: Send + Sync {
    /// The sealer of `tenant`, or `None` when it is not encrypted: its values are written
    /// clear, and a sealed value read is an error.
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>>;

    /// The sealer of the platform's own tables (`console_sessions`), or `None`.
    fn platform(&self) -> Option<Arc<dyn TenantSealer>>;
}

/// Seals, opens and tags the values of one tenant. Every method can call the key service or
/// read the store and the audit chain: call none with a store lock held or a transaction
/// open.
pub trait TenantSealer: Send + Sync {
    /// The tenant, as the cells' associated data names it.
    fn tenant(&self) -> &str;

    /// Get or make the keys to seal with, and have their key records written to the tenant's
    /// audit chain, so that nothing is stored under a key the chain does not vouch for.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the keys cannot be had; a store or chain fault.
    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError>;

    /// Open the envelope `text` of `cell`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when it does not open there or its key cannot be had; a store
    /// or chain fault.
    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError>;

    /// The tag of `value` for `field` under the index key `ix`, to check a stored tag.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError>;

    /// The tags `value` can have in stored rows: one under each index key the tenant's audit
    /// chain vouches for. With `fresh` the chain is read again; without, a list kept in
    /// memory is used, which holds every key this process made and may miss one another
    /// process made since.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open). A key that does not open is an error, never a shorter list: a
    /// lookup that left it out would miss rows and not say so.
    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError>;

    /// [`lookup_tags`](Self::lookup_tags) with `fresh`, key by key: each index key the
    /// tenant's audit chain vouches for, with the tag of `value` under it or why that key cannot
    /// be used. Only for a caller that finds the rows of a key it has no tag for in another way:
    /// to leave them out would be to miss rows and not say so.
    ///
    /// # Errors
    ///
    /// It is not known which keys there are: a store or chain fault.
    fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<IndexTag>, AuditError>;
}

/// Seals and tags with keys already in memory ([`TenantSealer::prepare`]): no I/O, so it may
/// be used under a store's lock or inside a transaction. For one operation.
pub trait ReadySealer: Send + Sync {
    /// The envelope of `plain` for `cell`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`]: of kind [`SealingFault::Unavailable`] when a new
    /// [`TenantSealer::prepare`] may help.
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError>;

    /// The tag of `value` for `field` under the index key in use.
    ///
    /// # Errors
    ///
    /// As [`seal`](Self::seal).
    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError>;
}

/// A keyed tag and the index key it was made under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueTag {
    /// The tag, as the tag column holds it.
    pub tag: String,
    /// The index key's id, as the carrier's envelope holds it.
    pub ix: String,
}

/// One index key, and the tag of a value under it ([`TenantSealer::lookup_each`]).
#[derive(Debug)]
pub struct IndexTag {
    /// The index key's id.
    pub ix: String,
    /// The tag, or why the key cannot be used.
    pub tag: Result<String, AuditError>,
}

// ------------------------------------------------------------------------------------------
// The columns.
// ------------------------------------------------------------------------------------------

/// What a column of [`SEALED_COLUMNS`] holds when its tenant is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// The envelope of its content.
    Value,
    /// The envelope of its content together with the value and the index key id of the tag
    /// column `tag` of the same row. Never `NULL` when sealed.
    Carrier {
        /// The tag column.
        tag: &'static str,
        /// The field its tag is made for.
        field: TagField,
    },
    /// A keyed tag, whose value and index key id are in the row's carrier.
    Tag,
}

/// One column that holds sealed content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedColumn {
    /// The table.
    pub table: &'static str,
    /// The column.
    pub column: &'static str,
    /// What it holds.
    pub holds: Holds,
}

impl SealedColumn {
    /// Whether the column never holds a clear value, also where clear rows are still read: its
    /// table came after the encryption of values, and is written only sealed.
    pub fn never_clear(&self) -> bool {
        self.table == CONNECTIONS
    }
}

impl fmt::Display for SealedColumn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.table, self.column)
    }
}

const fn value(table: &'static str, column: &'static str) -> SealedColumn {
    SealedColumn {
        table,
        column,
        holds: Holds::Value,
    }
}

const fn tag_of(table: &'static str, column: &'static str) -> SealedColumn {
    SealedColumn {
        table,
        column,
        holds: Holds::Tag,
    }
}

const fn carrier(
    table: &'static str,
    column: &'static str,
    tag: &'static str,
    field: TagField,
) -> SealedColumn {
    SealedColumn {
        table,
        column,
        holds: Holds::Carrier { tag, field },
    }
}

const ARGUMENTS: SealedColumn = carrier("approvals", "arguments", "call_hash", TagField::CallHash);
const CALL_HASH: SealedColumn = tag_of("approvals", "call_hash");
const UNTRUSTED_ARGS: SealedColumn = value("approvals", "untrusted_args");
const CHAIN: SealedColumn = value("approvals", "chain");
const LABELS: SealedColumn = value("approvals", "labels");
const SERVER: SealedColumn = value("approvals", "server");
const TOOL: SealedColumn = value("approvals", "tool");
const APPROVER_SUBJECT: SealedColumn = value("approvals", "approver_subject");
const NOTICE_BODY: SealedColumn = value("notice_outbox", "body");
const LEASE_ISSUER: SealedColumn =
    carrier("lease_subjects", "issuer", "subject", TagField::Subject);
const LEASE_SUBJECT: SealedColumn = tag_of("lease_subjects", "subject");
const HOP_LIMITS: SealedColumn = value("hop_limits", "limits");
const REVOKE_REASON: SealedColumn = value("leases", "revoke_reason");
const DISPLAY: SealedColumn = carrier("console_sessions", "display", "subject", TagField::Subject);
const CLAIMS: SealedColumn = value("console_sessions", "claims");
const SESSION_SUBJECT: SealedColumn = tag_of("console_sessions", "subject");
const CONNECTIONS: &str = "user_connections";
const CONNECTION_USER: SealedColumn = carrier(CONNECTIONS, "user_info", "user_tag", TagField::User);
const CONNECTION_TAG: SealedColumn = tag_of(CONNECTIONS, "user_tag");
const CREDENTIAL: SealedColumn = value(CONNECTIONS, "credential");

/// The platform's HMAC keys (`crate::hmac_keys`): sealed by the step that turns encryption on, and
/// read when a store needs them. Not in [`SEALED_COLUMNS`], which are the columns of a tenant's
/// content.
pub(crate) const HMAC_KEY: SealedColumn = value("budget_meta", "value");

/// Every column whose content is sealed or tagged when its tenant is encrypted (ADR-0040
/// section 1).
pub const SEALED_COLUMNS: [SealedColumn; 19] = [
    ARGUMENTS,
    CALL_HASH,
    UNTRUSTED_ARGS,
    CHAIN,
    LABELS,
    SERVER,
    TOOL,
    APPROVER_SUBJECT,
    NOTICE_BODY,
    LEASE_ISSUER,
    LEASE_SUBJECT,
    HOP_LIMITS,
    REVOKE_REASON,
    DISPLAY,
    CLAIMS,
    SESSION_SUBJECT,
    CONNECTION_USER,
    CONNECTION_TAG,
    CREDENTIAL,
];

/// What the views of a revoked lease show in place of its reason while the key the reason is
/// sealed under cannot be used: the lease is shown as revoked all the same
/// ([`LeaseTree`](crate::LeaseTree)). It is for people. An operator can give this very text as a
/// reason, so nothing may decide on it.
pub const REASON_KEY_UNAVAILABLE: &str = "the reason is sealed and its key cannot be used now";

/// [`AuditError::Sealing`] of kind `Refused` for `column`: `why` says what is wrong and never
/// holds content.
fn refused(column: &SealedColumn, why: impl fmt::Display) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("{column}: {why}"),
    }
}

// ------------------------------------------------------------------------------------------
// The read rules.
// ------------------------------------------------------------------------------------------

/// What a stored text is ([`stored_form`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredForm {
    /// Content, as a store with no encryption holds it.
    Clear,
    /// A value envelope.
    Envelope(ValueEnvelope),
}

/// What `text` is, whoever reads it: an envelope, a broken one, or neither.
enum Shape {
    Clear,
    Envelope(ValueEnvelope),
    Broken(SealError),
}

/// The start of every `sealed` member of ADR-0040, of this version or a later one.
const SEALED_PREFIX: &str = "attenuo-sealed-";

/// How every envelope starts as it is stored: canonical JSON has the ciphertext first.
const ENVELOPE_START: &[u8] = b"{\"ct\":\"";

fn holds(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|w| w == part)
}

fn shape_of(text: &[u8]) -> Shape {
    // Nearly every clear text ends here, with no JSON parsed. An envelope has a `sealed`
    // member, in these letters or with escapes; one cut short may have lost it, but still
    // starts as this code writes it.
    let starts = text.starts_with(ENVELOPE_START);
    if !starts && !holds(text, b"sealed") && !holds(text, b"\\u") {
        return Shape::Clear;
    }
    let utf8 = std::str::from_utf8(text).ok();
    let e = match utf8.map(ValueEnvelope::parse) {
        Some(Ok(envelope)) => return Shape::Envelope(envelope),
        Some(Err(e)) => e,
        None => SealError::Malformed("not UTF-8"),
    };
    let json = utf8.and_then(|t| serde_json::from_str::<Value>(t).ok());
    let broken = match json {
        // Valid JSON is judged by its own `sealed` member only. A caller's arguments may hold
        // the mark, or a whole envelope, anywhere below it.
        Some(v) => names_a_sealed_form(&v),
        // Not JSON (cut short, or bytes changed): an envelope keeps its start or its mark.
        None => starts || holds(text, format!("\"{SEALED_VALUE_V1}\"").as_bytes()),
    };
    if broken {
        Shape::Broken(e)
    } else {
        Shape::Clear
    }
}

/// Whether `value` is a JSON object whose `sealed` member names a sealed form: another version
/// than this build knows, a record's envelope in a column, or this version written with
/// escapes.
fn names_a_sealed_form(value: &Value) -> bool {
    value
        .get("sealed")
        .and_then(Value::as_str)
        .is_some_and(|s| s.starts_with(SEALED_PREFIX))
}

/// The one rule that says how a stored text of `column` is read. `sealer` is whether the
/// tenant is encrypted, `values_sealed` whether all its values are sealed
/// (`values_sealed_at` is set).
///
/// # Errors
///
/// [`AuditError::Sealing`] of kind `Refused` for a broken envelope, for an envelope when there
/// is no sealer, and for a clear text when there is one and every value is sealed, or when the
/// column never holds one ([`SealedColumn::never_clear`]).
pub fn stored_form(
    column: &SealedColumn,
    text: &[u8],
    sealer: bool,
    values_sealed: bool,
) -> Result<StoredForm, AuditError> {
    match shape_of(text) {
        Shape::Broken(e) => Err(refused(column, format_args!("a broken envelope ({e})"))),
        Shape::Envelope(e) if sealer => Ok(StoredForm::Envelope(e)),
        Shape::Envelope(e) => Err(refused(
            column,
            format_args!(
                "a value sealed under key `{}`, and this tenant has no key configured",
                e.dek()
            ),
        )),
        Shape::Clear if (sealer && values_sealed) || column.never_clear() => {
            Err(refused(column, "a clear value where every value is sealed"))
        }
        Shape::Clear => Ok(StoredForm::Clear),
    }
}

/// Whether `text` has the form of a keyed tag.
fn is_tag(text: &str) -> bool {
    text.strip_prefix(crate::seal::TAG_PREFIX)
        .is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// [`stored_form`] of a carrier, with what the tag column beside it adds: `stored` is the
/// carrier's text (`None` for a `NULL`), `tag_text` that of the tag column `tag` of the same row.
///
/// - While the tenant's clear rows are read, `approvals.arguments` beside a call hash that is no
///   tag is clear, whatever it looks like (the module's text says why).
/// - A `NULL` is a clear value: no sealed carrier is `NULL`.
/// - Beside a clear carrier the tag column is clear, and beside an envelope it has the form of a
///   tag. Whether it is the right tag only the index key says.
///
/// # Errors
///
/// As [`stored_form`], and for a tag column that does not fit its carrier.
fn carried_form(
    column: &SealedColumn,
    stored: Option<&[u8]>,
    tag: &SealedColumn,
    tag_text: &str,
    sealer: bool,
    values_sealed: bool,
) -> Result<StoredForm, AuditError> {
    let by_hash = *column == ARGUMENTS && !(sealer && (values_sealed || is_tag(tag_text)));
    let form = match stored {
        Some(_) if by_hash => StoredForm::Clear,
        Some(text) => stored_form(column, text, sealer, values_sealed)?,
        None if sealer && values_sealed => {
            return Err(refused(column, "a clear value where every value is sealed"))
        }
        None => StoredForm::Clear,
    };
    match form {
        StoredForm::Clear => clear_beside_clear(tag, tag_text)?,
        StoredForm::Envelope(_) if !is_tag(tag_text) => {
            return Err(refused(tag, "no tag beside a sealed value"))
        }
        StoredForm::Envelope(_) => {}
    }
    Ok(form)
}

/// The data key each sealed value of one stored row of `table` is under, with its column, for a
/// command that moves rows as they are stored. Each cell is judged by the code [`ValueReader`]
/// reads it with, [`stored_form`] and [`carried_form`], as that of a tenant that has a sealer;
/// nothing is opened. `cell` gives the bytes of a column, or `None` for a `NULL`;
/// `values_sealed` is whether the row's tenant has its `values_sealed_at`. A tag column names no
/// key: the index key of a tag is inside the envelope of its carrier.
///
/// # Errors
///
/// [`AuditError::Sealing`] of kind `Refused` for a row a server would refuse whatever its keys
/// are: a broken envelope, a clear value where every value is sealed, a tag column that does not
/// fit its carrier.
#[cfg(feature = "postgres")]
pub(crate) fn data_keys_of_row<'c>(
    table: &str,
    cell: impl Fn(&str) -> Option<&'c [u8]>,
    values_sealed: bool,
) -> Result<Vec<(SealedColumn, String)>, AuditError> {
    let mut keys = Vec::new();
    for column in SEALED_COLUMNS.iter().filter(|c| c.table == table) {
        let stored = cell(column.column);
        let form = match (column.holds, stored) {
            (Holds::Carrier { tag, .. }, _) => {
                let tag_text = cell(tag).and_then(|t| std::str::from_utf8(t).ok());
                let tag = tag_of(column.table, tag);
                let text = tag_text.unwrap_or_default();
                carried_form(column, stored, &tag, text, true, values_sealed)?
            }
            (Holds::Value, Some(text)) => stored_form(column, text, true, values_sealed)?,
            // A tag is judged with its carrier.
            (Holds::Tag, _) | (Holds::Value, None) => continue,
        };
        if let StoredForm::Envelope(e) = form {
            keys.push((*column, e.dek().to_owned()));
        }
    }
    Ok(keys)
}

/// A tag column beside a clear carrier: it must be clear too.
fn clear_beside_clear(column: &SealedColumn, text: &str) -> Result<(), AuditError> {
    if is_tag(text) {
        return Err(refused(column, "a tag beside a clear value"));
    }
    match shape_of(text.as_bytes()) {
        Shape::Clear => Ok(()),
        _ => Err(refused(column, "an envelope in a column of tags")),
    }
}

// ------------------------------------------------------------------------------------------
// Rows.
// ------------------------------------------------------------------------------------------

/// `Debug` for types that hold content: the type's name only.
macro_rules! redacted_debug {
    ($($t:ident),*) => {$(
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($t), "([redacted])"))
            }
        }
    )*};
}
redacted_debug!(
    ApprovalCells,
    ApprovalContent,
    LeaseUserCells,
    LeaseUser,
    ConsoleCells,
    ConsoleContent,
    ConnectionCells
);

/// The columns of an `approvals` row that hold content, as stored: clear or sealed. All but
/// `approver_subject` are written once, so two reads of a row that give equal cells saw the
/// same row.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalCells {
    /// `call_hash`.
    pub call_hash: String,
    /// `server`.
    pub server: String,
    /// `tool`.
    pub tool: String,
    /// `arguments`.
    pub arguments: String,
    /// `labels`.
    pub labels: String,
    /// `chain`.
    pub chain: String,
    /// `untrusted_args`.
    pub untrusted_args: Option<String>,
    /// `approver_subject`.
    pub approver_subject: Option<String>,
}

/// What the cells of [`ApprovalCells`] say, opened and decoded: the fields of the same name of
/// an [`Approval`].
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalContent {
    /// [`Approval::call_hash`].
    pub call_hash: String,
    /// [`Approval::server`].
    pub server: String,
    /// [`Approval::tool`].
    pub tool: String,
    /// [`Approval::arguments`].
    pub arguments: Value,
    /// [`Approval::labels`].
    pub labels: Vec<ApprovalLabel>,
    /// [`Approval::chain`].
    pub chain: DelegationChain,
    /// [`Approval::untrusted_args`].
    pub untrusted_args: Vec<UntrustedArg>,
    /// The subject of [`Approval::approver`].
    pub approver_subject: Option<String>,
}

/// The columns of a `lease_subjects` row, as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct LeaseUserCells {
    /// `subject`.
    pub subject: String,
    /// `issuer`: `NULL` only in a clear row of a lease that recorded none.
    pub issuer: Option<String>,
}

/// The originating user of a lease.
#[derive(Clone, PartialEq, Eq)]
pub struct LeaseUser {
    /// The issuer, when one was recorded.
    pub issuer: Option<String>,
    /// The subject.
    pub subject: String,
}

/// The columns of a `console_sessions` row that hold content, as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsoleCells {
    /// `subject`.
    pub subject: String,
    /// `display`.
    pub display: String,
    /// `claims`.
    pub claims: String,
}

/// What the cells of [`ConsoleCells`] say, opened and decoded.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsoleContent {
    /// The ID token's `sub`.
    pub subject: String,
    /// The name shown.
    pub display: String,
    /// The claims the role mappings read.
    pub claims: Map<String, Value>,
}

/// The columns of a `user_connections` row that hold content, as stored: always sealed.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionCells {
    /// `user_tag`.
    pub user_tag: String,
    /// `user_info`.
    pub user_info: String,
    /// `credential`: `NULL` once the user has to sign in again.
    pub credential: Option<String>,
}

/// What the cells of [`ConnectionCells`] say, opened and decoded.
#[derive(Debug, Clone)]
pub struct ConnectionContent {
    /// Whose connection it is.
    pub user: ConnectionUser,
    /// The credential, when there is one.
    pub credential: Option<ConnectionCredential>,
}

/// The content of a sealed `approvals.arguments`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArgumentsCarrier<A> {
    arguments: A,
    call_hash: String,
    ix: String,
}

/// The content of a sealed `lease_subjects.issuer`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerCarrier {
    issuer: Option<String>,
    ix: String,
    subject: String,
}

/// The content of a sealed `console_sessions.display`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayCarrier {
    display: String,
    ix: String,
    subject: String,
}

/// The content of a sealed `user_connections.user_info`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserCarrier {
    issuer: String,
    ix: String,
    provider: String,
    user_key: String,
}

/// The content of a sealed `user_connections.credential`, as it is written.
#[derive(Serialize)]
struct CredentialOut<'a> {
    data: &'a Map<String, Value>,
    kind: &'static str,
    provider: &'a str,
    token: &'a str,
}

/// [`CredentialOut`], as it is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialIn {
    data: Map<String, Value>,
    kind: String,
    provider: String,
    #[serde(deserialize_with = "wiped_text")]
    token: Zeroizing<String>,
}

/// A text that is wiped from memory when it is dropped, also when a member after it is not of
/// its form and the whole value is refused.
fn wiped_text<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// The row key of a session: its id's digest in lowercase hex.
fn session_key(id_sha256: &[u8; 32]) -> String {
    hex::encode(id_sha256)
}

fn cell<'a>(column: &SealedColumn, tenant: &'a str, row_key: &'a [KeyPart<'a>]) -> Cell<'a> {
    Cell {
        tenant,
        table: column.table,
        column: column.column,
        row_key,
    }
}

// ------------------------------------------------------------------------------------------
// Writing.
// ------------------------------------------------------------------------------------------

/// Turns the content of one tenant's rows into what its columns store: envelopes and tags with
/// a [`ReadySealer`], the clear texts of today without. It makes no call that can block.
#[derive(Clone, Copy)]
pub struct ValueWriter<'a> {
    tenant: &'a str,
    ready: Option<&'a dyn ReadySealer>,
}

impl<'a> ValueWriter<'a> {
    /// A writer of the rows of `tenant` (the platform's name for the platform's tables).
    /// `ready` must come from that tenant's own sealer: a seal under another tenant's key is
    /// refused.
    pub fn new(tenant: &'a str, ready: Option<&'a dyn ReadySealer>) -> Self {
        Self { tenant, ready }
    }

    /// The tenant whose rows it writes.
    pub(crate) fn tenant(&self) -> &'a str {
        self.tenant
    }

    /// Whether it seals.
    pub fn seals(&self) -> bool {
        self.ready.is_some()
    }

    fn put(&self, column: &SealedColumn, key: &str, plain: &[u8]) -> Result<Vec<u8>, AuditError> {
        match self.ready {
            Some(ready) => {
                let parts = [KeyPart::Text(key)];
                let sealed = ready.seal(&cell(column, self.tenant, &parts), plain)?;
                Ok(sealed.into_bytes())
            }
            None if column.never_clear() => Err(not_configured()),
            // A clear value the read rules would refuse is refused here, so it fails its own
            // write and not a later read of a whole list.
            None => match shape_of(plain) {
                Shape::Clear => Ok(plain.to_vec()),
                _ => Err(refused(column, "a clear value of the form of an envelope")),
            },
        }
    }

    fn put_text(
        &self,
        column: &SealedColumn,
        key: &str,
        plain: &str,
    ) -> Result<String, AuditError> {
        match self.ready {
            Some(_) => {
                let sealed = self.put(column, key, plain.as_bytes())?;
                String::from_utf8(sealed).map_err(|_| refused(column, "an envelope is not text"))
            }
            None => self
                .put(column, key, plain.as_bytes())
                .map(|_| plain.to_owned()),
        }
    }

    fn put_json<T: Serialize + ?Sized>(
        &self,
        column: &SealedColumn,
        key: &str,
        plain: &T,
    ) -> Result<String, AuditError> {
        let text = Zeroizing::new(serde_json::to_string(plain)?);
        self.put_text(column, key, &text)
    }

    /// A value of a tag column written clear.
    fn clear_tagged(&self, column: &SealedColumn, plain: &str) -> Result<String, AuditError> {
        clear_beside_clear(column, plain)?;
        Ok(plain.to_owned())
    }

    /// The cells of `approval`, whose row key is its id.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a value cannot be sealed, or is a clear value of the form
    /// of a sealed one; [`AuditError::Serde`].
    pub fn approval(&self, approval: &Approval) -> Result<ApprovalCells, AuditError> {
        let id = approval.id.as_str();
        let (arguments, call_hash) = match self.ready {
            Some(ready) => {
                let tag = ready.tag(TagField::CallHash, &approval.call_hash)?;
                let carried = ArgumentsCarrier {
                    arguments: &approval.arguments,
                    call_hash: approval.call_hash.clone(),
                    ix: tag.ix,
                };
                (self.put_json(&ARGUMENTS, id, &carried)?, tag.tag)
            }
            // The clear hash says that the arguments are clear, whatever they look like.
            None => (
                serde_json::to_string(&approval.arguments)?,
                self.clear_tagged(&CALL_HASH, &approval.call_hash)?,
            ),
        };
        Ok(ApprovalCells {
            call_hash,
            server: self.put_text(&SERVER, id, &approval.server)?,
            tool: self.put_text(&TOOL, id, &approval.tool)?,
            arguments,
            labels: self.put_json(&LABELS, id, &approval.labels)?,
            chain: self.put_json(&CHAIN, id, &approval.chain)?,
            untrusted_args: (!approval.untrusted_args.is_empty())
                .then(|| self.put_json(&UNTRUSTED_ARGS, id, &approval.untrusted_args))
                .transpose()?,
            approver_subject: approval
                .approver
                .as_ref()
                .map(|a| self.approver_subject(id, &a.subject))
                .transpose()?,
        })
    }

    /// `approvals.approver_subject` of approval `id`, written when it is decided.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn approver_subject(&self, id: &str, subject: &str) -> Result<String, AuditError> {
        self.put_text(&APPROVER_SUBJECT, id, subject)
    }

    /// `notice_outbox.body` of the notice `event_id`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn notice_body(&self, event_id: &str, body: &[u8]) -> Result<Vec<u8>, AuditError> {
        self.put(&NOTICE_BODY, event_id, body)
    }

    /// The cells of the originating user of `lease`. Sealed, the issuer column is never
    /// `NULL`: it says itself whether an issuer was recorded.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn lease_user(
        &self,
        lease: &str,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<LeaseUserCells, AuditError> {
        let Some(ready) = self.ready else {
            return Ok(LeaseUserCells {
                subject: self.clear_tagged(&LEASE_SUBJECT, subject)?,
                issuer: issuer
                    .map(|i| self.put_text(&LEASE_ISSUER, lease, i))
                    .transpose()?,
            });
        };
        let tag = ready.tag(TagField::Subject, subject)?;
        let carried = IssuerCarrier {
            issuer: issuer.map(str::to_owned),
            ix: tag.ix,
            subject: subject.to_owned(),
        };
        Ok(LeaseUserCells {
            subject: tag.tag,
            issuer: Some(self.put_json(&LEASE_ISSUER, lease, &carried)?),
        })
    }

    /// `hop_limits.limits` of `lease`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn hop_limits(&self, lease: &str, limits: &[HopLimit]) -> Result<String, AuditError> {
        self.put_json(&HOP_LIMITS, lease, limits)
    }

    /// `leases.revoke_reason` of `lease`: one envelope for each lease of a cascade.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn revoke_reason(&self, lease: &str, reason: &str) -> Result<String, AuditError> {
        self.put_text(&REVOKE_REASON, lease, reason)
    }

    /// The cells of the console session whose id has the digest `id_sha256`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn console_session(
        &self,
        id_sha256: &[u8; 32],
        subject: &str,
        display: &str,
        claims: &Map<String, Value>,
    ) -> Result<ConsoleCells, AuditError> {
        let key = session_key(id_sha256);
        let (subject, display) = match self.ready {
            Some(ready) => {
                let tag = ready.tag(TagField::Subject, subject)?;
                let carried = DisplayCarrier {
                    display: display.to_owned(),
                    ix: tag.ix,
                    subject: subject.to_owned(),
                };
                (tag.tag, self.put_json(&DISPLAY, &key, &carried)?)
            }
            None => (
                self.clear_tagged(&SESSION_SUBJECT, subject)?,
                self.put_text(&DISPLAY, &key, display)?,
            ),
        };
        Ok(ConsoleCells {
            subject,
            display,
            claims: self.console_claims(id_sha256, claims)?,
        })
    }

    /// `console_sessions.claims` of one session, written again at a step-up.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn console_claims(
        &self,
        id_sha256: &[u8; 32],
        claims: &Map<String, Value>,
    ) -> Result<String, AuditError> {
        let text = Zeroizing::new(claims_text(claims)?);
        self.put_text(&CLAIMS, &session_key(id_sha256), &text)
    }

    /// The cells of the new connection `id` at `provider`. Both sealed values name the provider,
    /// so the row cannot be made one of another provider by its clear column.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a value cannot be sealed; of kind
    /// [`SealingFault::NotConfigured`] with no sealer.
    pub fn connection(
        &self,
        id: &str,
        provider: &str,
        user: &ConnectionUser,
        credential: &ConnectionCredential,
    ) -> Result<ConnectionCells, AuditError> {
        let ready = self.ready.ok_or_else(not_configured)?;
        let tag = ready.tag(TagField::User, &user.tag_value())?;
        let carried = UserCarrier {
            issuer: user.issuer().to_owned(),
            ix: tag.ix,
            provider: provider.to_owned(),
            user_key: user.key().to_owned(),
        };
        Ok(ConnectionCells {
            user_tag: tag.tag,
            user_info: self.put_json(&CONNECTION_USER, id, &carried)?,
            credential: Some(self.connection_credential(id, provider, credential)?),
        })
    }

    /// `user_connections.credential` of the connection `id` at `provider`.
    ///
    /// # Errors
    ///
    /// As [`connection`](Self::connection).
    pub fn connection_credential(
        &self,
        id: &str,
        provider: &str,
        credential: &ConnectionCredential,
    ) -> Result<String, AuditError> {
        // The most the JSON text takes, so that the buffer never grows: one that does leaves a
        // copy of the token behind. A token is printable ASCII, so escapes at most double it, and a
        // provider's name holds nothing to escape.
        const FRAME: usize = 64;
        let most = 2 * credential.token().len() + credential.data_len()? + provider.len() + FRAME;
        let mut text = Zeroizing::new(Vec::with_capacity(most));
        serde_json::to_writer(
            &mut *text,
            &CredentialOut {
                data: credential.data(),
                kind: credential.kind().as_str(),
                provider,
                token: credential.token(),
            },
        )?;
        let sealed = self.put(&CREDENTIAL, id, &text)?;
        String::from_utf8(sealed).map_err(|_| refused(&CREDENTIAL, "an envelope is not text"))
    }
}

// ------------------------------------------------------------------------------------------
// Reading.
// ------------------------------------------------------------------------------------------

/// The content of one cell.
enum Opened<'t> {
    /// Stored clear.
    Clear(&'t [u8]),
    /// Opened from an envelope.
    Sealed(Zeroizing<Vec<u8>>),
}

impl Opened<'_> {
    fn text(&self, column: &SealedColumn) -> Result<String, AuditError> {
        std::str::from_utf8(self.bytes())
            .map(str::to_owned)
            .map_err(|_| refused(column, "the value is not text"))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Clear(b) => b,
            Self::Sealed(b) => b,
        }
    }

    /// The value as JSON. A clear text that does not decode is the error a store gives today;
    /// for an opened one the decoder's words, which can quote content, are left out.
    fn json<T: DeserializeOwned>(&self, column: &SealedColumn) -> Result<T, AuditError> {
        match self {
            Self::Clear(b) => Ok(serde_json::from_slice(b)?),
            Self::Sealed(b) => sealed_json(column, b),
        }
    }
}

fn sealed_json<T: DeserializeOwned>(column: &SealedColumn, b: &[u8]) -> Result<T, AuditError> {
    serde_json::from_slice(b).map_err(|_| refused(column, "the opened value is not of its form"))
}

/// Refuse a value of `column` that was sealed for the provider `sealed` in a row that names
/// `provider`: the row's column is clear, and whoever writes the table can change it.
fn sealed_for(column: &SealedColumn, sealed: &str, provider: &str) -> Result<(), AuditError> {
    if sealed == provider {
        Ok(())
    } else {
        Err(refused(
            column,
            "sealed for another provider than the row's",
        ))
    }
}

/// Turns the stored cells of one tenant's rows back into content, by the read rules of the
/// module, and gives the values a lookup matches. Opening and lookups can call the key service
/// and read the store: use it with no store lock held and no transaction open.
#[derive(Clone, Copy)]
pub struct ValueReader<'a> {
    tenant: &'a str,
    sealer: Option<&'a dyn TenantSealer>,
    values_sealed: bool,
}

impl<'a> ValueReader<'a> {
    /// A reader of the rows of `tenant` (the platform's name for the platform's tables), with
    /// its sealer when it is encrypted. `values_sealed` is whether the tenant's
    /// `values_sealed_at` is set.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when `sealer` is another tenant's.
    pub fn new(
        tenant: &'a str,
        sealer: Option<&'a dyn TenantSealer>,
        values_sealed: bool,
    ) -> Result<Self, AuditError> {
        if let Some(other) = sealer.map(TenantSealer::tenant).filter(|t| *t != tenant) {
            return Err(AuditError::Sealing {
                kind: SealingFault::Refused,
                detail: format!("the sealer of tenant `{other}` was given for `{tenant}`"),
            });
        }
        Ok(Self {
            tenant,
            sealer,
            values_sealed,
        })
    }

    fn open<'t>(
        &self,
        column: &SealedColumn,
        key: &str,
        stored: &'t [u8],
    ) -> Result<Opened<'t>, AuditError> {
        let form = stored_form(column, stored, self.sealer.is_some(), self.values_sealed)?;
        match form {
            StoredForm::Clear => Ok(Opened::Clear(stored)),
            StoredForm::Envelope(e) => self.open_envelope(column, key, &e).map(Opened::Sealed),
        }
    }

    fn open_envelope(
        &self,
        column: &SealedColumn,
        key: &str,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        // `stored_form` refuses an envelope when there is no sealer.
        let sealer = self.sealer.ok_or_else(|| refused(column, "no sealer"))?;
        let parts = [KeyPart::Text(key)];
        sealer.open(&cell(column, self.tenant, &parts), &envelope.to_json())
    }

    /// [`carried_form`] for this reader's tenant.
    fn carried(
        &self,
        column: &SealedColumn,
        stored: Option<&str>,
        tag: &SealedColumn,
        tag_text: &str,
    ) -> Result<StoredForm, AuditError> {
        let sealer = self.sealer.is_some();
        let stored = stored.map(str::as_bytes);
        carried_form(column, stored, tag, tag_text, sealer, self.values_sealed)
    }

    /// Check the tag column `column` of a row whose carrier was opened from an envelope:
    /// `stored` must be the tag of `value` for `field` under the index key `ix`.
    fn check_tag(
        &self,
        column: &SealedColumn,
        field: TagField,
        stored: &str,
        ix: &str,
        value: &str,
    ) -> Result<(), AuditError> {
        let sealer = self.sealer.ok_or_else(|| refused(column, "no sealer"))?;
        if sealer.tag_under(ix, field, value)? == stored {
            Ok(())
        } else {
            Err(refused(
                column,
                format_args!("not the tag of the row's value under index key `{ix}`"),
            ))
        }
    }

    /// The content of the approval `id`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a cell may not be read or does not open, or the call
    /// hash's tag does not match; [`AuditError::Serde`] for a clear cell that does not decode;
    /// a store or chain fault.
    pub fn approval(&self, id: &str, cells: &ApprovalCells) -> Result<ApprovalContent, AuditError> {
        let stored = &cells.arguments;
        let form = self.carried(&ARGUMENTS, Some(stored), &CALL_HASH, &cells.call_hash)?;
        let (arguments, call_hash) = match form {
            StoredForm::Envelope(e) => {
                let b = self.open_envelope(&ARGUMENTS, id, &e)?;
                let c: ArgumentsCarrier<Value> = sealed_json(&ARGUMENTS, &b)?;
                self.check_tag(
                    &CALL_HASH,
                    TagField::CallHash,
                    &cells.call_hash,
                    &c.ix,
                    &c.call_hash,
                )?;
                (c.arguments, c.call_hash)
            }
            StoredForm::Clear => (serde_json::from_str(stored)?, cells.call_hash.clone()),
        };
        let text = |column: &SealedColumn, stored: &str| {
            self.open(column, id, stored.as_bytes())?.text(column)
        };
        Ok(ApprovalContent {
            call_hash,
            server: text(&SERVER, &cells.server)?,
            tool: text(&TOOL, &cells.tool)?,
            arguments,
            labels: self
                .open(&LABELS, id, cells.labels.as_bytes())?
                .json(&LABELS)?,
            chain: self
                .open(&CHAIN, id, cells.chain.as_bytes())?
                .json(&CHAIN)?,
            untrusted_args: match &cells.untrusted_args {
                Some(stored) => self
                    .open(&UNTRUSTED_ARGS, id, stored.as_bytes())?
                    .json(&UNTRUSTED_ARGS)?,
                None => Vec::new(),
            },
            approver_subject: cells
                .approver_subject
                .as_deref()
                .map(|stored| text(&APPROVER_SUBJECT, stored))
                .transpose()?,
        })
    }

    /// The body of the notice `event_id`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn notice_body(&self, event_id: &str, stored: &[u8]) -> Result<Vec<u8>, AuditError> {
        Ok(self.open(&NOTICE_BODY, event_id, stored)?.bytes().to_vec())
    }

    /// The originating user of `lease`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn lease_user(&self, lease: &str, cells: &LeaseUserCells) -> Result<LeaseUser, AuditError> {
        let stored = cells.issuer.as_deref();
        match self.carried(&LEASE_ISSUER, stored, &LEASE_SUBJECT, &cells.subject)? {
            StoredForm::Envelope(e) => {
                let b = self.open_envelope(&LEASE_ISSUER, lease, &e)?;
                let c: IssuerCarrier = sealed_json(&LEASE_ISSUER, &b)?;
                self.check_tag(
                    &LEASE_SUBJECT,
                    TagField::Subject,
                    &cells.subject,
                    &c.ix,
                    &c.subject,
                )?;
                Ok(LeaseUser {
                    issuer: c.issuer,
                    subject: c.subject,
                })
            }
            StoredForm::Clear => Ok(LeaseUser {
                issuer: cells.issuer.clone(),
                subject: cells.subject.clone(),
            }),
        }
    }

    /// The limits of `lease`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval); [`AuditError::Storage`] for a clear value that does
    /// not decode.
    pub fn hop_limits(&self, lease: &str, stored: &str) -> Result<Vec<HopLimit>, AuditError> {
        match self.open(&HOP_LIMITS, lease, stored.as_bytes())? {
            Opened::Clear(b) => serde_json::from_slice(b)
                .map_err(|e| AuditError::Storage(format!("hop limits of `{lease}`: {e}"))),
            Opened::Sealed(b) => sealed_json(&HOP_LIMITS, &b),
        }
    }

    /// Why `lease` was revoked.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn revoke_reason(&self, lease: &str, stored: &str) -> Result<String, AuditError> {
        self.open(&REVOKE_REASON, lease, stored.as_bytes())?
            .text(&REVOKE_REASON)
    }

    /// The reason `stored` when it is clear, or `None` for an envelope. No key is used.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the text may not be read, whatever the keys are.
    pub(crate) fn clear_revoke_reason(&self, stored: &str) -> Result<Option<String>, AuditError> {
        let sealer = self.sealer.is_some();
        let form = stored_form(
            &REVOKE_REASON,
            stored.as_bytes(),
            sealer,
            self.values_sealed,
        )?;
        Ok((form == StoredForm::Clear).then(|| stored.to_owned()))
    }

    /// The content of the console session whose id has the digest `id_sha256`.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval).
    pub fn console_session(
        &self,
        id_sha256: &[u8; 32],
        cells: &ConsoleCells,
    ) -> Result<ConsoleContent, AuditError> {
        let key = session_key(id_sha256);
        let (subject, display) = match self.open(&DISPLAY, &key, cells.display.as_bytes())? {
            Opened::Sealed(b) => {
                let c: DisplayCarrier = sealed_json(&DISPLAY, &b)?;
                self.check_tag(
                    &SESSION_SUBJECT,
                    TagField::Subject,
                    &cells.subject,
                    &c.ix,
                    &c.subject,
                )?;
                (c.subject, c.display)
            }
            clear @ Opened::Clear(_) => {
                clear_beside_clear(&SESSION_SUBJECT, &cells.subject)?;
                (cells.subject.clone(), clear.text(&DISPLAY)?)
            }
        };
        let claims = match self.open(&CLAIMS, &key, cells.claims.as_bytes())? {
            Opened::Clear(_) => claims_from_text(&cells.claims)?,
            Opened::Sealed(b) => sealed_json(&CLAIMS, &b)?,
        };
        Ok(ConsoleContent {
            subject,
            display,
            claims,
        })
    }

    /// Whose session it is, from `display` alone: the data key is used and no index key, so the
    /// stored tag is not compared with what `display` says. For a session that cannot be looked
    /// up because an index key cannot be used; no session is used on this word.
    ///
    /// # Errors
    ///
    /// As [`approval`](Self::approval). Of kind [`SealingFault::Refused`] only for a session that
    /// [`console_session`](Self::console_session) refuses too, whatever the index keys are.
    pub(crate) fn console_subject(
        &self,
        id_sha256: &[u8; 32],
        cells: &ConsoleCells,
    ) -> Result<String, AuditError> {
        let key = session_key(id_sha256);
        match self.open(&DISPLAY, &key, cells.display.as_bytes())? {
            Opened::Sealed(b) => Ok(sealed_json::<DisplayCarrier>(&DISPLAY, &b)?.subject),
            Opened::Clear(_) => {
                clear_beside_clear(&SESSION_SUBJECT, &cells.subject)?;
                Ok(cells.subject.clone())
            }
        }
    }

    /// The content of the connection `id`, whose row names `provider`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a cell may not be read or does not open, was sealed for
    /// another provider, or the user's tag does not match; a store or chain fault.
    pub fn connection(
        &self,
        id: &str,
        provider: &str,
        cells: &ConnectionCells,
    ) -> Result<ConnectionContent, AuditError> {
        let (user, ix) = self.connection_carrier(id, provider, &cells.user_info)?;
        self.check_tag(
            &CONNECTION_TAG,
            TagField::User,
            &cells.user_tag,
            &ix,
            &user.tag_value(),
        )?;
        let credential = self.stored_credential(id, provider, cells)?;
        Ok(ConnectionContent { user, credential })
    }

    /// The credential in `cells`, if the row holds one.
    fn stored_credential(
        &self,
        id: &str,
        provider: &str,
        cells: &ConnectionCells,
    ) -> Result<Option<ConnectionCredential>, AuditError> {
        cells
            .credential
            .as_deref()
            .map(|stored| self.connection_credential(id, provider, stored))
            .transpose()
    }

    /// The content of the connection `id`, found by its id: [`connection`](Self::connection)
    /// without a look at the tag, so with the data key only. Both values are bound to the id and
    /// name the provider, so the credential is that of the user beside it there, whatever the tag
    /// says.
    ///
    /// # Errors
    ///
    /// As [`connection`](Self::connection).
    pub(crate) fn connection_by_id(
        &self,
        id: &str,
        provider: &str,
        cells: &ConnectionCells,
    ) -> Result<ConnectionContent, AuditError> {
        Ok(ConnectionContent {
            user: self.connection_user(id, provider, &cells.user_info)?,
            credential: self.stored_credential(id, provider, cells)?,
        })
    }

    /// Whose connection `id` is, by `user_info` alone: the data key is used and no index key, so
    /// the stored tag is not compared with it. For lists, and for a row that cannot be looked
    /// up because an index key cannot be used.
    ///
    /// # Errors
    ///
    /// As [`connection`](Self::connection).
    pub(crate) fn connection_user(
        &self,
        id: &str,
        provider: &str,
        stored: &str,
    ) -> Result<ConnectionUser, AuditError> {
        self.connection_carrier(id, provider, stored)
            .map(|(user, _)| user)
    }

    /// The user in `user_info`, and the id of the index key the row's tag was made under.
    fn connection_carrier(
        &self,
        id: &str,
        provider: &str,
        stored: &str,
    ) -> Result<(ConnectionUser, String), AuditError> {
        let opened = self.open(&CONNECTION_USER, id, stored.as_bytes())?;
        let c: UserCarrier = sealed_json(&CONNECTION_USER, opened.bytes())?;
        sealed_for(&CONNECTION_USER, &c.provider, provider)?;
        let user = ConnectionUser::new(c.issuer, c.user_key)
            .map_err(|_| refused(&CONNECTION_USER, "the opened value is not of its form"))?;
        Ok((user, c.ix))
    }

    fn connection_credential(
        &self,
        id: &str,
        provider: &str,
        stored: &str,
    ) -> Result<ConnectionCredential, AuditError> {
        let opened = self.open(&CREDENTIAL, id, stored.as_bytes())?;
        let c: CredentialIn = sealed_json(&CREDENTIAL, opened.bytes())?;
        sealed_for(&CREDENTIAL, &c.provider, provider)?;
        CredentialKind::parse(&c.kind)
            .and_then(|kind| ConnectionCredential::new(kind, c.token, c.data).ok())
            .ok_or_else(|| refused(&CREDENTIAL, "the opened value is not of its form"))
    }

    /// What a tag column can hold in the rows whose value is `value`: with no sealer the value
    /// itself; with one, its tag under each index key of the tenant
    /// ([`TenantSealer::lookup_tags`]), and the value itself too while clear rows are still
    /// read.
    ///
    /// # Errors
    ///
    /// As [`TenantSealer::lookup_tags`]: never a shorter list.
    pub fn lookup(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        let Some(sealer) = self.sealer else {
            return Ok(vec![value.to_owned()]);
        };
        let mut out = sealer.lookup_tags(field, value, fresh)?;
        out.extend(self.clear_form(value));
        Ok(out)
    }

    /// [`lookup`](Self::lookup) with `fresh`, key by key ([`TenantSealer::lookup_each`]): what
    /// the column can hold of `value` in a clear row, if it can hold one, and the tag under each
    /// index key or why that key cannot be used.
    ///
    /// # Errors
    ///
    /// As [`TenantSealer::lookup_each`].
    pub(crate) fn lookup_each(
        &self,
        field: TagField,
        value: &str,
    ) -> Result<(Option<String>, Vec<IndexTag>), AuditError> {
        let keys = match self.sealer {
            Some(sealer) => sealer.lookup_each(field, value)?,
            None => return Ok((Some(value.to_owned()), Vec::new())),
        };
        Ok((self.clear_form(value), keys))
    }

    /// `value` as a clear row of an encrypted tenant holds it in a tag column, while clear rows
    /// are still read. No clear row holds a text of the form of a tag, and one would match
    /// another value's sealed rows.
    fn clear_form(&self, value: &str) -> Option<String> {
        (!self.values_sealed && !is_tag(value)).then(|| value.to_owned())
    }
}

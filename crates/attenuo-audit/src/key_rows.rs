//! The key rows of customer-held encryption keys (ADR-0040 section 3, plan PR 4): the table
//! `encryption_keys` of schema 21, one row per wrapped DEK or index key of a tenant.
//!
//! A row holds a key wrapped under the tenant's KEK, never the key itself: the backend and the
//! KEK's reference and version, the wrapped bytes, the key's commitment (64 lowercase hex
//! characters), its state, the node that made it and that node's epoch, and when it was made
//! and retired. The key ring of the server (`attenuo-server`, `encryption::ring`) is the only
//! writer. It reads a row back to unwrap the key and checks the key against the commitment in
//! the tenant's audit chain, not only against the row: the row is not hashed into the chain,
//! so whoever can write the database can change it.
//!
//! [`KeyRowsIn`] is what a store implements. Every method names its tenant (the default tenant,
//! the platform or a tenant of the store) and reads or changes only that tenant's rows. The
//! memory, SQLite and Postgres lease stores implement it; the conformance suite runs the same
//! cases on each (`tests/conformance/cases/key_rows.rs`).
//!
//! The stores refuse a row whose columns are not of the form the schema checks
//! ([`KeyRow::check`]), before any statement, so that the memory store agrees with the
//! databases. The schema's own checks stay as the last word.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::error::AuditError;

/// What a key row's key is for: the `purpose` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyRowPurpose {
    /// A data key (DEK), which seals records and values.
    Dek,
    /// An index key, which makes keyed tags.
    Index,
}

impl KeyRowPurpose {
    /// `dek` or `index`, as stored.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dek => "dek",
            Self::Index => "index",
        }
    }

    /// The purpose stored as `text`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for anything other than `dek` or `index`.
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        match text {
            "dek" => Ok(Self::Dek),
            "index" => Ok(Self::Index),
            other => Err(AuditError::Storage(format!(
                "a key row's purpose is `{other}`, not dek or index"
            ))),
        }
    }
}

/// A key row's state: the `state` column.
///
/// - `spare`: made ahead of need by one node, held unwrapped in that node's memory, and
///   claimed by it (`claimed_by`, `claimed_epoch`). Only that node moves it to `active`.
/// - `active`: in use, or made for use, by the node that made it.
/// - `retired`: no longer used to seal; still used to open what it sealed.
///
/// No trigger orders the states; the store's methods move a row only from `spare` to
/// `active` ([`KeyRowsIn::activate_spare`]) and from either to `retired`
/// ([`KeyRowsIn::retire_key_row`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRowState {
    /// Made ahead of need and claimed by one node.
    Spare,
    /// In use.
    Active,
    /// No longer used to seal.
    Retired,
}

impl KeyRowState {
    /// `spare`, `active` or `retired`, as stored.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spare => "spare",
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }

    /// The state stored as `text`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for anything else.
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        match text {
            "spare" => Ok(Self::Spare),
            "active" => Ok(Self::Active),
            "retired" => Ok(Self::Retired),
            other => Err(AuditError::Storage(format!(
                "a key row's state is `{other}`, not spare, active or retired"
            ))),
        }
    }
}

/// The longest key id, KEK backend name and KEK reference a row holds, and the largest
/// wrapped key.
const MAX_ID: usize = 64;
const MAX_BACKEND: usize = 32;
const MAX_KEK_REF: usize = 512;
const MAX_WRAPPED: usize = 8192;
/// The longest node name before the `/` of a node id.
const MAX_NODE_NAME: usize = 64;

/// One row of `encryption_keys`, without its tenant (every method of [`KeyRowsIn`] names it).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyRow {
    /// The key's id (`dek_id`): 1 to 64 of `A-Z a-z 0-9 - _`. DEKs and index keys of one
    /// tenant share the id space.
    pub id: String,
    /// What the key is for.
    pub purpose: KeyRowPurpose,
    /// The KEK's backend (`file`, `vault`): 1 to 32 of `a-z 0-9 -`.
    pub kek_backend: String,
    /// The KEK's printable reference: 1 to 512 characters.
    pub kek_ref: String,
    /// The KEK version that wrapped the key: at least 1.
    pub kek_version: u32,
    /// The backend's wrapped bytes: 1 to 8192.
    pub wrapped: Vec<u8>,
    /// The key's commitment: 64 lowercase hex characters.
    pub commitment: String,
    /// The row's state.
    pub state: KeyRowState,
    /// The node that made the key (`<name>/<32 lowercase hex digits>`); required for a spare.
    pub claimed_by: Option<String>,
    /// That node's epoch when it made the key; required for a spare.
    pub claimed_epoch: Option<u64>,
    /// When the key was made.
    pub created_at: OffsetDateTime,
    /// When the row was retired: set exactly when the state is `retired`.
    pub retired_at: Option<OffsetDateTime>,
}

impl fmt::Debug for KeyRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRow")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("kek_backend", &self.kek_backend)
            .field("kek_ref", &self.kek_ref)
            .field("kek_version", &self.kek_version)
            .field("wrapped_len", &self.wrapped.len())
            .field("commitment", &self.commitment)
            .field("state", &self.state)
            .field("claimed_by", &self.claimed_by)
            .field("claimed_epoch", &self.claimed_epoch)
            .field("created_at", &self.created_at)
            .field("retired_at", &self.retired_at)
            .finish()
    }
}

/// Whether `id` is 1 to 64 of `A-Z a-z 0-9 - _`.
pub(crate) fn valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `node` is a node id: a name of 1 to 64 printable ASCII characters without a
/// space, `/`, then 32 lowercase hex digits.
pub fn valid_node_id(node: &str) -> bool {
    let Some((name, suffix)) = node.rsplit_once('/') else {
        return false;
    };
    !name.is_empty()
        && name.len() <= MAX_NODE_NAME
        && name.bytes().all(|b| (b'!'..=b'~').contains(&b))
        && suffix.len() == 32
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `backend` names a KEK backend: 1 to 32 of `a-z 0-9 -`.
pub(crate) fn valid_kek_backend(backend: &str) -> bool {
    !backend.is_empty()
        && backend.len() <= MAX_BACKEND
        && backend
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `reference` is a KEK reference: 1 to 512 characters, none of them NUL.
pub(crate) fn valid_kek_ref(reference: &str) -> bool {
    (1..=MAX_KEK_REF).contains(&reference.chars().count()) && !reference.contains('\0')
}

/// Whether `commitment` is 64 lowercase hex digits.
pub(crate) fn valid_commitment(commitment: &str) -> bool {
    commitment.len() == 64
        && commitment
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The schema version whose step lets the server on Postgres replace a wrapped key and the sealed
/// run-limit keys, and keeps what it replaced (`encryption_replaced`). SQLite takes the number
/// and changes nothing.
pub(crate) const REPLACED_KEYS_SCHEMA: u32 = 28;

/// What a rewrap puts in the place of a row's wrapped key: the same key, wrapped again.
#[derive(Clone, PartialEq, Eq)]
pub struct Rewrapped {
    /// The KEK's backend.
    pub kek_backend: String,
    /// The KEK's printable reference.
    pub kek_ref: String,
    /// The KEK version that wrapped it.
    pub kek_version: u32,
    /// The wrapped bytes.
    pub wrapped: Vec<u8>,
}

impl fmt::Debug for Rewrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rewrapped")
            .field("kek_backend", &self.kek_backend)
            .field("kek_ref", &self.kek_ref)
            .field("kek_version", &self.kek_version)
            .field("wrapped_len", &self.wrapped.len())
            .finish()
    }
}

impl Rewrapped {
    /// Whether each member is of the form [`KeyRow::check`] asks of its column.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] naming the first that is not.
    pub fn check(&self) -> Result<(), AuditError> {
        if !valid_kek_backend(&self.kek_backend) {
            return Err(invalid("KEK backend"));
        }
        if !valid_kek_ref(&self.kek_ref) {
            return Err(invalid("KEK reference"));
        }
        if self.kek_version == 0 {
            return Err(invalid("KEK version"));
        }
        if self.wrapped.is_empty() || self.wrapped.len() > MAX_WRAPPED {
            return Err(invalid("wrapped key"));
        }
        Ok(())
    }
}

fn invalid(what: &str) -> AuditError {
    AuditError::Storage(format!("a key row's {what} is not of the stored form"))
}

impl KeyRow {
    /// Whether every column is of the form the schema checks: the id, the backend, the KEK
    /// reference and version, the wrapped bytes, the commitment, the node id, a spare's
    /// claim, and `retired_at` set exactly when the state is `retired`. Every store checks a
    /// row with this before it writes it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] naming the first column that is not.
    pub fn check(&self) -> Result<(), AuditError> {
        if !valid_key_id(&self.id) {
            return Err(invalid("id"));
        }
        if !valid_kek_backend(&self.kek_backend) {
            return Err(invalid("KEK backend"));
        }
        if !valid_kek_ref(&self.kek_ref) {
            return Err(invalid("KEK reference"));
        }
        if self.kek_version == 0 {
            return Err(invalid("KEK version"));
        }
        if self.wrapped.is_empty() || self.wrapped.len() > MAX_WRAPPED {
            return Err(invalid("wrapped key"));
        }
        if !valid_commitment(&self.commitment) {
            return Err(invalid("commitment"));
        }
        if let Some(node) = &self.claimed_by {
            if !valid_node_id(node) {
                return Err(invalid("node id"));
            }
        }
        if let Some(epoch) = self.claimed_epoch {
            if i64::try_from(epoch).is_err() {
                return Err(invalid("epoch"));
            }
        }
        if self.state == KeyRowState::Spare
            && (self.claimed_by.is_none() || self.claimed_epoch.is_none())
        {
            return Err(invalid("claim (a spare names its node and epoch)"));
        }
        if (self.state == KeyRowState::Retired) != self.retired_at.is_some() {
            return Err(invalid("retired_at (set exactly when retired)"));
        }
        Ok(())
    }

    /// The node name of `claimed_by`: what comes before its `/`.
    pub fn node_name(&self) -> Option<&str> {
        self.claimed_by
            .as_deref()
            .and_then(|n| n.rsplit_once('/'))
            .map(|(name, _)| name)
    }
}

/// `rows` in the order every store returns them: by `created_at`, then by id.
pub(crate) fn sort_rows(rows: &mut [KeyRow]) {
    rows.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// The key rows of customer-held encryption keys, every method naming its tenant (ADR-0040
/// section 3). A method reads or changes only the rows of the tenant it names: a row of one
/// tenant is unknown to every other, and two tenants may hold rows of the same id.
///
/// The writes are the key ring's: a new row, a spare made active by the node that claimed it,
/// a row retired, a row's key wrapped again. No method deletes a row: that does only a shred
/// (schema 21's `encryption_shred` on Postgres, plan PR 12).
///
/// # Errors
///
/// Every method can fail on a store fault, as listed on [`LeaseStore`](crate::LeaseStore);
/// a row read back that is not of the stored form is [`AuditError::Storage`].
pub trait KeyRowsIn: Send + Sync {
    /// Insert `row` for `tenant`. Returns `false`, with nothing changed, when the tenant
    /// already holds a row of that id (whatever its purpose). When this returns `Ok(true)`
    /// the row is committed (on SQLite with `synchronous=FULL`), so a key sealed under it
    /// after the call is never found without its row.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a row not of the stored form ([`KeyRow::check`]), with
    /// nothing written; a store fault.
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError>;

    /// The row `id` of `tenant`, or `None`.
    ///
    /// # Errors
    ///
    /// A store fault, or a row not of the stored form.
    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError>;

    /// Every row of `tenant`, by `created_at` and then id.
    ///
    /// # Errors
    ///
    /// As [`key_row`](Self::key_row).
    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError>;

    /// Move the spare `id` of `tenant` to `active`, only when it is a spare claimed by
    /// `node` at `epoch`. Returns whether it moved. The claim is kept, so the row still names
    /// the node that made it.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError>;

    /// Retire the row `id` of `tenant` at `at`, from `spare` or `active`. Returns whether it
    /// changed; a retired row keeps its first `retired_at`.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// Retire the row `id` of `tenant` at `at` only while it is `spare`: a spare that another
    /// process took into use since it was read stays `active`. Returns whether it changed.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// Put `now` in the place of the wrapped key of the row `id` of `tenant`, with its KEK's
    /// backend, reference and version, in one write, only while the row holds the bytes
    /// `before`, and never an older version of the same KEK. Nothing else of the row changes, in
    /// whichever state it is. Returns whether it changed. That `now` holds the same key is for
    /// the caller to know: it unwraps it and compares before.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a `now` not of the stored form ([`Rewrapped::check`]); a
    /// store fault.
    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError>;

    /// Since when every value of `tenant` in this store is sealed
    /// (`encryption_state.values_sealed_at`), or `None` while clear values may remain. Once
    /// set it never changes, so a store may answer a set time from memory; an unset one is
    /// read again on every call. It decides whether a clear value of an encrypted tenant may
    /// still be read ([`crate::value_seal`]). Nothing sets it yet: `attenuo store
    /// seal-existing` will, once it has sealed the last clear value (plan PR 13).
    ///
    /// # Errors
    ///
    /// A store fault, or a time that does not parse.
    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError>;
}

/// Tests: set [`KeyRowsIn::values_sealed_at`], which no shipped code writes yet.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub trait SetValuesSealed {
    /// Write the `encryption_state` row of `tenant`, with no time or with `at`.
    ///
    /// # Errors
    ///
    /// A store fault: on the databases also when another time is set already.
    fn set_values_sealed_at_for_tests(
        &self,
        tenant: &TenantId,
        at: Option<OffsetDateTime>,
    ) -> Result<(), AuditError>;
}

/// The set answers of [`KeyRowsIn::values_sealed_at`], kept by a database's store: a set time
/// never changes, so it is read once. An unset one is never kept. The lock is held for the
/// map only, never across a statement.
#[derive(Debug, Default)]
pub(crate) struct SealedSince(Mutex<BTreeMap<String, OffsetDateTime>>);

impl SealedSince {
    /// The kept time of the tenant called `tenant`, or what `read` gives, kept when it is set.
    pub(crate) fn get_or(
        &self,
        tenant: &str,
        read: impl FnOnce() -> Result<Option<OffsetDateTime>, AuditError>,
    ) -> Result<Option<OffsetDateTime>, AuditError> {
        let kept = self.0.lock()?.get(tenant).copied();
        if kept.is_some() {
            return Ok(kept);
        }
        let read = read()?;
        if let Some(at) = read {
            self.0.lock()?.insert(tenant.to_owned(), at);
        }
        Ok(read)
    }
}

/// The key rows of [`MemoryLeaseStore`](crate::MemoryLeaseStore), and since when each
/// tenant's values are all sealed.
#[derive(Debug, Default)]
pub(crate) struct MemoryKeyRows(
    Mutex<BTreeMap<(TenantId, String), KeyRow>>,
    Mutex<BTreeMap<TenantId, OffsetDateTime>>,
);

#[cfg(any(test, feature = "testing"))]
impl SetValuesSealed for MemoryKeyRows {
    fn set_values_sealed_at_for_tests(
        &self,
        tenant: &TenantId,
        at: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        if let Some(at) = at {
            self.1.lock()?.insert(tenant.clone(), at);
        }
        Ok(())
    }
}

impl KeyRowsIn for MemoryKeyRows {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        row.check()?;
        let mut rows = self.0.lock()?;
        let key = (tenant.clone(), row.id.clone());
        if rows.contains_key(&key) {
            return Ok(false);
        }
        let mut row = row.clone();
        row.created_at = row.created_at.to_offset(time::UtcOffset::UTC);
        row.retired_at = row.retired_at.map(|t| t.to_offset(time::UtcOffset::UTC));
        rows.insert(key, row);
        Ok(true)
    }

    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        Ok(self
            .0
            .lock()?
            .get(&(tenant.clone(), id.to_owned()))
            .cloned())
    }

    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        let mut out: Vec<KeyRow> = self
            .0
            .lock()?
            .iter()
            .filter(|((t, _), _)| t == tenant)
            .map(|(_, r)| r.clone())
            .collect();
        sort_rows(&mut out);
        Ok(out)
    }

    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        let mut rows = self.0.lock()?;
        match rows.get_mut(&(tenant.clone(), id.to_owned())) {
            Some(r)
                if r.state == KeyRowState::Spare
                    && r.claimed_by.as_deref() == Some(node)
                    && r.claimed_epoch == Some(epoch) =>
            {
                r.state = KeyRowState::Active;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let mut rows = self.0.lock()?;
        match rows.get_mut(&(tenant.clone(), id.to_owned())) {
            Some(r) if r.state != KeyRowState::Retired => {
                r.state = KeyRowState::Retired;
                r.retired_at = Some(at.to_offset(time::UtcOffset::UTC));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let mut rows = self.0.lock()?;
        match rows.get_mut(&(tenant.clone(), id.to_owned())) {
            Some(r) if r.state == KeyRowState::Spare => {
                r.state = KeyRowState::Retired;
                r.retired_at = Some(at.to_offset(time::UtcOffset::UTC));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError> {
        now.check()?;
        let mut rows = self.0.lock()?;
        match rows.get_mut(&(tenant.clone(), id.to_owned())) {
            Some(r)
                if r.wrapped == before
                    && ((&r.kek_backend, &r.kek_ref) != (&now.kek_backend, &now.kek_ref)
                        || r.kek_version <= now.kek_version) =>
            {
                r.kek_backend.clone_from(&now.kek_backend);
                r.kek_ref.clone_from(&now.kek_ref);
                r.kek_version = now.kek_version;
                r.wrapped.clone_from(&now.wrapped);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        Ok(self.1.lock()?.get(tenant).copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> KeyRow {
        KeyRow {
            id: "dek-1".into(),
            purpose: KeyRowPurpose::Dek,
            kek_backend: "file".into(),
            kek_ref: "/etc/attenuo/kek".into(),
            kek_version: 1,
            wrapped: vec![1; 60],
            commitment: "ab".repeat(32),
            state: KeyRowState::Active,
            claimed_by: Some(format!("node-a/{}", "0".repeat(32))),
            claimed_epoch: Some(0),
            created_at: OffsetDateTime::UNIX_EPOCH,
            retired_at: None,
        }
    }

    #[test]
    fn a_row_of_the_stored_form_passes_and_each_column_is_checked() {
        row().check().unwrap();
        type Edit = Box<dyn Fn(&mut KeyRow)>;
        let bad: Vec<(&str, Edit)> = vec![
            ("id", Box::new(|r| r.id = "a b".into())),
            ("id", Box::new(|r| r.id = "x".repeat(65))),
            ("KEK backend", Box::new(|r| r.kek_backend = "File".into())),
            ("KEK reference", Box::new(|r| r.kek_ref = String::new())),
            ("KEK version", Box::new(|r| r.kek_version = 0)),
            ("wrapped key", Box::new(|r| r.wrapped = Vec::new())),
            ("wrapped key", Box::new(|r| r.wrapped = vec![0; 8193])),
            ("commitment", Box::new(|r| r.commitment = "AB".repeat(32))),
            ("commitment", Box::new(|r| r.commitment = "ab".repeat(31))),
            (
                "node id",
                Box::new(|r| r.claimed_by = Some("node-a".into())),
            ),
            (
                "node id",
                Box::new(|r| r.claimed_by = Some(format!("node a/{}", "0".repeat(32)))),
            ),
            ("epoch", Box::new(|r| r.claimed_epoch = Some(u64::MAX))),
            (
                "claim",
                Box::new(|r| {
                    r.state = KeyRowState::Spare;
                    r.claimed_epoch = None;
                }),
            ),
            ("retired_at", Box::new(|r| r.state = KeyRowState::Retired)),
            (
                "retired_at",
                Box::new(|r| r.retired_at = Some(OffsetDateTime::UNIX_EPOCH)),
            ),
        ];
        for (what, change) in bad {
            let mut r = row();
            change(&mut r);
            let e = r.check().unwrap_err().to_string();
            assert!(e.contains(what), "{what}: {e}");
        }
    }

    #[test]
    fn node_ids_and_names() {
        assert!(valid_node_id(&format!("a/{}", "f".repeat(32))));
        assert!(!valid_node_id(&format!("a/{}", "F".repeat(32))));
        assert!(!valid_node_id(&format!("/{}", "f".repeat(32))));
        assert!(!valid_node_id(&format!(
            "{}/{}",
            "n".repeat(65),
            "f".repeat(32)
        )));
        assert_eq!(row().node_name(), Some("node-a"));
    }

    #[test]
    fn the_debug_form_holds_no_wrapped_bytes() {
        let text = format!("{:?}", row());
        assert!(text.contains("wrapped_len: 60"), "{text}");
        assert!(!text.contains("[1, 1"), "{text}");
    }
}

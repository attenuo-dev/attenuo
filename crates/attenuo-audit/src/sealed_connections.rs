//! What the SQLite and the Postgres store both do outside their transactions to keep the
//! connections of users ([`crate::user_connections`]) sealed (ADR-0040 section 6, ADR-0046
//! section 8).
//!
//! The rule of [`crate::sealed_rows`] holds here too: everything that can call the key service
//! runs with no lock of the store held and no transaction open.
//!
//! **A user has a tag per index key**, and an index key can be made at any time, by this process
//! or by another one. An index key is recorded in the tenant's audit chain before anything is
//! tagged under it, so reading the keys again after a transaction finds every key that a row
//! committed before it can be tagged under. What follows from that:
//!
//! - **A sign-in** ([`put`]) deletes the user's older rows under every tag it knows in the
//!   transaction that stores the new one. Another process can store a row of the same user under
//!   a key this one did not know, and neither transaction then sees the other's row. So the keys
//!   are read again after the commit, and the user's rows under the new ones that are **older**
//!   than the new row are deleted. `position` says which is older: the database counts it up at
//!   each insert, sign-ins of one tenant commit in its order, and no number is given twice. Of
//!   two sign-ins at the same time the later one therefore deletes the earlier one's row, and
//!   never the other way round.
//! - **A read** ([`read`]) takes the newest row under every tag, and looks at the keys again
//!   afterwards: with a new one it reads once more. So it neither misses a row that was replaced
//!   under a new key while it looked, nor answers an older one beside a newer.
//! - **The list of a user's own** ([`list_user`]) looks in the same way, and takes the newest row
//!   of each provider.
//! - **The end of a user's connections** ([`delete_user`]) goes on until there is no new key, as
//!   the end of an account's console sessions does ([`crate::sealed_console::end_account`]).
//!
//! **An index key that cannot be used.** A sign-in and a read then fail: a row of the user could
//! be stored under it, and to go on would be to miss it and not say so. The deletion of a user's
//! connections does what it can. The rows it cannot look up it finds by opening `user_info` of
//! every row of the tenant that is stored under none of the tags it has. That takes the data key
//! only. What does not open stays and is counted, and the answer is then an error, never a
//! success. This is another choice than for the console, where a session that is refused, or
//! whose data key the key service refuses, is ended with the account's: here it would delete the
//! sign-ins of other users at a tool because one key row is damaged, and an operator can delete
//! such a row by its id or with its provider.
//!
//! **What was deleted is named also when a call fails.** The rows that a transaction deleted are
//! in its answer, and an error after it carries them ([`AuditError::ConnectionsDeletedInPart`]),
//! so that the caller can record them and forget what it kept of them.
//!
//! **A commit whose answer did not arrive** may have been made ([`WriteFault`]). Rows that such a
//! transaction would have deleted count as rows that may be gone: the error is then
//! [`AuditError::ConnectionsDeletedInPart`] too, and does not name them, since nobody knows. A
//! sign-in takes its new row back in that case as well. When the row was there, the transaction
//! was committed, and then what it replaced is known.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::error::{AuditError, SealingFault};
use crate::seal::{TagField, ValueEnvelope};
use crate::sealed_rows::{with_ready, Forms, FormsByKey, Ready, TenantValues, READS_OF_THE_KEYS};
use crate::user_connections::{
    check_provider, check_tenant, not_configured, valid_connection_id, ConnectionChange,
    ConnectionCredential, ConnectionOfUser, ConnectionPage, ConnectionRef, ConnectionState,
    ConnectionUser, DeletedConnection, ListedConnection, ListedUser, NewConnectionId,
    ProviderDeletion, PutConnection, PutError, UserConnection, MAX_CONNECTIONS_DELETED,
    MAX_CONNECTIONS_LISTED,
};
use crate::value_seal::{ConnectionCells, ConnectionContent, TenantSealer, ValueReader};

/// A new row.
pub(crate) struct NewConnection<'a> {
    pub(crate) id: &'a str,
    pub(crate) provider: &'a str,
    pub(crate) cells: &'a ConnectionCells,
    pub(crate) at: OffsetDateTime,
}

/// A row as stored.
pub(crate) struct StoredConnection {
    pub(crate) at: ConnectionRef,
    pub(crate) provider: String,
    pub(crate) cells: ConnectionCells,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) updated_at: OffsetDateTime,
}

/// The credential that takes the place of a row's, and the provider that it was sealed for: the
/// row has to name the same.
#[derive(Clone, Copy)]
pub(crate) struct NewCredential<'a> {
    pub(crate) provider: &'a str,
    pub(crate) cell: &'a str,
}

/// A row as a list reads it: without the credential.
pub(crate) struct ListedRow {
    pub(crate) at: ConnectionRef,
    pub(crate) provider: String,
    pub(crate) user_info: String,
    pub(crate) state: ConnectionState,
    pub(crate) position: i64,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) updated_at: OffsetDateTime,
}

/// The user of a row, as stored.
pub(crate) struct UserRow {
    pub(crate) position: i64,
    pub(crate) id: String,
    pub(crate) provider: String,
    pub(crate) user_info: String,
}

/// Why a write transaction failed.
#[derive(Debug)]
pub(crate) struct WriteFault<T> {
    pub(crate) error: AuditError,
    /// What the transaction did if it was committed all the same: an error of the commit does not
    /// say. `None` when it is known that nothing was written.
    pub(crate) may_stand: Option<T>,
}

/// What a write transaction did, or why it failed.
pub(crate) type Wrote<T> = Result<T, WriteFault<T>>;

impl<T> From<AuditError> for WriteFault<T> {
    fn from(error: AuditError) -> Self {
        Self {
            error,
            may_stand: None,
        }
    }
}

/// What a write transaction did that ended with `ended` and whose body gave `done`, or `None`
/// when the body failed.
pub(crate) fn wrote<T>(ended: Result<(), AuditError>, done: Option<T>) -> Wrote<T> {
    match (ended, done) {
        (Ok(()), Some(out)) => Ok(out),
        (Ok(()), None) => Err(AuditError::Storage("a transaction did not run".into()).into()),
        // Fenced before the commit: rolled back.
        (Err(error @ AuditError::LeaderFenced { .. }), _) => Err(error.into()),
        (Err(error), may_stand) => Err(WriteFault { error, may_stand }),
    }
}

/// What the functions of this module need of a store. Each method is one transaction, durable
/// when it returns, and none holds a lock once it has returned. Each reads or changes only the
/// rows of the tenant it names. A write says when it failed whether it may have been committed
/// ([`WriteFault`]).
///
/// A write can fail and be committed later all the same, where the server goes on with it when
/// its client has given up. [`delete_row`](Self::delete_row),
/// [`delete_provider_rows`](Self::delete_provider_rows) and
/// [`delete_tagged`](Self::delete_tagged) wait for each [`put_row`](Self::put_row) of the tenant
/// that may still be, and fail when that takes too long: what they do not find is not on its way.
/// Nor is it in the file of a store whose commit failed at the sync: where that can be, they write
/// also when they find nothing.
pub(crate) trait ConnectionRows {
    /// The sealer of `tenant`, or `None` when it is not encrypted.
    fn sealer(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>>;

    /// Begin and end a write transaction that writes nothing: whether one can be made now.
    fn can_write(&self, tenant: &TenantId) -> Result<(), AuditError>;

    /// Delete the rows of `new`'s provider stored under one of `tags` and insert `new`: its
    /// position, which is after that of every row the tenant ever had, and what was deleted.
    fn put_row(
        &self,
        tenant: &TenantId,
        new: &NewConnection<'_>,
        tags: &[String],
    ) -> Wrote<(i64, Vec<DeletedConnection>)>;

    /// Delete the rows of `provider` stored under one of `tags` with a position before `before`.
    fn delete_older(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
        before: i64,
    ) -> Wrote<Vec<DeletedConnection>>;

    /// The row of `provider` stored under one of `tags` with the last position.
    fn newest(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
    ) -> Result<Option<StoredConnection>, AuditError>;

    /// The row `id`.
    fn row(&self, tenant: &TenantId, id: &str) -> Result<Option<StoredConnection>, AuditError>;

    /// The rows of every provider stored under one of `tags`, the last position first.
    fn tagged(&self, tenant: &TenantId, tags: &[String]) -> Result<Vec<ListedRow>, AuditError>;

    /// Put `credential` in the row `of`, or drop the one there and mark the row with `None`, if
    /// the row has the version of `of` and is connected. The version goes up by one. A row that
    /// names another provider than `credential` does is not the row `of`.
    fn change(
        &self,
        tenant: &TenantId,
        of: &ConnectionRef,
        credential: Option<NewCredential<'_>>,
        at: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError>;

    /// Delete the row `id`, if there is one.
    fn delete_row(&self, tenant: &TenantId, id: &str) -> Wrote<Option<DeletedConnection>>;

    /// Delete `max` rows of `provider`, or all of them when there are fewer.
    fn delete_provider_rows(
        &self,
        tenant: &TenantId,
        provider: &str,
        max: usize,
    ) -> Wrote<ProviderDeletion>;

    /// Delete the rows of every provider stored under one of `tags`.
    fn delete_tagged(&self, tenant: &TenantId, tags: &[String]) -> Wrote<Vec<DeletedConnection>>;

    /// How many rows [`untagged`](Self::untagged) is asked for at a time.
    fn untagged_page(&self) -> usize {
        UNTAGGED_PAGE
    }

    /// The rows stored under none of `tags` and after `after`, in the order of their position
    /// and at most `max`.
    fn untagged(
        &self,
        tenant: &TenantId,
        tags: &[String],
        after: i64,
        max: usize,
    ) -> Result<Vec<UserRow>, AuditError>;

    /// The rows whose id is after `after`, in the order of the id and at most `max`.
    fn page(
        &self,
        tenant: &TenantId,
        after: Option<&str>,
        max: usize,
    ) -> Result<Vec<ListedRow>, AuditError>;
}

fn keys_kept_changing() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "the tenant's index keys kept changing while the connections of a user were \
                 looked up"
            .into(),
    }
}

/// The `what` of a row, its user or its provider, is not the one it was looked up for.
fn another(what: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("user_connections: the {what} of the row is not the one asked for"),
    }
}

/// The error `e` of a call that had deleted `deleted`, and `left` rows it could not tell.
fn deleted_in_part(
    deleted: Vec<DeletedConnection>,
    left: Option<usize>,
    e: AuditError,
) -> AuditError {
    AuditError::ConnectionsDeletedInPart {
        deleted,
        left,
        error: Box::new(e),
    }
}

/// The rows that went in a call.
#[derive(Default)]
struct Went {
    /// Those that are known to be gone.
    known: Vec<DeletedConnection>,
    /// Whether others may be: a transaction deleted some, and the answer to its commit did not
    /// arrive.
    more: bool,
}

impl Went {
    /// Take in what one deletion did, or its error.
    fn add<T>(&mut self, wrote: Wrote<T>) -> Result<(), AuditError>
    where
        T: IntoIterator<Item = DeletedConnection>,
    {
        match wrote {
            Ok(rows) => {
                self.known.extend(rows);
                Ok(())
            }
            Err(fault) => {
                let rows = fault.may_stand.into_iter().flatten();
                self.more |= rows.count() > 0;
                Err(fault.error)
            }
        }
    }

    /// The error `e` of a call after which this is gone: as it is when nothing can be.
    fn failed(self, e: AuditError) -> AuditError {
        if self.known.is_empty() && !self.more {
            e
        } else {
            deleted_in_part(self.known, None, e)
        }
    }
}

/// How the values of `tenant` are read, for a tenant that has keys. Every value of this table is
/// sealed, so what the tenant's `values_sealed_at` says is not asked.
fn values(store: &impl ConnectionRows, tenant: &TenantId) -> Result<TenantValues, AuditError> {
    let sealer = store.sealer(tenant).ok_or_else(not_configured)?;
    TenantValues::new(tenant, Some(sealer), || Ok(true))
}

/// What `look` finds under the tag of `user` under every index key of the tenant. It looks again
/// for as long as there is a new key by then, so that a row which was replaced under a new key
/// while it looked is not missed.
fn settled<R: Default>(
    values: &TenantValues,
    user: &ConnectionUser,
    mut look: impl FnMut(&[String]) -> Result<R, AuditError>,
) -> Result<R, AuditError> {
    let tagged = user.tag_value();
    let mut forms = Forms::new(TagField::User, &tagged);
    let mut found = R::default();
    for _ in 0..READS_OF_THE_KEYS {
        if forms.newer(values)?.is_empty() {
            return Ok(found);
        }
        found = look(&forms.all())?;
    }
    Err(keys_kept_changing())
}

/// [`UserConnectionsIn::ready_to_store_connection`](crate::UserConnectionsIn::ready_to_store_connection).
/// The store comes last, so that what it says is as new as it can be.
pub(crate) fn ready_to_store(
    store: &impl ConnectionRows,
    tenant: &TenantId,
) -> Result<(), AuditError> {
    check_tenant(tenant)?;
    let sealer = store.sealer(tenant).ok_or_else(not_configured)?;
    Ready::prepare(tenant, Some(sealer))?;
    store.can_write(tenant)
}

/// [`UserConnectionsIn::put_user_connection`](crate::UserConnectionsIn::put_user_connection).
pub(crate) fn put(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    id: NewConnectionId,
    provider: &str,
    user: &ConnectionUser,
    credential: &ConnectionCredential,
    at: OffsetDateTime,
) -> Result<PutConnection, PutError> {
    let ready = || {
        check_tenant(tenant)?;
        check_provider(provider)?;
        values(store, tenant)
    };
    let values = ready().map_err(PutError::NotStored)?;
    let id = id.into_string();
    let tagged = user.tag_value();
    let forms = RefCell::new(Forms::new(TagField::User, &tagged));
    let unanswered = Cell::new(None);
    let stored = with_ready(
        || {
            let ready = Ready::prepare(tenant, store.sealer(tenant))?;
            // After the keys are ready, so that the one the new row is tagged under is in it.
            forms.borrow_mut().newer(&values)?;
            Ok(ready)
        },
        |w| {
            let cells = w.connection(&id, provider, user, credential)?;
            let new = NewConnection {
                id: &id,
                provider,
                cells: &cells,
                at,
            };
            store
                .put_row(tenant, &new, &forms.borrow().all())
                .map_err(|fault| {
                    unanswered.set(fault.may_stand);
                    fault.error
                })
        },
    );
    let mut replaced = Went::default();
    // What the transaction replaced, when the answer to its commit did not arrive.
    let mut in_doubt = None;
    let ended = match stored {
        Ok((position, first)) => {
            replaced.known = first;
            let mut forms = forms.into_inner();
            delete_older(
                store,
                tenant,
                provider,
                &values,
                &mut forms,
                position,
                &mut replaced,
            )
        }
        Err(e) => {
            // Rolled back, or never begun. A row that has the id already is another sign-in's.
            let Some((_, first)) = unanswered.take() else {
                return Err(PutError::NotStored(e));
            };
            in_doubt = Some(first);
            Err(e)
        }
    };
    let Err(e) = ended else {
        return Ok(PutConnection {
            at: ConnectionRef { id, version: 1 },
            replaced: replaced.known,
        });
    };
    // An older connection of the user may be there beside the new one. A deletion of the new one
    // by its id would then bring it back, so the sign-in fails as a whole.
    let taken_back = store.delete_row(tenant, &id);
    if let Err(fault) = &taken_back {
        tracing::error!(
            error = %fault.error,
            connection = %id,
            "a user's sign-in at a provider failed after its connection was stored, and it is not \
             known whether the connection was taken back: if not, it stays until the user signs \
             in again or it is deleted"
        );
    }
    if let Some(first) = in_doubt {
        // The new row was there, so its transaction was committed and what it replaced is gone.
        // That there was none does not say the opposite: another sign-in or a deletion can have
        // taken it first.
        if matches!(taken_back, Ok(Some(_))) {
            replaced.known = first;
        } else {
            replaced.more = !first.is_empty();
        }
    }
    // A deletion that finds no row proves that none will come.
    let not_there = taken_back.is_ok();
    let e = replaced.failed(e);
    Err(if not_there {
        PutError::NotStored(e)
    } else {
        PutError::NotKnown(e)
    })
}

/// The second step of [`put`]: delete the user's rows at `provider` that are older than
/// `position`, under each index key that there is by now and `forms` does not know yet.
fn delete_older(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    provider: &str,
    values: &TenantValues,
    forms: &mut Forms<'_>,
    position: i64,
    replaced: &mut Went,
) -> Result<(), AuditError> {
    for _ in 1..READS_OF_THE_KEYS {
        let new = forms.newer(values)?;
        if new.is_empty() {
            return Ok(());
        }
        replaced.add(store.delete_older(tenant, provider, &new, position))?;
    }
    Err(keys_kept_changing())
}

/// [`UserConnectionsIn::user_connection`](crate::UserConnectionsIn::user_connection).
pub(crate) fn read(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    provider: &str,
    user: &ConnectionUser,
) -> Result<Option<UserConnection>, AuditError> {
    check_tenant(tenant)?;
    check_provider(provider)?;
    let values = values(store, tenant)?;
    let found = settled(&values, user, |tags| store.newest(tenant, provider, tags))?;
    let Some(row) = found else {
        return Ok(None);
    };
    // The row was found by the user's tag, which whoever writes the table can put on another
    // user's row, and by the clear column of the provider, which they can change too. This
    // compares the tag with the user in the row and the column with the sealed provider, and then
    // both with what was asked for: the answer is never another user's and never another
    // provider's, whatever the store found.
    let reader = values.reader()?;
    let content = reader.connection(&row.at.id, &row.provider, &row.cells)?;
    if row.provider != provider {
        return Err(another("provider"));
    }
    if content.user != *user {
        return Err(another("user"));
    }
    Ok(Some(opened(row, content)))
}

/// A row and what its cells say.
fn opened(row: StoredConnection, content: ConnectionContent) -> UserConnection {
    UserConnection {
        at: row.at,
        provider: row.provider,
        user: content.user,
        credential: content.credential,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

/// [`UserConnectionsIn::connection_by_id`](crate::UserConnectionsIn::connection_by_id).
pub(crate) fn read_by_id(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    id: &str,
) -> Result<Option<UserConnection>, AuditError> {
    check_tenant(tenant)?;
    let values = values(store, tenant)?;
    if !valid_connection_id(id) {
        return Ok(None);
    }
    let Some(row) = store.row(tenant, id)? else {
        return Ok(None);
    };
    let reader = values.reader()?;
    let content = reader.connection_by_id(&row.at.id, &row.provider, &row.cells)?;
    Ok(Some(opened(row, content)))
}

/// Which connections of a user [`list_user`] gives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    /// The newest at each provider.
    Newest,
    /// Each one.
    All,
}

/// [`UserConnectionsIn::connections_of_user`](crate::UserConnectionsIn::connections_of_user) and
/// [`UserConnectionsIn::all_connections_of_user`](crate::UserConnectionsIn::all_connections_of_user).
pub(crate) fn list_user(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    user: &ConnectionUser,
    which: Which,
) -> Result<Vec<ConnectionOfUser>, AuditError> {
    check_tenant(tenant)?;
    let values = values(store, tenant)?;
    let rows = settled(&values, user, |tags| store.tagged(tenant, tags))?;
    let reader = values.reader()?;
    let mut own: BTreeMap<String, Vec<ConnectionOfUser>> = BTreeMap::new();
    for row in rows {
        // The rows come newest first, so the first one of a provider is the one that counts.
        let of_provider = own.entry(row.provider.clone()).or_default();
        if which == Which::Newest && !of_provider.is_empty() {
            continue;
        }
        if reader.connection_user(&row.at.id, &row.provider, &row.user_info)? != *user {
            return Err(another("user"));
        }
        of_provider.push(ConnectionOfUser {
            at: row.at,
            provider: row.provider,
            state: row.state,
            position: row.position,
            created_at: row.created_at,
            updated_at: row.updated_at,
        });
    }
    Ok(own.into_values().flatten().collect())
}

/// [`UserConnectionsIn::replace_connection_credential`](crate::UserConnectionsIn::replace_connection_credential).
pub(crate) fn replace(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    provider: &str,
    of: &ConnectionRef,
    credential: &ConnectionCredential,
    at: OffsetDateTime,
) -> Result<ConnectionChange, AuditError> {
    check_tenant(tenant)?;
    check_provider(provider)?;
    let sealer = store.sealer(tenant).ok_or_else(not_configured)?;
    if !valid_connection_id(&of.id) {
        return Ok(ConnectionChange::Gone);
    }
    with_ready(
        || Ready::prepare(tenant, Some(sealer.clone())),
        |w| {
            let cell = w.connection_credential(&of.id, provider, credential)?;
            let new = NewCredential {
                provider,
                cell: &cell,
            };
            store.change(tenant, of, Some(new), at)
        },
    )
}

/// [`UserConnectionsIn::mark_connection_sign_in_needed`](crate::UserConnectionsIn::mark_connection_sign_in_needed).
pub(crate) fn mark(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    of: &ConnectionRef,
    at: OffsetDateTime,
) -> Result<ConnectionChange, AuditError> {
    check_tenant(tenant)?;
    if !valid_connection_id(&of.id) {
        return Ok(ConnectionChange::Gone);
    }
    store.change(tenant, of, None, at)
}

/// [`UserConnectionsIn::delete_connection`](crate::UserConnectionsIn::delete_connection).
pub(crate) fn delete(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    id: &str,
) -> Result<Option<DeletedConnection>, AuditError> {
    check_tenant(tenant)?;
    if !valid_connection_id(id) {
        return Ok(None);
    }
    let mut gone = Went::default();
    match gone.add(store.delete_row(tenant, id)) {
        Ok(()) => Ok(gone.known.pop()),
        Err(e) => Err(gone.failed(e)),
    }
}

/// [`UserConnectionsIn::delete_provider_connections`](crate::UserConnectionsIn::delete_provider_connections).
pub(crate) fn delete_provider(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    provider: &str,
    limit: usize,
) -> Result<ProviderDeletion, AuditError> {
    check_tenant(tenant)?;
    check_provider(provider)?;
    let limit = limit.clamp(1, MAX_CONNECTIONS_DELETED);
    store
        .delete_provider_rows(tenant, provider, limit)
        .map_err(|fault| {
            let gone = Went {
                known: Vec::new(),
                more: fault.may_stand.is_some_and(|step| !step.deleted.is_empty()),
            };
            gone.failed(fault.error)
        })
}

/// [`UserConnectionsIn::delete_user_connections`](crate::UserConnectionsIn::delete_user_connections).
pub(crate) fn delete_user(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    user: &ConnectionUser,
) -> Result<Vec<DeletedConnection>, AuditError> {
    check_tenant(tenant)?;
    let values = values(store, tenant)?;
    let tagged = user.tag_value();
    let mut keys = FormsByKey::new(TagField::User, &tagged);
    let mut new = keys.newer(&values)?;
    let mut deleted = Went::default();
    let mut passed = false;
    let mut passes = || {
        for _ in 1..READS_OF_THE_KEYS {
            let went = deleted.add(store.delete_tagged(tenant, &new));
            passed |= went.is_ok() || deleted.more;
            went?;
            new = keys.newer(&values)?;
            if new.is_empty() {
                return Ok(());
            }
        }
        Err(keys_kept_changing())
    };
    let mut left = None;
    let done = passes().and_then(|()| {
        let Some((ix, why)) = keys.missing.first_key_value() else {
            return Ok(());
        };
        tracing::warn!(
            error = %why,
            index_key = %ix,
            index_keys = keys.missing.len(),
            "an index key of the tenant cannot be used: the connections of a user are looked for \
             in every connection of the tenant"
        );
        let known = keys.forms.all();
        let looked = delete_untagged(store, tenant, &values, user, &known, &mut deleted)?;
        let Some((stay, why)) = looked else {
            return Ok(());
        };
        left = Some(stay);
        Err(why)
    });
    match done {
        Ok(()) => Ok(deleted.known),
        Err(e) if passed => {
            tracing::error!(
                error = %e,
                deleted = deleted.known.len(),
                left = ?left,
                "deleting the connections of a user did not finish: others of the user may be \
                 there; delete them again"
            );
            Err(deleted_in_part(deleted.known, left, e))
        }
        Err(e) => Err(e),
    }
}

/// How many rows [`delete_untagged`] reads at a time.
pub(crate) const UNTAGGED_PAGE: usize = 200;

/// Delete the connections of `user` that are stored under none of the tags `known`, since an
/// index key cannot be used: each such row of the tenant is opened, which says whose it is. The
/// answer is how many rows stay whose user is not known, and why the first of them does not open
/// (of one that may open later, if there is one), or `None` when there is no such row.
///
/// The rows are read by their position, so every row that was stored before the call is seen.
///
/// # Errors
///
/// A fault of the store.
fn delete_untagged(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    values: &TenantValues,
    user: &ConnectionUser,
    known: &[String],
    deleted: &mut Went,
) -> Result<Option<(usize, AuditError)>, AuditError> {
    let mut opener = UserOpener::new(values)?;
    let mut stay: Option<(usize, AuditError)> = None;
    // Before every number there is, also those the database never gives.
    let mut after = i64::MIN;
    let page = store.untagged_page();
    loop {
        let rows = store.untagged(tenant, known, after, page)?;
        let more = rows.len() >= page;
        after = rows.last().map_or(after, |r| r.position);
        for row in rows {
            match opener.open(&row.id, &row.provider, &row.user_info) {
                Ok(of) if of == *user => {
                    // The user of a row never changes, so nothing is compared again.
                    deleted.add(store.delete_row(tenant, &row.id))?;
                }
                Ok(_) => {}
                Err(e @ AuditError::Sealing { .. }) => {
                    let later = crate::sealed_rows::key_unavailable(&e);
                    stay = Some(match stay {
                        Some((n, first))
                            if !later || crate::sealed_rows::key_unavailable(&first) =>
                        {
                            (n + 1, first)
                        }
                        Some((n, _)) => (n + 1, e),
                        None => (1, e),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        if !more {
            return Ok(stay);
        }
    }
}

/// Opens the users of many rows. It asks the key service once for a data key that is out or was
/// withdrawn, or that the service refuses, and not for each row under it. A key whose own row is
/// damaged is tried for each.
struct UserOpener<'a> {
    reader: ValueReader<'a>,
    /// The data keys that could not be used, and how.
    unusable: Vec<(String, SealingFault)>,
}

impl<'a> UserOpener<'a> {
    fn new(values: &'a TenantValues) -> Result<Self, AuditError> {
        Ok(Self {
            reader: values.reader()?,
            unusable: Vec::new(),
        })
    }

    fn open(
        &mut self,
        id: &str,
        provider: &str,
        stored: &str,
    ) -> Result<ConnectionUser, AuditError> {
        let dek = ValueEnvelope::parse(stored)
            .ok()
            .map(|e| e.dek().to_owned());
        if let Some((_, kind)) = self
            .unusable
            .iter()
            .find(|(known, _)| Some(known) == dek.as_ref())
        {
            return Err(AuditError::Sealing {
                kind: *kind,
                detail: "user_connections.user_info: the data key of the row".into(),
            });
        }
        let opened = self.reader.connection_user(id, provider, stored);
        if let (Err(e @ AuditError::Sealing { kind, .. }), Some(dek)) = (&opened, dek) {
            if e.is_key_unusable() {
                self.unusable.push((dek, *kind));
            }
        }
        opened
    }
}

/// How many connections the log line of [`list`] names.
const LOGGED_CONNECTIONS: usize = 20;

/// [`UserConnectionsIn::list_connections`](crate::UserConnectionsIn::list_connections).
pub(crate) fn list(
    store: &impl ConnectionRows,
    tenant: &TenantId,
    after: Option<&str>,
    limit: usize,
) -> Result<ConnectionPage, AuditError> {
    check_tenant(tenant)?;
    if after.is_some_and(|a| !valid_connection_id(a)) {
        return Err(AuditError::Storage(
            "a list of connections goes on after a connection's id".into(),
        ));
    }
    let limit = limit.clamp(1, MAX_CONNECTIONS_LISTED);
    let mut rows = store.page(tenant, after, limit + 1)?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next = rows.last().filter(|_| more).map(|r| r.at.id.clone());
    // With no keys the clear columns are all there is to see, and enough to delete a row by.
    let values = store.sealer(tenant).map(|_| values(store, tenant));
    let values = values.transpose()?;
    let mut opener = values.as_ref().map(UserOpener::new).transpose()?;
    let mut refused: BTreeSet<String> = BTreeSet::new();
    let mut unusable: Option<AuditError> = None;
    let mut connections = Vec::with_capacity(rows.len());
    for row in rows {
        let id = row.at.id;
        let user = match opener
            .as_mut()
            .map(|o| o.open(&id, &row.provider, &row.user_info))
        {
            None => ListedUser::KeyUnusable,
            Some(Ok(user)) => ListedUser::Known(user),
            // A key that the key service refuses is as one whose row is damaged: it does not come
            // back, and what is sealed under it is of use to nobody.
            Some(Err(
                e @ AuditError::Sealing {
                    kind: SealingFault::Unavailable | SealingFault::Withdrawn,
                    ..
                },
            )) => {
                unusable.get_or_insert(e);
                ListedUser::KeyUnusable
            }
            Some(Err(AuditError::Sealing { .. })) => {
                refused.insert(id.clone());
                ListedUser::Refused
            }
            Some(Err(e)) => return Err(e),
        };
        connections.push(ListedConnection {
            id,
            provider: row.provider,
            state: row.state,
            user,
            created_at: row.created_at,
            updated_at: row.updated_at,
        });
    }
    if let Some(e) = unusable {
        tracing::warn!(error = %e, "connections are listed without their users");
    }
    if !refused.is_empty() {
        let named: Vec<&String> = refused.iter().take(LOGGED_CONNECTIONS).collect();
        tracing::warn!(
            refused = refused.len(),
            connections = ?named,
            "the stored users of these connections are refused: nobody can use them"
        );
    }
    Ok(ConnectionPage { connections, next })
}

/// [`UserConnectionsIn`](crate::UserConnectionsIn) for a store that has [`ConnectionRows`], by
/// the functions of this module.
macro_rules! user_connections_by_rows {
    ($store:ty) => {
        impl crate::user_connections::UserConnectionsIn for $store {
            fn put_user_connection(
                &self,
                tenant: &attenuo_core::TenantId,
                id: crate::NewConnectionId,
                provider: &str,
                user: &crate::ConnectionUser,
                credential: &crate::ConnectionCredential,
                at: time::OffsetDateTime,
            ) -> Result<crate::PutConnection, crate::PutError> {
                crate::sealed_connections::put(self, tenant, id, provider, user, credential, at)
            }

            fn ready_to_store_connection(
                &self,
                tenant: &attenuo_core::TenantId,
            ) -> Result<(), crate::AuditError> {
                crate::sealed_connections::ready_to_store(self, tenant)
            }

            fn user_connection(
                &self,
                tenant: &attenuo_core::TenantId,
                provider: &str,
                user: &crate::ConnectionUser,
            ) -> Result<Option<crate::UserConnection>, crate::AuditError> {
                crate::sealed_connections::read(self, tenant, provider, user)
            }

            fn connection_by_id(
                &self,
                tenant: &attenuo_core::TenantId,
                id: &str,
            ) -> Result<Option<crate::UserConnection>, crate::AuditError> {
                crate::sealed_connections::read_by_id(self, tenant, id)
            }

            fn connections_of_user(
                &self,
                tenant: &attenuo_core::TenantId,
                user: &crate::ConnectionUser,
            ) -> Result<Vec<crate::ConnectionOfUser>, crate::AuditError> {
                let which = crate::sealed_connections::Which::Newest;
                crate::sealed_connections::list_user(self, tenant, user, which)
            }

            fn all_connections_of_user(
                &self,
                tenant: &attenuo_core::TenantId,
                user: &crate::ConnectionUser,
            ) -> Result<Vec<crate::ConnectionOfUser>, crate::AuditError> {
                let which = crate::sealed_connections::Which::All;
                crate::sealed_connections::list_user(self, tenant, user, which)
            }

            fn replace_connection_credential(
                &self,
                tenant: &attenuo_core::TenantId,
                provider: &str,
                of: &crate::ConnectionRef,
                credential: &crate::ConnectionCredential,
                at: time::OffsetDateTime,
            ) -> Result<crate::ConnectionChange, crate::AuditError> {
                crate::sealed_connections::replace(self, tenant, provider, of, credential, at)
            }

            fn mark_connection_sign_in_needed(
                &self,
                tenant: &attenuo_core::TenantId,
                of: &crate::ConnectionRef,
                at: time::OffsetDateTime,
            ) -> Result<crate::ConnectionChange, crate::AuditError> {
                crate::sealed_connections::mark(self, tenant, of, at)
            }

            fn delete_connection(
                &self,
                tenant: &attenuo_core::TenantId,
                id: &str,
            ) -> Result<Option<crate::DeletedConnection>, crate::AuditError> {
                crate::sealed_connections::delete(self, tenant, id)
            }

            fn delete_user_connections(
                &self,
                tenant: &attenuo_core::TenantId,
                user: &crate::ConnectionUser,
            ) -> Result<Vec<crate::DeletedConnection>, crate::AuditError> {
                crate::sealed_connections::delete_user(self, tenant, user)
            }

            fn delete_provider_connections(
                &self,
                tenant: &attenuo_core::TenantId,
                provider: &str,
                limit: usize,
            ) -> Result<crate::ProviderDeletion, crate::AuditError> {
                crate::sealed_connections::delete_provider(self, tenant, provider, limit)
            }

            fn list_connections(
                &self,
                tenant: &attenuo_core::TenantId,
                after: Option<&str>,
                limit: usize,
            ) -> Result<crate::ConnectionPage, crate::AuditError> {
                crate::sealed_connections::list(self, tenant, after, limit)
            }
        }
    };
}
pub(crate) use user_connections_by_rows;

/// The memory store seals nothing, so it has no sealer for any tenant and keeps no connection:
/// what needs a key is refused as on a store whose tenant has none, and the rest finds nothing.
impl ConnectionRows for crate::MemoryLeaseStore {
    fn sealer(&self, _: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        None
    }

    fn can_write(&self, _: &TenantId) -> Result<(), AuditError> {
        Err(not_configured())
    }

    fn put_row(
        &self,
        _: &TenantId,
        _: &NewConnection<'_>,
        _: &[String],
    ) -> Wrote<(i64, Vec<DeletedConnection>)> {
        Err(not_configured().into())
    }

    fn delete_older(
        &self,
        _: &TenantId,
        _: &str,
        _: &[String],
        _: i64,
    ) -> Wrote<Vec<DeletedConnection>> {
        Ok(Vec::new())
    }

    fn newest(
        &self,
        _: &TenantId,
        _: &str,
        _: &[String],
    ) -> Result<Option<StoredConnection>, AuditError> {
        Ok(None)
    }

    fn row(&self, _: &TenantId, _: &str) -> Result<Option<StoredConnection>, AuditError> {
        Ok(None)
    }

    fn tagged(&self, _: &TenantId, _: &[String]) -> Result<Vec<ListedRow>, AuditError> {
        Ok(Vec::new())
    }

    fn change(
        &self,
        _: &TenantId,
        _: &ConnectionRef,
        _: Option<NewCredential<'_>>,
        _: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError> {
        Ok(ConnectionChange::Gone)
    }

    fn delete_row(&self, _: &TenantId, _: &str) -> Wrote<Option<DeletedConnection>> {
        Ok(None)
    }

    fn delete_provider_rows(&self, _: &TenantId, _: &str, _: usize) -> Wrote<ProviderDeletion> {
        Ok(ProviderDeletion {
            deleted: Vec::new(),
            more: false,
        })
    }

    fn delete_tagged(&self, _: &TenantId, _: &[String]) -> Wrote<Vec<DeletedConnection>> {
        Ok(Vec::new())
    }

    fn untagged(
        &self,
        _: &TenantId,
        _: &[String],
        _: i64,
        _: usize,
    ) -> Result<Vec<UserRow>, AuditError> {
        Ok(Vec::new())
    }

    fn page(&self, _: &TenantId, _: Option<&str>, _: usize) -> Result<Vec<ListedRow>, AuditError> {
        Ok(Vec::new())
    }
}

user_connections_by_rows!(crate::MemoryLeaseStore);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value_seal::testing::TestSealing;
    use crate::value_seal::ValueSealing;
    use crate::CredentialKind;

    /// A store that answers every lookup with one row, whole and of another user or at another
    /// provider than was asked for: a fault that no key and no tag shows, since the row is as that
    /// user stored it there.
    struct GivesTheWrongRow {
        keys: TestSealing,
        cells: ConnectionCells,
        /// How many keys had been asked for at each question whether a write can be made.
        asked: RefCell<Vec<u64>>,
    }

    const ID: &str = "00000000000000000000000000000007";

    fn user(key: &str) -> ConnectionUser {
        ConnectionUser::new("https://idp.example", key).unwrap()
    }

    fn at() -> ConnectionRef {
        ConnectionRef {
            id: ID.into(),
            version: 1,
        }
    }

    impl GivesTheWrongRow {
        fn new(of: &ConnectionUser) -> Self {
            let keys = TestSealing::default();
            let tenant = TenantId::default_tenant();
            let ready = Ready::prepare(&tenant, keys.tenant(&tenant)).unwrap();
            let token = zeroize::Zeroizing::new("a-token".to_owned());
            let kind = CredentialKind::RefreshToken;
            let credential = ConnectionCredential::new(kind, token, serde_json::Map::new());
            let cells = ready
                .writer()
                .connection(ID, "github", of, &credential.unwrap());
            Self {
                keys,
                cells: cells.unwrap(),
                asked: RefCell::default(),
            }
        }
    }

    impl ConnectionRows for GivesTheWrongRow {
        fn sealer(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
            self.keys.tenant(tenant)
        }

        fn newest(
            &self,
            _: &TenantId,
            _: &str,
            _: &[String],
        ) -> Result<Option<StoredConnection>, AuditError> {
            Ok(Some(StoredConnection {
                at: at(),
                provider: "github".into(),
                cells: self.cells.clone(),
                created_at: OffsetDateTime::UNIX_EPOCH,
                updated_at: OffsetDateTime::UNIX_EPOCH,
            }))
        }

        fn tagged(&self, _: &TenantId, _: &[String]) -> Result<Vec<ListedRow>, AuditError> {
            Ok(vec![ListedRow {
                at: at(),
                provider: "github".into(),
                user_info: self.cells.user_info.clone(),
                state: ConnectionState::Connected,
                position: 1,
                created_at: OffsetDateTime::UNIX_EPOCH,
                updated_at: OffsetDateTime::UNIX_EPOCH,
            }])
        }

        fn can_write(&self, _: &TenantId) -> Result<(), AuditError> {
            self.asked.borrow_mut().push(self.keys.calls());
            Ok(())
        }
        fn put_row(
            &self,
            _: &TenantId,
            _: &NewConnection<'_>,
            _: &[String],
        ) -> Wrote<(i64, Vec<DeletedConnection>)> {
            unreachable!()
        }
        fn delete_older(
            &self,
            _: &TenantId,
            _: &str,
            _: &[String],
            _: i64,
        ) -> Wrote<Vec<DeletedConnection>> {
            unreachable!()
        }
        fn row(&self, _: &TenantId, _: &str) -> Result<Option<StoredConnection>, AuditError> {
            unreachable!()
        }
        fn change(
            &self,
            _: &TenantId,
            _: &ConnectionRef,
            _: Option<NewCredential<'_>>,
            _: OffsetDateTime,
        ) -> Result<ConnectionChange, AuditError> {
            unreachable!()
        }
        fn delete_row(&self, _: &TenantId, _: &str) -> Wrote<Option<DeletedConnection>> {
            unreachable!()
        }
        fn delete_provider_rows(&self, _: &TenantId, _: &str, _: usize) -> Wrote<ProviderDeletion> {
            unreachable!()
        }
        fn delete_tagged(&self, _: &TenantId, _: &[String]) -> Wrote<Vec<DeletedConnection>> {
            unreachable!()
        }
        fn untagged(
            &self,
            _: &TenantId,
            _: &[String],
            _: i64,
            _: usize,
        ) -> Result<Vec<UserRow>, AuditError> {
            unreachable!()
        }
        fn page(
            &self,
            _: &TenantId,
            _: Option<&str>,
            _: usize,
        ) -> Result<Vec<ListedRow>, AuditError> {
            unreachable!()
        }
    }

    /// The user in a row is compared with the one that was asked for, and not only with the row's
    /// tag: a store that found the wrong row gives nobody another user's credential, and does not
    /// list it as theirs.
    #[test]
    fn a_row_of_another_user_or_provider_is_refused_whatever_found_it() {
        let store = GivesTheWrongRow::new(&user("alice"));
        let t = TenantId::default_tenant();
        let got = read(&store, &t, "github", &user("alice")).unwrap().unwrap();
        assert_eq!(got.credential.unwrap().token(), "a-token");
        assert_eq!(
            list_user(&store, &t, &user("alice"), Which::Newest)
                .unwrap()
                .len(),
            1
        );
        // The same key at another issuer is another user.
        let twin = ConnectionUser::new("https://other.example", "alice").unwrap();
        for e in [
            read(&store, &t, "github", &user("bob")).unwrap_err(),
            read(&store, &t, "github", &twin).unwrap_err(),
            read(&store, &t, "gitlab", &user("alice")).unwrap_err(),
            list_user(&store, &t, &user("bob"), Which::Newest).unwrap_err(),
            list_user(&store, &t, &twin, Which::Newest).unwrap_err(),
        ] {
            let refused = matches!(
                e,
                AuditError::Sealing {
                    kind: SealingFault::Refused,
                    ..
                }
            );
            assert!(refused, "{e:?}");
            let text = format!("{e} {e:?}");
            assert!(!text.contains("alice") && !text.contains("bob"), "{text}");
        }
    }

    /// Whether the store can write is asked last, after every call of the key service, which can
    /// take long: a store that lost its place meanwhile is not called ready.
    #[test]
    fn the_store_is_asked_after_the_keys_whether_it_is_ready() {
        let store = GivesTheWrongRow::new(&user("alice"));
        let t = TenantId::default_tenant();
        let before = store.keys.calls();
        ready_to_store(&store, &t).unwrap();
        let after = store.keys.calls();
        assert!(after > before);
        assert_eq!(store.asked.take(), [after]);
        store
            .keys
            .on_call(|_, _| Err(crate::value_seal::testing::unavailable("no answer")));
        ready_to_store(&store, &t).unwrap_err();
        assert!(store.asked.take().is_empty());
    }

    /// What a transaction did is known when it was committed, and is only what it may have done
    /// when an error came after its body. One that was fenced off, or whose body failed, wrote
    /// nothing.
    #[test]
    fn a_failed_commit_may_stand_and_a_fenced_one_does_not() {
        let e = || AuditError::Storage("a test".into());
        let fenced = || AuditError::LeaderFenced { epoch: Some(1) };
        assert_eq!(wrote(Ok(()), Some(7)).unwrap(), 7);
        for (ended, done, may_stand) in [
            (Err(e()), Some(7), Some(7)),
            (Err(e()), None, None),
            (Err(fenced()), Some(7), None),
            (Ok(()), None, None),
        ] {
            assert_eq!(wrote(ended, done).unwrap_err().may_stand, may_stand);
        }
    }
}

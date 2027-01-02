//! The connections of users (`user_connections`) on Postgres: the transactions of
//! [`crate::sealed_connections`], as on SQLite (`sqlite/user_connections.rs`).
//!
//! Every statement runs in a transaction scoped to the tenant it names, so row-level security
//! holds it to that tenant's rows as well as its `WHERE`. A write is one write transaction
//! behind the leader fence, which commits with `synchronous_commit = on` as every write of the
//! store does. A read is fenced too: a node that no longer leads must not hand out a credential
//! that the new leader may have replaced.
//!
//! The sign-ins of one tenant take one lock ([`take_turn`]), so that they commit in the order of
//! `position`: a sign-in that sees no row of the user is then sure that a later one has a higher
//! number. The lock names the tenant only.
//!
//! The deletions take it too, before they look for a row. The server can still be at the commit
//! of a sign-in whose client gave up, and no other transaction sees the new row before that ends:
//! a deletion without the lock would answer that there is none. The server keeps the lock until
//! the commit has ended, so the deletion waits for it and then sees the row. The wait is one
//! statement, which `lock_timeout` and `statement_timeout` end. The deletion then fails and has
//! deleted nothing. [`change`](ConnectionRows::change) and
//! [`delete_older`](ConnectionRows::delete_older) need no lock: the one names a row that its
//! caller has read, and waits for whoever is changing that row, and the other looks for rows
//! before one that was stored under the lock.
//!
//! No cycle comes from this lock. Every transaction here takes the fence first, then this lock if
//! it takes it, then rows, and no other transaction of the store takes this lock. So whoever
//! waits for it holds the shared lock of the fence only, and whoever holds it can wait for rows
//! only: for those of a change or of `delete_older`, neither of which waits for this lock.

use std::sync::Arc;

use attenuo_core::TenantId;
use time::OffsetDateTime;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;

use super::key_rows::utc_text;
use super::{get, limit, parse_time, PostgresLeaseStore, Tx};
use crate::error::AuditError;
#[cfg(any(test, feature = "testing"))]
use crate::sealed_connections::UNTAGGED_PAGE;
use crate::sealed_connections::{
    user_connections_by_rows, wrote, ConnectionRows, ListedRow, NewConnection, NewCredential,
    StoredConnection, UserRow, Wrote,
};
use crate::user_connections::{
    stored_time, ConnectionChange, ConnectionRef, ConnectionState, DeletedConnection,
    ProviderDeletion,
};
use crate::value_seal::{ConnectionCells, TenantSealer};

fn version_of(stored: i64) -> Result<u64, AuditError> {
    u64::try_from(stored)
        .map_err(|_| AuditError::Storage("a user connection's version is out of range".into()))
}

/// The time `at`, as the table holds it.
fn time_text(at: OffsetDateTime) -> Result<String, AuditError> {
    utc_text(stored_time(at)?)
}

/// Run `sql`, a deletion that returns id, provider and state: what it deleted.
fn deleted(
    tx: &mut Tx<'_>,
    sql: &'static str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<DeletedConnection>, AuditError> {
    tx.query(sql, params)?
        .iter()
        .map(|r| {
            let state: String = get(r, 2)?;
            Ok(DeletedConnection {
                id: get(r, 0)?,
                provider: get(r, 1)?,
                state: ConnectionState::parse(&state)?,
            })
        })
        .collect()
}

/// Wait until the sign-ins and deletions of tenant `t` that came before have ended, those whose
/// client no longer waits for them too, and keep others out until this transaction has ended.
/// The first statement after the fence, so that the ones after it see what was committed.
fn take_turn(tx: &mut Tx<'_>, t: &str) -> Result<(), AuditError> {
    tx.lock_keys([("user_connections", vec![t])])
}

fn stored_row(r: &Row) -> Result<StoredConnection, AuditError> {
    let (created, updated): (String, String) = (get(r, 5)?, get(r, 6)?);
    Ok(StoredConnection {
        at: ConnectionRef {
            id: get(r, 0)?,
            version: version_of(get(r, 1)?)?,
        },
        provider: get(r, 7)?,
        cells: ConnectionCells {
            user_tag: get(r, 2)?,
            user_info: get(r, 3)?,
            credential: get(r, 4)?,
        },
        created_at: parse_time(&created)?,
        updated_at: parse_time(&updated)?,
    })
}

fn listed_row(r: &Row) -> Result<ListedRow, AuditError> {
    let (state, created, updated): (String, String, String) = (get(r, 3)?, get(r, 4)?, get(r, 5)?);
    Ok(ListedRow {
        at: ConnectionRef {
            id: get(r, 0)?,
            version: version_of(get(r, 6)?)?,
        },
        provider: get(r, 1)?,
        user_info: get(r, 2)?,
        state: ConnectionState::parse(&state)?,
        position: get(r, 7)?,
        created_at: parse_time(&created)?,
        updated_at: parse_time(&updated)?,
    })
}

impl PostgresLeaseStore {
    /// [`tenant_write`](Self::tenant_write), which says of an error of its commit that it may
    /// stand.
    fn connection_write<T>(
        &self,
        tenant: &TenantId,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<T, AuditError>,
    ) -> Wrote<T> {
        let mut done = None;
        let ended = self.tenant_write(tenant, |tx| {
            // Only a run that failed is followed by another, so this is set once.
            done = Some(f(tx)?);
            Ok(())
        });
        wrote(ended, done)
    }
}

impl ConnectionRows for PostgresLeaseStore {
    fn sealer(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        self.sealing.tenant(tenant)
    }

    /// Behind the leader fence, whose lock of the epoch row a takeover waits for, and with a
    /// commit as every write has.
    fn can_write(&self, tenant: &TenantId) -> Result<(), AuditError> {
        self.tenant_write(tenant, |_| Ok(()))
    }

    fn put_row(
        &self,
        tenant: &TenantId,
        new: &NewConnection<'_>,
        tags: &[String],
    ) -> Wrote<(i64, Vec<DeletedConnection>)> {
        let t = tenant.as_str();
        let at = time_text(new.at)?;
        let mut tags = tags.to_vec();
        tags.push(new.cells.user_tag.clone());
        self.connection_write(tenant, |tx| {
            take_turn(tx, t)?;
            let replaced = deleted(
                tx,
                "DELETE FROM user_connections WHERE tenant = $1 AND provider = $2 \
                 AND user_tag = ANY($3) RETURNING id, provider, state",
                &[&t, &new.provider, &tags],
            )?;
            let row = tx.query_one(
                "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
                 credential, state, version, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, 'connected', 1, $7, $7) RETURNING position",
                &[
                    &t,
                    &new.id,
                    &new.provider,
                    &new.cells.user_tag,
                    &new.cells.user_info,
                    &new.cells.credential,
                    &at,
                ],
            )?;
            Ok((get(&row, 0)?, replaced))
        })
    }

    fn delete_older(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
        before: i64,
    ) -> Wrote<Vec<DeletedConnection>> {
        let t = tenant.as_str();
        self.connection_write(tenant, |tx| {
            deleted(
                tx,
                "DELETE FROM user_connections WHERE tenant = $1 AND provider = $2 \
                 AND position < $3 AND user_tag = ANY($4) RETURNING id, provider, state",
                &[&t, &provider, &before, &tags],
            )
        })
    }

    fn newest(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
    ) -> Result<Option<StoredConnection>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT id, version, user_tag, user_info, credential, created_at, updated_at, \
                 provider FROM user_connections WHERE tenant = $1 AND provider = $2 \
                 AND user_tag = ANY($3) ORDER BY position DESC LIMIT 1",
                &[&t, &provider, &tags],
            )?
            .map(|r| stored_row(&r))
            .transpose()
        })
    }

    fn row(&self, tenant: &TenantId, id: &str) -> Result<Option<StoredConnection>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT id, version, user_tag, user_info, credential, created_at, updated_at, \
                 provider FROM user_connections WHERE tenant = $1 AND id = $2",
                &[&t, &id],
            )?
            .map(|r| stored_row(&r))
            .transpose()
        })
    }

    fn tagged(&self, tenant: &TenantId, tags: &[String]) -> Result<Vec<ListedRow>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            // No column of the credential, and nothing made of it.
            tx.query(
                "SELECT id, provider, user_info, state, created_at, updated_at, version, \
                 position FROM user_connections WHERE tenant = $1 AND user_tag = ANY($2) \
                 ORDER BY position DESC",
                &[&t, &tags],
            )?
            .iter()
            .map(listed_row)
            .collect()
        })
    }

    fn change(
        &self,
        tenant: &TenantId,
        of: &ConnectionRef,
        credential: Option<NewCredential<'_>>,
        at: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError> {
        let t = tenant.as_str();
        let at = time_text(at)?;
        let state = if credential.is_some() {
            ConnectionState::Connected
        } else {
            ConnectionState::SignInNeeded
        };
        let state = state.as_str();
        // A mark names no provider, and takes the row whatever it names.
        let provider = credential.map(|c| c.provider);
        let cell = credential.map(|c| c.cell);
        // A version no row can have is one the row does not have.
        let version = i64::try_from(of.version).unwrap_or(-1);
        self.tenant_write(tenant, |tx| {
            let now = tx.query_opt(
                "UPDATE user_connections SET credential = $4, state = $5, \
                 version = version + 1, updated_at = $6 WHERE tenant = $1 AND id = $2 \
                 AND version = $3 AND state = 'connected' \
                 AND ($7::text IS NULL OR provider = $7) RETURNING version",
                &[&t, &of.id, &version, &cell, &state, &at, &provider],
            )?;
            if let Some(now) = now {
                return Ok(ConnectionChange::Done(ConnectionRef {
                    id: of.id.clone(),
                    version: version_of(get(&now, 0)?)?,
                }));
            }
            let there = tx.query_opt(
                "SELECT 1 FROM user_connections WHERE tenant = $1 AND id = $2 \
                 AND ($3::text IS NULL OR provider = $3)",
                &[&t, &of.id, &provider],
            )?;
            Ok(if there.is_some() {
                ConnectionChange::Changed
            } else {
                ConnectionChange::Gone
            })
        })
    }

    fn delete_row(&self, tenant: &TenantId, id: &str) -> Wrote<Option<DeletedConnection>> {
        let t = tenant.as_str();
        self.connection_write(tenant, |tx| {
            take_turn(tx, t)?;
            deleted(
                tx,
                "DELETE FROM user_connections WHERE tenant = $1 AND id = $2 \
                 RETURNING id, provider, state",
                &[&t, &id],
            )
            .map(|gone| gone.into_iter().next())
        })
    }

    fn delete_provider_rows(
        &self,
        tenant: &TenantId,
        provider: &str,
        max: usize,
    ) -> Wrote<ProviderDeletion> {
        let t = tenant.as_str();
        let most = limit(max);
        self.connection_write(tenant, |tx| {
            take_turn(tx, t)?;
            let ids = tx
                .query(
                    "SELECT id FROM user_connections WHERE tenant = $1 AND provider = $2 \
                     ORDER BY id LIMIT $3",
                    &[&t, &provider, &most],
                )?
                .iter()
                .map(|r| get(r, 0))
                .collect::<Result<Vec<String>, _>>()?;
            let deleted = deleted(
                tx,
                "DELETE FROM user_connections WHERE tenant = $1 AND provider = $2 \
                 AND id = ANY($3) RETURNING id, provider, state",
                &[&t, &provider, &ids],
            )?;
            // By what was found and not by what went: another transaction can delete some of
            // these rows first (`delete_older`, or a statement of an operator), and the step then
            // deletes fewer than there are.
            Ok(ProviderDeletion {
                deleted,
                more: ids.len() >= max,
            })
        })
    }

    fn delete_tagged(&self, tenant: &TenantId, tags: &[String]) -> Wrote<Vec<DeletedConnection>> {
        let t = tenant.as_str();
        self.connection_write(tenant, |tx| {
            take_turn(tx, t)?;
            deleted(
                tx,
                "DELETE FROM user_connections WHERE tenant = $1 AND user_tag = ANY($2) \
                 RETURNING id, provider, state",
                &[&t, &tags],
            )
        })
    }

    #[cfg(any(test, feature = "testing"))]
    fn untagged_page(&self) -> usize {
        self.counters.connection_page.unwrap_or(UNTAGGED_PAGE)
    }

    fn untagged(
        &self,
        tenant: &TenantId,
        tags: &[String],
        after: i64,
        max: usize,
    ) -> Result<Vec<UserRow>, AuditError> {
        let t = tenant.as_str();
        let max = limit(max);
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT position, id, provider, user_info FROM user_connections WHERE tenant = $1 \
                 AND position > $2 AND user_tag <> ALL($3) ORDER BY position LIMIT $4",
                &[&t, &after, &tags, &max],
            )?
            .iter()
            .map(|r| {
                Ok(UserRow {
                    position: get(r, 0)?,
                    id: get(r, 1)?,
                    provider: get(r, 2)?,
                    user_info: get(r, 3)?,
                })
            })
            .collect()
        })
    }

    fn page(
        &self,
        tenant: &TenantId,
        after: Option<&str>,
        max: usize,
    ) -> Result<Vec<ListedRow>, AuditError> {
        let t = tenant.as_str();
        let after = after.unwrap_or_default();
        let max = limit(max);
        self.tenant_fenced_snapshot(tenant, |tx| {
            // No column of the credential, and nothing made of it.
            tx.query(
                "SELECT id, provider, user_info, state, created_at, updated_at, version, \
                 position FROM user_connections WHERE tenant = $1 AND id > $2 \
                 ORDER BY id LIMIT $3",
                &[&t, &after, &max],
            )?
            .iter()
            .map(listed_row)
            .collect()
        })
    }
}

user_connections_by_rows!(PostgresLeaseStore);

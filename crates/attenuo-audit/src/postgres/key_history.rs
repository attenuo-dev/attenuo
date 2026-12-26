//! The key history (`key_history`) on Postgres: [`KeyHistoryIn`] for [`PostgresAudit`], as on
//! SQLite (`sqlite/key_history.rs`).
//!
//! Every statement runs in a transaction scoped to the tenant it names, so row-level security
//! holds it to that tenant's rows as well as its `WHERE`. An add is one write transaction
//! behind the leader fence, which commits with `synchronous_commit = on`, or a write of a change
//! unit ([`ClusterChange::record_key_history`](super::ClusterChange::record_key_history)); its
//! rows get the epoch the fence checked. It takes an advisory lock of the tenant's history
//! first, so of two writers the second finds the rows of the first and is refused by name, not
//! by the primary key. A read is a snapshot, not fenced: a standby reads the rows too.

use attenuo_core::TenantId;
use tokio_postgres::Row;

use super::{big, get, PostgresAudit, Tx};
use crate::error::AuditError;
use crate::key_history::{
    check_new, check_next, read_limit, whole, KeyHistoryIn, KeyHistoryRow, StoredRow,
};

fn read_row(r: &Row) -> Result<StoredRow, AuditError> {
    Ok(StoredRow {
        n: get(r, 0)?,
        event: get(r, 1)?,
        kid: get(r, 2)?,
        public_key: get(r, 3)?,
        source: get(r, 4)?,
        at: get(r, 5)?,
        longest: get(r, 6)?,
        first_known: get::<bool>(r, 7)?.into(),
        epoch: get(r, 8)?,
    })
}

/// Add `rows`, checked with [`check_new`], to the history of `tenant` in `tx`, whose scope is
/// that tenant's and which is behind the fence.
pub(super) fn insert_rows(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    rows: &[KeyHistoryRow],
) -> Result<(), AuditError> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let t = tenant.as_str();
    tx.lock_keys([("key_history", vec![t])])?;
    let highest: Option<i64> = get(
        &tx.query_one("SELECT max(n) FROM key_history WHERE tenant = $1", &[&t])?,
        0,
    )?;
    check_next(tenant, highest.unwrap_or(0), first.n)?;
    let epoch = tx.epoch;
    for row in rows {
        let longest = row.longest.map(|l| big(l, "longest")).transpose()?;
        tx.execute(
            "INSERT INTO key_history (tenant, n, event, kid, public_key, source, at, longest, \
             first_known, epoch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            &[
                &t,
                &big(row.n, "n")?,
                &row.event.as_str(),
                &row.kid,
                &row.public_key.as_slice(),
                &row.source,
                &row.at,
                &longest,
                &row.first_known,
                &epoch,
            ],
        )?;
    }
    Ok(())
}

impl KeyHistoryIn for PostgresAudit {
    fn key_history(&self, tenant: &TenantId) -> Result<Vec<KeyHistoryRow>, AuditError> {
        let t = tenant.as_str();
        self.inner.store.tenant_snapshot(tenant, |tx| {
            let rows = tx.query(
                "SELECT n, event, kid, public_key, source, at, longest, first_known, epoch \
                 FROM key_history WHERE tenant = $1 ORDER BY n LIMIT $2",
                &[&t, &read_limit()],
            )?;
            whole(tenant, rows.iter().map(read_row).collect())
        })
    }

    fn add_key_history(&self, tenant: &TenantId, rows: &[KeyHistoryRow]) -> Result<(), AuditError> {
        check_new(tenant, rows)?;
        if rows.is_empty() {
            return Ok(());
        }
        self.inner
            .store
            .tenant_write(tenant, |tx| insert_rows(tx, tenant, rows))
    }

    /// The anchors are asked first: they have no floor, and to read the floor of the
    /// checkpoints can fail for a handle that cannot verify a prune which is under way.
    fn log_names_signer(&self, tenant: &TenantId, kid: &str) -> Result<bool, AuditError> {
        let inner = &self.inner;
        if !tenant.is_default() {
            return inner.store.tenant_snapshot(tenant, |tx| {
                Ok(!super::trust::chains_naming(tx, Some(tenant), kid)?.is_empty())
            });
        }
        inner.store.platform_snapshot(|tx| {
            if super::trust::anchor_names(tx, kid)? {
                return Ok(true);
            }
            let floor = inner.floor(tx)?;
            if super::trust::checkpoint_names(tx, kid, floor)? {
                return Ok(true);
            }
            // The chains `signing_kids` counts too: those without keys of their own.
            Ok(super::trust::chains_naming(tx, None, kid)?
                .iter()
                .any(|name| TenantId::parse(name).is_ok_and(|t| !inner.chain_keys.is_own(&t))))
        })
    }
}

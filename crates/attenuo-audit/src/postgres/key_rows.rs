//! The key rows of customer-held encryption keys (`encryption_keys`, schema 21) on Postgres:
//! [`KeyRowsIn`] for [`PostgresLeaseStore`], as on SQLite (`sqlite/key_rows.rs`).
//!
//! Every statement runs in a transaction scoped to the tenant it names, so row-level security
//! holds it to that tenant's rows as well as its `WHERE`. A write is one write transaction
//! behind the leader fence, committed with `synchronous_commit = on`, and changes only the
//! columns the runtime role may change (`state`, `claimed_by`, `claimed_epoch`, `retired_at`)
//! or inserts a row; it never deletes one. A wrapped key is replaced by the schema's function
//! `encryption_replace_wrapped`, since the runtime role may not write those columns. A read is a snapshot, not fenced: reading a key row
//! gives no authority, and a standby reads them too. The platform's sealing time is read for
//! the console's sessions, which only the leader reads: that read is fenced as theirs are.

use attenuo_core::tenant::PLATFORM;
use attenuo_core::TenantId;
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::{big, fmt_time, get, parse_time, PostgresLeaseStore, Tx};
use crate::error::AuditError;
use crate::key_rows::{sort_rows, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, Rewrapped};

fn read_row(r: &Row) -> Result<KeyRow, AuditError> {
    let purpose: String = get(r, 1)?;
    let version: i64 = get(r, 4)?;
    let state: String = get(r, 7)?;
    let epoch: Option<i64> = get(r, 9)?;
    let created: String = get(r, 10)?;
    let retired: Option<String> = get(r, 11)?;
    let row = KeyRow {
        id: get(r, 0)?,
        purpose: KeyRowPurpose::parse(&purpose)?,
        kek_backend: get(r, 2)?,
        kek_ref: get(r, 3)?,
        // The column takes more than a KEK can have. Such a row is no key and opens with nothing. It
        // must not keep the other rows of the tenant from being read.
        kek_version: match version {
            1.. => u32::try_from(version).unwrap_or(u32::MAX),
            _ => {
                return Err(AuditError::Storage(format!(
                    "a key row's KEK version is {version}"
                )))
            }
        },
        wrapped: get(r, 5)?,
        commitment: get(r, 6)?,
        state: KeyRowState::parse(&state)?,
        claimed_by: get(r, 8)?,
        claimed_epoch: epoch
            .map(|e| {
                u64::try_from(e)
                    .map_err(|_| AuditError::Storage(format!("a key row's epoch is {e}")))
            })
            .transpose()?,
        created_at: parse_time(&created)?,
        retired_at: retired.as_deref().map(parse_time).transpose()?,
    };
    row.check()?;
    Ok(row)
}

pub(super) fn utc_text(at: OffsetDateTime) -> Result<String, AuditError> {
    fmt_time(at.to_offset(time::UtcOffset::UTC))
}

/// The key rows of `tenant`, in the order of [`sort_rows`].
pub(super) fn rows_in(tx: &mut Tx<'_>, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
    let mut rows = tx
        .query(
            "SELECT dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, commitment, \
             state, claimed_by, claimed_epoch, created_at, retired_at FROM encryption_keys \
             WHERE tenant = $1",
            &[&tenant.as_str()],
        )?
        .iter()
        .map(read_row)
        .collect::<Result<Vec<_>, _>>()?;
    sort_rows(&mut rows);
    Ok(rows)
}

impl KeyRowsIn for PostgresLeaseStore {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        row.check()?;
        let created = utc_text(row.created_at)?;
        let retired = row.retired_at.map(utc_text).transpose()?;
        let epoch = row
            .claimed_epoch
            .map(|e| big(e, "a key row's epoch"))
            .transpose()?;
        let version = i64::from(row.kek_version);
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
                 kek_version, wrapped, commitment, state, claimed_by, claimed_epoch, created_at, \
                 retired_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                 ON CONFLICT (tenant, dek_id) DO NOTHING",
                &[
                    &t,
                    &row.id,
                    &row.purpose.as_str(),
                    &row.kek_backend,
                    &row.kek_ref,
                    &version,
                    &row.wrapped,
                    &row.commitment,
                    &row.state.as_str(),
                    &row.claimed_by,
                    &epoch,
                    &created,
                    &retired,
                ],
            )?;
            Ok(n == 1)
        })
    }

    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, commitment, \
                 state, claimed_by, claimed_epoch, created_at, retired_at FROM encryption_keys \
                 WHERE tenant = $1 AND dek_id = $2",
                &[&t, &id],
            )?
            .map(|r| read_row(&r))
            .transpose()
        })
    }

    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        self.tenant_snapshot(tenant, |tx| rows_in(tx, tenant))
    }

    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        let Ok(epoch) = i64::try_from(epoch) else {
            return Ok(false);
        };
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'active' WHERE tenant = $1 AND dek_id = $2 \
                 AND state = 'spare' AND claimed_by = $3 AND claimed_epoch = $4",
                &[&t, &id, &node, &epoch],
            )?;
            Ok(n == 1)
        })
    }

    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let at = utc_text(at)?;
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'retired', retired_at = $3 \
                 WHERE tenant = $1 AND dek_id = $2 AND state <> 'retired'",
                &[&t, &id, &at],
            )?;
            Ok(n == 1)
        })
    }

    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let at = utc_text(at)?;
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'retired', retired_at = $3 \
                 WHERE tenant = $1 AND dek_id = $2 AND state = 'spare'",
                &[&t, &id, &at],
            )?;
            Ok(n == 1)
        })
    }

    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError> {
        now.check()?;
        let version = i64::from(now.kek_version);
        self.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            // The function takes the tenant from the transaction's own setting.
            let r = tx.query_one(
                "SELECT encryption_replace_wrapped($1, $2, $3, $4, $5, $6)",
                &[
                    &id,
                    &before,
                    &now.kek_backend,
                    &now.kek_ref,
                    &version,
                    &now.wrapped,
                ],
            )?;
            get(&r, 0)
        })
    }

    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        let name = tenant.as_str();
        self.sealed_since.get_or(name, || {
            self.tenant_snapshot(tenant, |tx| sealed_since_in(tx, name))
        })
    }
}

/// The time in the `encryption_state` row of `name`.
fn sealed_since_in(tx: &mut Tx<'_>, name: &str) -> Result<Option<OffsetDateTime>, AuditError> {
    let at: Option<Option<String>> = tx
        .query_opt(
            "SELECT values_sealed_at FROM encryption_state WHERE tenant = $1",
            &[&name],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    at.flatten().as_deref().map(parse_time).transpose()
}

impl PostgresLeaseStore {
    /// [`KeyRowsIn::values_sealed_at`](crate::KeyRowsIn::values_sealed_at) of the platform,
    /// read in the scope that reads every tenant's row and writes none.
    pub(super) fn platform_sealed_since(&self) -> Result<Option<OffsetDateTime>, AuditError> {
        self.sealed_since.get_or(PLATFORM, || {
            self.platform_fenced_snapshot(|tx| sealed_since_in(tx, PLATFORM))
        })
    }
}

#[cfg(any(test, feature = "testing"))]
impl crate::key_rows::SetValuesSealed for PostgresLeaseStore {
    fn set_values_sealed_at_for_tests(
        &self,
        tenant: &TenantId,
        at: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let at = at.map(utc_text).transpose()?;
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            let n = tx.execute(
                "UPDATE encryption_state SET values_sealed_at = $2 WHERE tenant = $1",
                &[&t, &at],
            )?;
            if n == 0 {
                tx.execute(
                    "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES ($1, $2)",
                    &[&t, &at],
                )?;
            }
            Ok(())
        })
    }
}

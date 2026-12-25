//! The key rows of customer-held encryption keys (`encryption_keys`, schema 21):
//! [`KeyRowsIn`] for [`SqliteLeaseStore`]. Every write is one `BEGIN IMMEDIATE` transaction
//! under the file's write gate, committed with `synchronous=FULL`, so a key row is on disk
//! before anything is sealed under its key. See [`crate::key_rows`] for what a row holds.

use attenuo_core::TenantId;
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::connection::{relaxed_sync_of, with_full_sync};
use super::leases::SqliteLeaseStore;
use crate::error::AuditError;
use crate::key_rows::{sort_rows, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, Rewrapped};

const COLUMNS: &str = "dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, commitment, \
    state, claimed_by, claimed_epoch, created_at, retired_at";

pub(super) fn utc_text(at: OffsetDateTime) -> Result<String, AuditError> {
    Ok(at.to_offset(time::UtcOffset::UTC).format(&Rfc3339)?)
}

fn read_row(r: &Row<'_>) -> Result<KeyRow, AuditError> {
    let purpose: String = r.get(1)?;
    let version: i64 = r.get(4)?;
    let state: String = r.get(7)?;
    let epoch: Option<i64> = r.get(9)?;
    let created: String = r.get(10)?;
    let retired: Option<String> = r.get(11)?;
    let row = KeyRow {
        id: r.get(0)?,
        purpose: KeyRowPurpose::parse(&purpose)?,
        kek_backend: r.get(2)?,
        kek_ref: r.get(3)?,
        kek_version: u32::try_from(version)
            .map_err(|_| AuditError::Storage(format!("a key row's KEK version is {version}")))?,
        wrapped: r.get(5)?,
        commitment: r.get(6)?,
        state: KeyRowState::parse(&state)?,
        claimed_by: r.get(8)?,
        claimed_epoch: epoch
            .map(|e| {
                u64::try_from(e)
                    .map_err(|_| AuditError::Storage(format!("a key row's epoch is {e}")))
            })
            .transpose()?,
        created_at: OffsetDateTime::parse(&created, &Rfc3339)?,
        retired_at: retired
            .map(|t| OffsetDateTime::parse(&t, &Rfc3339))
            .transpose()?,
    };
    row.check()?;
    Ok(row)
}

/// The key rows of `tenant`, in the order of [`sort_rows`].
pub(super) fn rows_of(
    conn: &rusqlite::Connection,
    tenant: &TenantId,
) -> Result<Vec<KeyRow>, AuditError> {
    let sql = format!("SELECT {COLUMNS} FROM encryption_keys WHERE tenant = ?1");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt
        .query_map(params![tenant.as_str()], |r| Ok(read_row(r)))?
        .collect::<Result<Result<Vec<_>, _>, _>>()??;
    sort_rows(&mut rows);
    Ok(rows)
}

impl SqliteLeaseStore {
    /// Run `f` in one `IMMEDIATE` transaction under the write gate, committed with
    /// `synchronous=FULL`.
    pub(super) fn key_write<R>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let relaxed = relaxed_sync_of(&conn)?;
        with_full_sync(&mut conn, relaxed, |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let out = f(&tx)?;
            tx.commit()?;
            Ok(out)
        })?
    }
}

impl KeyRowsIn for SqliteLeaseStore {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        row.check()?;
        let created = utc_text(row.created_at)?;
        let retired = row.retired_at.map(utc_text).transpose()?;
        let epoch = row
            .claimed_epoch
            .map(i64::try_from)
            .transpose()
            .map_err(|_| AuditError::Storage("a key row's epoch is out of range".into()))?;
        self.key_write(|tx| {
            let n = tx.execute(
                "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
                 kek_version, wrapped, commitment, state, claimed_by, claimed_epoch, created_at, \
                 retired_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
                 ON CONFLICT (tenant, dek_id) DO NOTHING",
                params![
                    tenant.as_str(),
                    row.id,
                    row.purpose.as_str(),
                    row.kek_backend,
                    row.kek_ref,
                    i64::from(row.kek_version),
                    row.wrapped,
                    row.commitment,
                    row.state.as_str(),
                    row.claimed_by,
                    epoch,
                    created,
                    retired,
                ],
            )?;
            Ok(n == 1)
        })
    }

    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        let conn = self.conn.lock()?;
        let sql =
            format!("SELECT {COLUMNS} FROM encryption_keys WHERE tenant = ?1 AND dek_id = ?2");
        conn.query_row(&sql, params![tenant.as_str(), id], |r| Ok(read_row(r)))
            .optional()?
            .transpose()
    }

    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        rows_of(&*self.conn.lock()?, tenant)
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
        self.key_write(|tx| {
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'active' WHERE tenant = ?1 AND dek_id = ?2 \
                 AND state = 'spare' AND claimed_by = ?3 AND claimed_epoch = ?4",
                params![tenant.as_str(), id, node, epoch],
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
        self.key_write(|tx| {
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'retired', retired_at = ?3 \
                 WHERE tenant = ?1 AND dek_id = ?2 AND state <> 'retired'",
                params![tenant.as_str(), id, at],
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
        self.key_write(|tx| {
            let n = tx.execute(
                "UPDATE encryption_keys SET state = 'retired', retired_at = ?3 \
                 WHERE tenant = ?1 AND dek_id = ?2 AND state = 'spare'",
                params![tenant.as_str(), id, at],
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
        self.key_write(|tx| {
            let n = tx.execute(
                "UPDATE encryption_keys SET kek_backend = ?3, kek_ref = ?4, kek_version = ?5, \
                 wrapped = ?6 WHERE tenant = ?1 AND dek_id = ?2 AND wrapped = ?7 \
                 AND (kek_backend <> ?3 OR kek_ref <> ?4 OR kek_version <= ?5)",
                params![
                    tenant.as_str(),
                    id,
                    now.kek_backend,
                    now.kek_ref,
                    i64::from(now.kek_version),
                    now.wrapped,
                    before,
                ],
            )?;
            Ok(n == 1)
        })
    }

    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        self.sealed_since_of(tenant.as_str())
    }
}

impl SqliteLeaseStore {
    /// [`KeyRowsIn::values_sealed_at`](crate::KeyRowsIn::values_sealed_at) of the tenant called
    /// `name`, or of the platform by its name.
    pub(super) fn sealed_since_of(&self, name: &str) -> Result<Option<OffsetDateTime>, AuditError> {
        self.sealed_since.get_or(name, || {
            let at: Option<Option<String>> = self
                .conn
                .lock()?
                .query_row(
                    "SELECT values_sealed_at FROM encryption_state WHERE tenant = ?1",
                    params![name],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(at
                .flatten()
                .map(|t| OffsetDateTime::parse(&t, &Rfc3339))
                .transpose()?)
        })
    }
}

#[cfg(any(test, feature = "testing"))]
impl crate::key_rows::SetValuesSealed for SqliteLeaseStore {
    fn set_values_sealed_at_for_tests(
        &self,
        tenant: &TenantId,
        at: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let at = at.map(utc_text).transpose()?;
        self.key_write(|tx| {
            let n = tx.execute(
                "UPDATE encryption_state SET values_sealed_at = ?2 WHERE tenant = ?1",
                params![tenant.as_str(), at],
            )?;
            if n == 0 {
                tx.execute(
                    "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES (?1, ?2)",
                    params![tenant.as_str(), at],
                )?;
            }
            Ok(())
        })
    }
}

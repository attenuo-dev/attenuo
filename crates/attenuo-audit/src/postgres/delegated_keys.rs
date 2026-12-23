//! The delegated token keys (`delegated_keys`) on Postgres: [`DelegatedKeysIn`] for
//! [`PostgresLeaseStore`], as on SQLite (`sqlite/delegated_keys.rs`).
//!
//! Every statement runs in a transaction scoped to the tenant it names, so row-level security
//! holds it to that tenant's rows as well as its `WHERE`. A write is one write transaction
//! behind the leader fence, which commits with `synchronous_commit = on` as every write of the
//! store does: it inserts a row, or sets `withdrawn_at`, the only column the runtime role may
//! change. A read is a snapshot, not fenced: a standby reads the rows too.

use attenuo_core::TenantId;
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::key_rows::utc_text;
use super::{big, get, parse_time, PostgresLeaseStore};
use crate::delegated_keys::{
    first_time, stored_time, withdrawn_kids, DelegatedKeyRow, DelegatedKeysIn,
};
use crate::error::AuditError;

fn read_row(tenant: &TenantId, r: &Row) -> Result<DelegatedKeyRow, AuditError> {
    let epoch: Option<i64> = get(r, 2)?;
    let created: String = get(r, 8)?;
    let withdrawn: Option<String> = get(r, 9)?;
    let row = DelegatedKeyRow {
        kid: get(r, 0)?,
        node: get(r, 1)?,
        epoch: epoch
            .map(|e| {
                u64::try_from(e)
                    .map_err(|_| AuditError::Storage(format!("a delegated key's epoch is {e}")))
            })
            .transpose()?,
        certified_by: get(r, 3)?,
        not_before: get(r, 4)?,
        not_after: get(r, 5)?,
        verify_until: get(r, 6)?,
        certificate: get(r, 7)?,
        created_at: parse_time(&created)?,
        withdrawn_at: withdrawn.as_deref().map(parse_time).transpose()?,
    };
    row.check(tenant)?;
    Ok(row)
}

impl DelegatedKeysIn for PostgresLeaseStore {
    fn insert_delegated_key(
        &self,
        tenant: &TenantId,
        row: &DelegatedKeyRow,
    ) -> Result<bool, AuditError> {
        row.check_new(tenant)?;
        let created = utc_text(row.created_at)?;
        let epoch = row
            .epoch
            .map(|e| big(e, "a delegated key's epoch"))
            .transpose()?;
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            let n = tx.execute(
                "INSERT INTO delegated_keys (tenant, kid, node, epoch, certified_by, not_before, \
                 not_after, verify_until, certificate, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (tenant, kid) DO NOTHING",
                &[
                    &t,
                    &row.kid,
                    &row.node,
                    &epoch,
                    &row.certified_by,
                    &row.not_before,
                    &row.not_after,
                    &row.verify_until,
                    &row.certificate,
                    &created,
                ],
            )?;
            Ok(n == 1)
        })
    }

    fn delegated_key(
        &self,
        tenant: &TenantId,
        kid: &str,
    ) -> Result<Option<DelegatedKeyRow>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT kid, node, epoch, certified_by, not_before, not_after, verify_until, \
                 certificate, created_at, withdrawn_at FROM delegated_keys \
                 WHERE tenant = $1 AND kid = $2",
                &[&t, &kid],
            )?
            .map(|r| read_row(tenant, &r))
            .transpose()
        })
    }

    fn delegated_keys_in_force(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError> {
        let t = tenant.as_str();
        let now = now.unix_timestamp();
        self.tenant_snapshot(tenant, |tx| {
            tx.query(
                "SELECT kid, node, epoch, certified_by, not_before, not_after, verify_until, \
                 certificate, created_at, withdrawn_at FROM delegated_keys \
                 WHERE tenant = $1 AND verify_until > $2 AND withdrawn_at IS NULL \
                 ORDER BY not_before, kid COLLATE \"C\"",
                &[&t, &now],
            )?
            .iter()
            .map(|r| read_row(tenant, r))
            .collect()
        })
    }

    fn withdraw_delegated_keys(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
    ) -> Result<Vec<String>, AuditError> {
        let mark = utc_text(stored_time(at, "withdrawn_at")?)?;
        let at = at.unix_timestamp();
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            let keys = tx
                .query(
                    "UPDATE delegated_keys SET withdrawn_at = $3 WHERE tenant = $1 \
                     AND verify_until > $2 AND withdrawn_at IS NULL RETURNING not_before, kid",
                    &[&t, &at, &mark],
                )?
                .iter()
                .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                .collect::<Result<Vec<(i64, String)>, AuditError>>()?;
            Ok(withdrawn_kids(keys))
        })
    }

    fn first_delegated_at(
        &self,
        tenant: &TenantId,
        certified_by: &str,
    ) -> Result<Option<OffsetDateTime>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT kid, node, epoch, certified_by, not_before, not_after, verify_until, \
                 certificate, created_at, withdrawn_at FROM delegated_keys \
                 WHERE tenant = $1 AND certified_by = $2 \
                 ORDER BY not_before, kid COLLATE \"C\" LIMIT 1",
                &[&t, &certified_by],
            )?
            .map(|r| read_row(tenant, &r))
            .transpose()?
            .as_ref()
            .map(first_time)
            .transpose()
        })
    }
}

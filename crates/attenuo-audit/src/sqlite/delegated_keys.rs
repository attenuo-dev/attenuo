//! The delegated token keys (`delegated_keys`): [`DelegatedKeysIn`] for [`SqliteLeaseStore`].
//! Every write is one `BEGIN IMMEDIATE` transaction under the file's write gate, committed with
//! `synchronous=FULL`, so a row is on disk before its key signs. See [`crate::delegated_keys`]
//! for what a row says and what it does not.

use attenuo_core::TenantId;
use rusqlite::{params, Connection, OptionalExtension, Row};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::key_rows::utc_text;
use super::leases::SqliteLeaseStore;
use crate::delegated_keys::{
    stored_time, withdrawn_after, withdrawn_kids, DelegatedKeyRow, DelegatedKeysIn,
};
use crate::error::AuditError;

const COLUMNS: &str = "kid, node, epoch, certified_by, not_before, not_after, verify_until, \
    certificate, created_at, withdrawn_at";

fn read_row(tenant: &TenantId, r: &Row<'_>) -> Result<DelegatedKeyRow, AuditError> {
    let epoch: Option<i64> = r.get(2)?;
    let created: String = r.get(8)?;
    let withdrawn: Option<String> = r.get(9)?;
    let row = DelegatedKeyRow {
        kid: r.get(0)?,
        node: r.get(1)?,
        epoch: epoch
            .map(|e| {
                u64::try_from(e)
                    .map_err(|_| AuditError::Storage(format!("a delegated key's epoch is {e}")))
            })
            .transpose()?,
        certified_by: r.get(3)?,
        not_before: r.get(4)?,
        not_after: r.get(5)?,
        verify_until: r.get(6)?,
        certificate: r.get(7)?,
        created_at: OffsetDateTime::parse(&created, &Rfc3339)?,
        withdrawn_at: withdrawn
            .map(|t| OffsetDateTime::parse(&t, &Rfc3339))
            .transpose()?,
    };
    row.check(tenant)?;
    Ok(row)
}

impl DelegatedKeysIn for SqliteLeaseStore {
    fn insert_delegated_key(
        &self,
        tenant: &TenantId,
        row: &DelegatedKeyRow,
    ) -> Result<bool, AuditError> {
        row.check_new(tenant)?;
        let created = utc_text(row.created_at)?;
        let epoch =
            row.epoch.map(i64::try_from).transpose().map_err(|_| {
                AuditError::Storage("a delegated key's epoch is out of range".into())
            })?;
        self.key_write(|tx| {
            // Not `ON CONFLICT`: the trigger that refuses a second insert runs before it.
            let n = tx.execute(
                "INSERT INTO delegated_keys (tenant, kid, node, epoch, certified_by, not_before, \
                 not_after, verify_until, certificate, created_at) \
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 WHERE NOT EXISTS \
                 (SELECT 1 FROM delegated_keys WHERE tenant = ?1 AND kid = ?2)",
                params![
                    tenant.as_str(),
                    row.kid,
                    row.node,
                    epoch,
                    row.certified_by,
                    row.not_before,
                    row.not_after,
                    row.verify_until,
                    row.certificate,
                    created,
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
        let conn = self.conn.lock()?;
        let sql = format!("SELECT {COLUMNS} FROM delegated_keys WHERE tenant = ?1 AND kid = ?2");
        conn.query_row(&sql, params![tenant.as_str(), kid], |r| {
            Ok(read_row(tenant, r))
        })
        .optional()?
        .transpose()
    }

    fn delegated_keys_in_force(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError> {
        let conn = self.conn.lock()?;
        let sql = format!(
            "SELECT {COLUMNS} FROM delegated_keys WHERE tenant = ?1 AND verify_until > ?2 \
             AND withdrawn_at IS NULL ORDER BY not_before, kid"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![tenant.as_str(), now.unix_timestamp()], |r| {
                Ok(read_row(tenant, r))
            })?
            .collect::<Result<Result<Vec<_>, _>, _>>()??;
        Ok(rows)
    }

    fn withdraw_delegated_keys(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
    ) -> Result<Vec<String>, AuditError> {
        self.key_write(|tx| withdraw_in(tx, tenant, at))
    }
}

/// Withdraw every row of `tenant` in force at `at` within `conn`'s transaction
/// ([`DelegatedKeysIn::withdraw_delegated_keys`]).
pub(super) fn withdraw_in(
    conn: &Connection,
    tenant: &TenantId,
    at: OffsetDateTime,
) -> Result<Vec<String>, AuditError> {
    let mark = utc_text(stored_time(at, "withdrawn_at")?)?;
    let mut stmt = conn.prepare(
        "UPDATE delegated_keys SET withdrawn_at = ?3 WHERE tenant = ?1 \
         AND verify_until > ?2 AND withdrawn_at IS NULL RETURNING not_before, kid",
    )?;
    let keys = stmt
        .query_map(params![tenant.as_str(), withdrawn_after(at), mark], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<Result<Vec<(i64, String)>, _>>()?;
    Ok(withdrawn_kids(keys))
}

/// The latest `verify_until` of the rows a withdrawal at `now` would take.
pub(super) fn last_until(
    conn: &Connection,
    tenant: &TenantId,
    now: OffsetDateTime,
) -> Result<Option<i64>, AuditError> {
    Ok(conn.query_row(
        "SELECT MAX(verify_until) FROM delegated_keys WHERE tenant = ?1 AND verify_until > ?2 \
         AND withdrawn_at IS NULL",
        params![tenant.as_str(), withdrawn_after(now)],
        |r| r.get(0),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::{DelegatedKey, Issuer, IssuerConfig};
    use time::Duration;

    fn row(issuer: &Issuer, tenant: &TenantId, from: OffsetDateTime) -> DelegatedKeyRow {
        let certificate = issuer
            .certify(
                &DelegatedKey::generate().unwrap(),
                tenant.as_str(),
                "node-a",
                from,
                from + Duration::hours(1),
                from + Duration::hours(2),
            )
            .unwrap();
        DelegatedKeyRow::new(tenant, &certificate, None, from).unwrap()
    }

    fn issuer() -> Issuer {
        Issuer::generate(IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        })
    }

    /// Both writes commit with `synchronous=FULL` on a store that otherwise runs relaxed: a
    /// trigger of the store's own connection notes the level inside each transaction.
    #[test]
    fn an_insert_and_a_withdrawal_are_synced() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteLeaseStore::open(dir.path().join("keys.sqlite")).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "PRAGMA synchronous = NORMAL;
                 CREATE TEMP TABLE seen (what TEXT, level INTEGER);
                 CREATE TEMP TRIGGER on_insert AFTER INSERT ON main.delegated_keys BEGIN
                     INSERT INTO seen SELECT 'insert', synchronous FROM pragma_synchronous;
                 END;
                 CREATE TEMP TRIGGER on_update AFTER UPDATE ON main.delegated_keys BEGIN
                     INSERT INTO seen SELECT 'withdraw', synchronous FROM pragma_synchronous;
                 END;",
            )
            .unwrap();
        let tenant = TenantId::default_tenant();
        let now = OffsetDateTime::now_utc();
        let r = row(&issuer(), &tenant, now);
        assert!(store.insert_delegated_key(&tenant, &r).unwrap());
        assert_eq!(
            store.withdraw_delegated_keys(&tenant, now).unwrap().len(),
            1
        );
        let conn = store.conn.lock().unwrap();
        let seen: Vec<(String, i64)> = conn
            .prepare("SELECT what, level FROM seen")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(seen, [("insert".into(), 2), ("withdraw".into(), 2)]);
        assert_eq!(relaxed(&conn), 1);
    }

    fn relaxed(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap()
    }

    /// A withdrawal that fails at one row withdraws none.
    #[test]
    fn a_withdrawal_is_all_or_nothing() {
        let store = SqliteLeaseStore::open_in_memory().unwrap();
        let tenant = TenantId::default_tenant();
        let now = OffsetDateTime::now_utc();
        let issuer = issuer();
        for _ in 0..3 {
            let r = row(&issuer, &tenant, now);
            assert!(store.insert_delegated_key(&tenant, &r).unwrap());
        }
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fails BEFORE UPDATE ON main.delegated_keys
                 WHEN (SELECT count(*) FROM main.delegated_keys WHERE withdrawn_at IS NULL) = 1
                 BEGIN SELECT RAISE(FAIL, 'no more'); END;",
            )
            .unwrap();
        let e = store.withdraw_delegated_keys(&tenant, now).unwrap_err();
        assert!(e.to_string().contains("no more"), "{e}");
        assert_eq!(
            store.delegated_keys_in_force(&tenant, now).unwrap().len(),
            3
        );
    }

    /// A retire whose withdrawal fails retires nothing: the name's row and its keys change in
    /// one transaction.
    #[test]
    fn a_retire_that_cannot_withdraw_the_keys_does_nothing() {
        use crate::{AuditTenancy, NameState, SqliteAudit};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        let audit = SqliteAudit::open(&path).unwrap();
        let store = SqliteLeaseStore::open(&path).unwrap();
        let tenant = TenantId::parse("acme").unwrap();
        let now = OffsetDateTime::now_utc();
        audit
            .tenant_names_serve(std::slice::from_ref(&tenant), now)
            .unwrap();
        let r = row(&issuer(), &tenant, now);
        assert!(store.insert_delegated_key(&tenant, &r).unwrap());
        let sql = |sql: &str| {
            audit
                .with_connection(|c| Ok(c.execute_batch(sql)?))
                .unwrap();
        };
        sql(
            "CREATE TEMP TRIGGER fails BEFORE UPDATE ON main.delegated_keys \
             BEGIN SELECT RAISE(ABORT, 'broken'); END;",
        );
        let e = audit.tenant_name_retire(&tenant, "r-1", now).unwrap_err();
        assert!(e.to_string().contains("broken"), "{e}");
        assert_eq!(audit.tenant_names().unwrap()[0].state, NameState::Served);
        sql("DROP TRIGGER fails;");
        audit.tenant_name_retire(&tenant, "r-1", now).unwrap();
        assert!(store
            .delegated_keys_in_force(&tenant, now)
            .unwrap()
            .is_empty());
    }
}

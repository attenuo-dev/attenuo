//! `tenant_names` on SQLite ([`crate::names`]): the reads and writes of
//! [`AuditTenancy`](crate::AuditTenancy)'s name methods. Every write runs on the writer's
//! connection under the write gate, in one `IMMEDIATE` transaction. SQLite has no roles, so the
//! store moves a name both ways itself; its triggers refuse a delete, a rename and a second
//! insert of a name.
//!
//! The counts of a name read the lease-store tables of the same file, each statement within
//! the tenant. A store opened in memory has its lease tables in another database, so they
//! count 0 there.

use attenuo_core::TenantId;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use time::OffsetDateTime;

use super::{fmt_time, parse_time, SqliteAudit};
use crate::error::AuditError;
use crate::names::{
    check_name, not_retired, not_served, ChainSigned, NameCounts, NameState, TenantName,
};

/// `now` as `changed_at` holds it: to the microsecond, as Postgres keeps a time. `store import`
/// copies a name to Postgres and compares what both hold, so it refuses a finer one.
fn changed_at(now: OffsetDateTime) -> Result<String, AuditError> {
    fmt_time(now.truncate_to_microsecond())
}

impl SqliteAudit {
    pub(super) fn names_read(&self) -> Result<Vec<TenantName>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT tenant, state, changed_at, record_id FROM tenant_names ORDER BY tenant \
             LIMIT ?1",
        )?;
        let cap = i64::try_from(crate::names::TENANT_NAMES_MAX).unwrap_or(i64::MAX);
        let mut rows = stmt.query([cap.saturating_add(1)])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            if out.len() == crate::names::TENANT_NAMES_MAX {
                return Err(AuditError::Storage(format!(
                    "tenant_names holds more than {} rows",
                    crate::names::TENANT_NAMES_MAX
                )));
            }
            let name: String = r.get(0)?;
            let tenant = TenantId::parse(&name).map_err(|e| AuditError::Corrupt {
                seq: 0,
                detail: format!("tenant_names: {name:?} is not a tenant name: {e}"),
            })?;
            out.push(TenantName {
                tenant,
                state: NameState::parse(&r.get::<_, String>(1)?)?,
                changed_at: parse_time(&r.get::<_, String>(2)?)?,
                record_id: r.get(3)?,
            });
        }
        Ok(out)
    }

    pub(super) fn names_serve(
        &self,
        names: &[TenantId],
        now: OffsetDateTime,
    ) -> Result<Vec<TenantId>, AuditError> {
        for n in names {
            check_name(n)?;
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let at = changed_at(now)?;
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = Vec::new();
        for n in names {
            if state_in(&tx, n)?.is_none() {
                tx.execute(
                    "INSERT INTO tenant_names (tenant, state, changed_at, record_id) \
                     VALUES (?1, 'served', ?2, NULL)",
                    params![n.as_str(), at],
                )?;
                inserted.push(n.clone());
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub(super) fn name_retire(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        check_name(tenant)?;
        let at = changed_at(now)?;
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found = state_in(&tx, tenant)?;
        if found != Some(NameState::Served) {
            return Err(not_served(tenant, found));
        }
        let moved = tx.execute(
            "UPDATE tenant_names SET state = 'retired', changed_at = ?2, record_id = ?3 \
             WHERE tenant = ?1 AND state = 'served'",
            params![tenant.as_str(), at, record_id],
        )?;
        if moved != 1 {
            return Err(AuditError::Storage(format!(
                "tenant_names: the retire of {tenant} changed {moved} rows"
            )));
        }
        tx.execute(
            "UPDATE tenant_export_cursors SET active = 0 WHERE tenant = ?1",
            [tenant.as_str()],
        )?;
        super::delegated_keys::withdraw_in(&tx, tenant, now)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn name_reuse(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        check_name(tenant)?;
        let at = changed_at(now)?;
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found = state_in(&tx, tenant)?;
        if found != Some(NameState::Retired) {
            return Err(not_retired(tenant, found));
        }
        let keys = NameCounts {
            delegated_keys_until: super::delegated_keys::last_until(&tx, tenant, now)?,
            ..NameCounts::default()
        };
        if let Some(refused) = keys.keys_in_force(tenant) {
            return Err(refused);
        }
        let moved = tx.execute(
            "UPDATE tenant_names SET state = 'served', changed_at = ?2, record_id = ?3 \
             WHERE tenant = ?1 AND state = 'retired'",
            params![tenant.as_str(), at, record_id],
        )?;
        if moved != 1 {
            return Err(AuditError::Storage(format!(
                "tenant_names: the reuse of {tenant} changed {moved} rows"
            )));
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn chain_signed(&self, tenant: &TenantId) -> Result<ChainSigned, AuditError> {
        check_name(tenant)?;
        let conn = self.read_conn()?;
        // Of an imported chain only its own part counts. The checkpoint of an empty chain is at 0.
        let (head, signed): (i64, Option<i64>) = conn.query_row(
            "WITH own(low) AS (SELECT COALESCE((SELECT v2_from_seq FROM chain_meta \
               WHERE tenant = ?1 AND genesis_version = 1), 0)) \
             SELECT COALESCE((SELECT MAX(seq) FROM tenant_audit WHERE tenant = ?1), \
               (SELECT MAX(through_seq) FROM tenant_audit_anchors WHERE tenant = ?1), 0), \
             (SELECT MAX(s) FROM (SELECT MAX(seq) AS s FROM tenant_checkpoints \
                 WHERE tenant = ?1 AND seq >= own.low \
               UNION ALL SELECT MAX(through_seq) FROM tenant_audit_anchors \
                 WHERE tenant = ?1 AND through_seq >= own.low)) \
             FROM own",
            [tenant.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let seq = |n: i64| u64::try_from(n).unwrap_or(0);
        Ok(ChainSigned {
            head_seq: seq(head),
            signed_through: signed.map(seq),
        })
    }

    pub(super) fn name_counts(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<NameCounts, AuditError> {
        check_name(tenant)?;
        let t = tenant.as_str();
        let mut conn = self.read_conn()?;
        // One read transaction: every count is of the same snapshot.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let count = |sql: &str| -> Result<u64, AuditError> {
            let n: i64 = tx.query_row(sql, [t], |r| r.get(0))?;
            Ok(u64::try_from(n).unwrap_or(0))
        };
        let out = NameCounts {
            head_seq: count(
                "SELECT COALESCE((SELECT MAX(seq) FROM tenant_audit WHERE tenant = ?1), \
                 (SELECT MAX(through_seq) FROM tenant_audit_anchors WHERE tenant = ?1), 0)",
            )?,
            entries: count("SELECT count(*) FROM tenant_audit WHERE tenant = ?1")?,
            live_leases: super::leases::live_leases(&tx, t, now)?,
            pending_approvals: super::approvals::pending_of_tenant(&tx, t, now)?,
            lease_sessions: count("SELECT count(*) FROM lease_sessions WHERE tenant = ?1")?,
            budget_counters: count("SELECT count(*) FROM budget_counters WHERE tenant = ?1")?,
            user_windows: count("SELECT count(*) FROM user_windows WHERE tenant = ?1")?,
            open_notices: count(
                "SELECT count(*) FROM notice_outbox WHERE tenant = ?1 \
                 AND delivered_at IS NULL AND given_up_at IS NULL",
            )?,
            active_export_cursors: count(
                "SELECT count(*) FROM tenant_export_cursors WHERE tenant = ?1 AND active = 1",
            )?,
            delegated_keys_until: super::delegated_keys::last_until(&tx, tenant, now)?,
            user_connections: count("SELECT count(*) FROM user_connections WHERE tenant = ?1")?,
        };
        drop(tx);
        Ok(out)
    }
}

/// The state of `tenant`'s row, `None` for no row.
fn state_in(tx: &Transaction<'_>, tenant: &TenantId) -> Result<Option<NameState>, AuditError> {
    tx.query_row(
        "SELECT state FROM tenant_names WHERE tenant = ?1",
        [tenant.as_str()],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|s| NameState::parse(&s))
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every write of a name keeps its time to the microsecond, whatever the clock gives.
    #[test]
    fn a_names_time_is_kept_to_the_microsecond() {
        let store = SqliteAudit::open_in_memory().unwrap();
        let acme = TenantId::parse("acme").unwrap();
        let at = time::macros::datetime!(2026-12-01 10:00:00.123456789 UTC);
        let changed = || {
            let conn = store.inner.conn.lock().unwrap();
            conn.query_row("SELECT changed_at FROM tenant_names", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap()
        };
        store.names_serve(std::slice::from_ref(&acme), at).unwrap();
        assert_eq!(changed(), "2026-12-01T10:00:00.123456Z");
        let second = time::Duration::seconds(1);
        store.name_retire(&acme, "r1", at + second).unwrap();
        assert_eq!(changed(), "2026-12-01T10:00:01.123456Z");
        store.name_reuse(&acme, "r2", at + second * 2).unwrap();
        assert_eq!(changed(), "2026-12-01T10:00:02.123456Z");
    }
}

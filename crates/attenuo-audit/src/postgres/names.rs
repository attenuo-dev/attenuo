//! `tenant_names` on Postgres ([`crate::names`]): the reads and writes of
//! [`AuditTenancy`](crate::AuditTenancy)'s name methods, and the retire of a name in a change
//! unit of the platform chain ([`retire_in`], `ClusterChange::retire_name`).
//!
//! The table is under forced row-level security that lets a transaction reach it only in the
//! platform scope, so every statement on it runs there. A tenant's export cursors and its
//! delegated token keys are reached only in that tenant's scope, so the retire sets it for its
//! updates of them and then sets the scope it was given back, in the same transaction.
//!
//! The runtime role may insert a name as `served` and move it from `served` to `retired` only
//! (`tenant_names_guard`); serving a retired name again is the schema owner's step, which
//! [`AuditTenancy::tenant_name_reuse`](crate::AuditTenancy::tenant_name_reuse) refuses here.

use attenuo_core::TenantId;
use time::OffsetDateTime;

use super::log::{seq_of, PostgresAudit};
use super::{fmt_time, get, parse_time, Scope, Tx};
use crate::error::AuditError;
use crate::names::{check_name, not_served, ChainSigned, NameCounts, NameState, TenantName};

/// Every row, by name; one more than the cap, to see a store past it.
const NAMES_READ: &str = "SELECT tenant, state, to_char(changed_at AT TIME ZONE 'UTC', \
     'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), record_id FROM tenant_names \
     ORDER BY tenant COLLATE \"C\" LIMIT $1";

/// The insert of a served name; a name with a row keeps it.
const NAME_SERVE: &str = "INSERT INTO tenant_names (tenant, state, changed_at, record_id) \
     VALUES ($1, 'served', $2::text::timestamptz, NULL) ON CONFLICT (tenant) DO NOTHING";

/// The state of one name, locked for the change that follows.
const NAME_STATE: &str = "SELECT state FROM tenant_names WHERE tenant = $1 FOR UPDATE";

/// The state of one name and the record that retired it, once no other transaction holds the
/// row.
const NAME_SETTLED: &str = "SELECT state, record_id FROM tenant_names WHERE tenant = $1 FOR UPDATE";

/// The move of a served name to retired.
const NAME_RETIRE: &str = "UPDATE tenant_names SET state = 'retired', \
     changed_at = $2::text::timestamptz, record_id = $3 WHERE tenant = $1 AND state = 'served'";

/// The tenant's export cursors marked inactive (the rows stay).
const CURSORS_INACTIVE: &str = "UPDATE tenant_export_cursors SET active = false WHERE tenant = $1";

/// Retire `tenant`'s name in `tx`: its row from `served` to `retired` with `record_id` and
/// `now`, the tenant's export cursors inactive and its delegated token keys withdrawn. `tx` is in the scope `back`, which is set
/// again at the end; on an error the caller rolls back (a savepoint's rollback undoes the
/// settings too).
///
/// # Errors
///
/// [`AuditError::Tenancy`] for a name with no `served` row; a store fault.
pub(super) fn retire_in(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    record_id: &str,
    now: OffsetDateTime,
    back: Scope<'_>,
) -> Result<(), AuditError> {
    check_name(tenant)?;
    let t = tenant.as_str();
    let at = fmt_time(now)?;
    tx.batch(&Scope::Platform.settings_sql()?)?;
    let found = tx
        .query_opt(NAME_STATE, &[&t])?
        .map(|r| get::<String>(&r, 0))
        .transpose()?
        .map(|s| NameState::parse(&s))
        .transpose()?;
    if found != Some(NameState::Served) {
        return Err(not_served(tenant, found));
    }
    let moved = tx.execute(NAME_RETIRE, &[&t, &at, &record_id])?;
    // Under forced row-level security an update outside the platform scope changes 0 rows
    // with no error: the count is checked.
    if moved != 1 {
        return Err(AuditError::Storage(format!(
            "tenant_names: the retire of {tenant} changed {moved} rows"
        )));
    }
    tx.batch(&Scope::Tenant(tenant).settings_sql()?)?;
    tx.execute(CURSORS_INACTIVE, &[&t])?;
    super::delegated_keys::withdraw_in(tx, tenant, now)?;
    tx.batch(&back.settings_sql()?)?;
    Ok(())
}

/// The row of `tenant`'s name once every transaction that was changing it has ended: its state
/// and the id of the record that retired it, or `None` with no row. The row is locked
/// (`FOR UPDATE`), so a retire whose commit gave no answer is waited for: a plain read would
/// give the row as it was before a commit that is still to land. A wait past the lock timeout
/// is an error. Nothing is written.
///
/// # Errors
///
/// The wait for the row timed out; the fence's refusals; a store fault.
pub(super) fn settled(
    store: &super::PostgresLeaseStore,
    tenant: &TenantId,
) -> Result<Option<(NameState, Option<String>)>, AuditError> {
    check_name(tenant)?;
    let t = tenant.as_str();
    store.platform_write_with(|tx| {
        let row = tx
            .query_opt(NAME_SETTLED, &[&t])?
            .map(|r| {
                let state = NameState::parse(&get::<String>(&r, 0)?)?;
                Ok::<_, AuditError>((state, get::<Option<String>>(&r, 1)?))
            })
            .transpose()?;
        Ok(super::End::Rollback(row))
    })
}

impl PostgresAudit {
    pub(super) fn names_read(&self) -> Result<Vec<TenantName>, AuditError> {
        let cap = i64::try_from(crate::names::TENANT_NAMES_MAX).unwrap_or(i64::MAX);
        let rows = self
            .inner
            .store
            .platform_snapshot(|tx| tx.query(NAMES_READ, &[&cap.saturating_add(1)]))?;
        if rows.len() > crate::names::TENANT_NAMES_MAX {
            return Err(AuditError::Storage(format!(
                "tenant_names holds more than {} rows",
                crate::names::TENANT_NAMES_MAX
            )));
        }
        rows.iter()
            .map(|r| {
                let name: String = get(r, 0)?;
                let tenant = TenantId::parse(&name).map_err(|e| AuditError::Corrupt {
                    seq: 0,
                    detail: format!("tenant_names: {name:?} is not a tenant name: {e}"),
                })?;
                Ok(TenantName {
                    tenant,
                    state: NameState::parse(&get::<String>(r, 1)?)?,
                    changed_at: parse_time(&get::<String>(r, 2)?)?,
                    record_id: get(r, 3)?,
                })
            })
            .collect()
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
        let at = fmt_time(now)?;
        self.inner.store.platform_write_with(|tx| {
            let mut inserted = Vec::new();
            for n in names {
                let t = n.as_str();
                if tx.execute(NAME_SERVE, &[&t, &at])? == 1 {
                    inserted.push(n.clone());
                }
            }
            Ok(super::End::Commit(inserted))
        })
    }

    pub(super) fn name_retire(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        check_name(tenant)?;
        self.inner.store.platform_write_with(|tx| {
            retire_in(tx, tenant, record_id, now, Scope::Platform)?;
            Ok(super::End::Commit(()))
        })
    }

    pub(super) fn chain_signed(&self, tenant: &TenantId) -> Result<ChainSigned, AuditError> {
        check_name(tenant)?;
        self.inner.store.tenant_snapshot(tenant, |tx| {
            // As in `name_counts`: a chain that was ever written has a head row.
            let head = tx.query_opt(
                "SELECT seq FROM tenant_audit_heads WHERE tenant = $1",
                &[&tenant.as_str()],
            )?;
            let head = head.map_or(Ok(0), |r| get(&r, 0))?;
            Ok(ChainSigned {
                head_seq: seq_of(head)?,
                signed_through: super::trust::tenant_signed_through(tx, tenant)?,
            })
        })
    }

    pub(super) fn name_counts(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<NameCounts, AuditError> {
        check_name(tenant)?;
        let t = tenant.as_str();
        self.inner.store.tenant_snapshot(tenant, |tx| {
            let mut count = |sql: &'static str| -> Result<u64, AuditError> {
                let n: i64 = get(&tx.query_one(sql, &[&t])?, 0)?;
                Ok(u64::try_from(n).unwrap_or(0))
            };
            // A head row is never deleted (`tenant_audit_heads_no_delete`), and a chain with an
            // anchor has one, so the head alone gives the seq.
            let head_seq = count(
                "SELECT COALESCE((SELECT seq FROM tenant_audit_heads WHERE tenant = $1), 0)",
            )?;
            let entries = count("SELECT count(*) FROM tenant_audit WHERE tenant = $1")?;
            let lease_sessions = count("SELECT count(*) FROM lease_sessions WHERE tenant = $1")?;
            let budget_counters = count("SELECT count(*) FROM budget_counters WHERE tenant = $1")?;
            let user_windows = count("SELECT count(*) FROM user_windows WHERE tenant = $1")?;
            let open_notices = count(
                "SELECT count(*) FROM notice_outbox WHERE tenant = $1 \
                 AND delivered_at IS NULL AND given_up_at IS NULL",
            )?;
            let active_export_cursors =
                count("SELECT count(*) FROM tenant_export_cursors WHERE tenant = $1 AND active")?;
            let user_connections =
                count("SELECT count(*) FROM user_connections WHERE tenant = $1")?;
            Ok(NameCounts {
                head_seq,
                entries,
                live_leases: super::leases::live_leases(tx, t, now)?,
                pending_approvals: super::approvals::pending_of_tenant(tx, t, now)?,
                lease_sessions,
                budget_counters,
                user_windows,
                open_notices,
                active_export_cursors,
                delegated_keys_until: super::delegated_keys::last_until(tx, tenant, now)?,
                user_connections,
            })
        })
    }
}

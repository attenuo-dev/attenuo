//! [`NoticeOutboxIn`] on Postgres. Times are Unix milliseconds, as on SQLite.
//!
//! **One tenant's rows.** Each notice belongs to a tenant (`notice_outbox.tenant`, migration
//! 17). Every transaction is one of that tenant's scope (row-level security), and every
//! statement binds the tenant as well: a tenant's notifier reads, settles and prunes its own
//! notices only, and the default tenant's (the platform's) only its own.
//!
//! **Ids in commit order.** The trait needs a notice stored after
//! [`outbox_last_open_id_of`](NoticeOutboxIn::outbox_last_open_id_of) was read to get a higher
//! id. An identity column gives ids in the order the inserts ran, not the order they committed,
//! so two inserts at once could commit with the lower id last and be missed by a reader in
//! between. Inserts therefore take a transaction advisory lock of their tenant, held to their
//! commit: one insert of a tenant commits at a time, in id order. A reader reads one tenant's
//! notices, so the inserts of two tenants need no order between them.

use attenuo_core::TenantId;
use time::OffsetDateTime;

use super::{get, limit, PostgresLeaseStore, Writer};
use crate::error::AuditError;
use crate::sealed_rows::open_notices;
use crate::sqlite::{NewNotice, OutboxNotice};
use crate::store::NoticeOutboxIn;

fn ms(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn notice(r: &tokio_postgres::Row) -> Result<OutboxNotice, AuditError> {
    let attempts: i64 = get(r, 5)?;
    Ok(OutboxNotice {
        id: get(r, 0)?,
        event_id: get(r, 1)?,
        kind: get(r, 2)?,
        approval_id: get(r, 3)?,
        body: get(r, 4)?,
        attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
    })
}

/// The advisory lock that orders the inserts of `tenant`: the default tenant's key is the one
/// it had before tenants (no part).
fn insert_lock(tenant: &TenantId) -> (&'static str, Vec<&str>) {
    if tenant.is_default() {
        ("outbox", Vec::new())
    } else {
        ("outbox", vec![tenant.as_str()])
    }
}

impl NoticeOutboxIn for PostgresLeaseStore {
    fn outbox_insert(
        &self,
        tenant: &TenantId,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError> {
        let at = ms(now);
        let t = tenant.as_str();
        self.sealing_write(tenant, |w| {
            let body = w.notice_body(n.event_id, n.body)?;
            self.tenant_write(tenant, |tx| {
                tx.lock_keys([insert_lock(tenant)])?;
                tx.query_opt(
                    "INSERT INTO notice_outbox (tenant, event_id, kind, approval_id, body, \
                     created_at) VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (event_id) DO NOTHING RETURNING id",
                    &[&t, &n.event_id, &n.kind, &n.approval_id, &body, &at],
                )?
                .map(|r| get(&r, 0))
                .transpose()
            })
        })
    }

    fn outbox_open_between_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
        after: i64,
        through: i64,
        n: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError> {
        let t = tenant.as_str();
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT id, event_id, kind, approval_id, body, attempts FROM notice_outbox \
                 WHERE tenant = $5 AND delivered_at IS NULL AND given_up_at IS NULL \
                 AND id > $1 AND id <= $2 AND left(kind, length($4)) = $4 ORDER BY id LIMIT $3",
                &[&after, &through, &limit(n), &prefix, &t],
            )
        })?;
        let rows = rows.iter().map(notice).collect::<Result<_, _>>()?;
        open_notices(rows, || self.values(tenant))
    }

    fn outbox_last_open_id_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
    ) -> Result<Option<i64>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            get(
                &tx.query_one(
                    "SELECT max(id) FROM notice_outbox WHERE tenant = $2 \
                     AND delivered_at IS NULL AND given_up_at IS NULL \
                     AND left(kind, length($1)) = $1",
                    &[&prefix, &t],
                )?,
                0,
            )
        })
    }

    fn outbox_open_count_of(&self, tenant: &TenantId, prefix: &str) -> Result<u64, AuditError> {
        let t = tenant.as_str();
        let n: i64 = self.tenant_fenced_snapshot(tenant, |tx| {
            get(
                &tx.query_one(
                    "SELECT count(*) FROM notice_outbox WHERE tenant = $2 \
                     AND delivered_at IS NULL AND given_up_at IS NULL \
                     AND left(kind, length($1)) = $1",
                    &[&prefix, &t],
                )?,
                0,
            )
        })?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    fn outbox_delivered(
        &self,
        tenant: &TenantId,
        id: i64,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let at = ms(now);
        let t = tenant.as_str();
        let changed = self.tenant_write(tenant, |tx| {
            tx.execute(
                "UPDATE notice_outbox SET delivered_at = $2, next_attempt_at = NULL \
                 WHERE id = $1 AND tenant = $3 AND delivered_at IS NULL AND given_up_at IS NULL",
                &[&id, &at, &t],
            )
        })?;
        Ok(changed == 1)
    }

    fn outbox_given_up(
        &self,
        tenant: &TenantId,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let at = ms(now);
        let attempts = i64::from(attempts);
        let t = tenant.as_str();
        let changed = self.tenant_write(tenant, |tx| {
            tx.execute(
                "UPDATE notice_outbox SET given_up_at = $2, next_attempt_at = NULL, \
                 attempts = $3 WHERE id = $1 AND tenant = $4 AND delivered_at IS NULL \
                 AND given_up_at IS NULL",
                &[&id, &at, &attempts, &t],
            )
        })?;
        Ok(changed == 1)
    }

    fn outbox_retry(
        &self,
        tenant: &TenantId,
        id: i64,
        attempts: u32,
        next: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let at = ms(next);
        let attempts = i64::from(attempts);
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.execute(
                "UPDATE notice_outbox SET attempts = $2, next_attempt_at = $3 \
                 WHERE id = $1 AND tenant = $4 AND delivered_at IS NULL AND given_up_at IS NULL",
                &[&id, &attempts, &at, &t],
            )
        })?;
        Ok(())
    }

    fn outbox_prune_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
        before: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        let before = ms(before);
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.execute(
                "DELETE FROM notice_outbox WHERE tenant = $3 \
                 AND coalesce(delivered_at, given_up_at) < $1 AND left(kind, length($2)) = $2",
                &[&before, &prefix, &t],
            )
        })
    }
}

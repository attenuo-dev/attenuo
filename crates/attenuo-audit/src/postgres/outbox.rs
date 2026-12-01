//! [`NoticeOutbox`] on Postgres. Times are Unix milliseconds, as on SQLite.
//!
//! **Ids in commit order.** The trait needs a notice stored after
//! [`outbox_last_open_id_of`](NoticeOutbox::outbox_last_open_id_of) was read to get a higher
//! id. An identity column gives ids in the order the inserts ran, not the order they committed,
//! so two inserts at once could commit with the lower id last and be missed by a reader in
//! between. Inserts therefore take one transaction advisory lock, held to their commit: one
//! insert commits at a time, in id order.

use time::OffsetDateTime;

use super::{get, limit, PostgresLeaseStore};
use crate::error::AuditError;
use crate::sqlite::{NewNotice, OutboxNotice};
use crate::store::NoticeOutbox;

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

impl NoticeOutbox for PostgresLeaseStore {
    fn outbox_insert(
        &self,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError> {
        let at = ms(now);
        self.write(|tx| {
            tx.lock_keys([("outbox", Vec::new())])?;
            tx.query_opt(
                "INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (event_id) DO NOTHING RETURNING id",
                &[&n.event_id, &n.kind, &n.approval_id, &n.body, &at],
            )?
            .map(|r| get(&r, 0))
            .transpose()
        })
    }

    fn outbox_open_between_of(
        &self,
        prefix: &str,
        after: i64,
        through: i64,
        n: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError> {
        let rows = self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT id, event_id, kind, approval_id, body, attempts FROM notice_outbox \
                 WHERE delivered_at IS NULL AND given_up_at IS NULL AND id > $1 AND id <= $2 \
                 AND left(kind, length($4)) = $4 ORDER BY id LIMIT $3",
                &[&after, &through, &limit(n), &prefix],
            )
        })?;
        rows.iter().map(notice).collect()
    }

    fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError> {
        self.fenced_snapshot(|tx| {
            get(
                &tx.query_one(
                    "SELECT max(id) FROM notice_outbox WHERE delivered_at IS NULL \
                     AND given_up_at IS NULL AND left(kind, length($1)) = $1",
                    &[&prefix],
                )?,
                0,
            )
        })
    }

    fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError> {
        let n: i64 = self.fenced_snapshot(|tx| {
            get(
                &tx.query_one(
                    "SELECT count(*) FROM notice_outbox WHERE delivered_at IS NULL \
                     AND given_up_at IS NULL AND left(kind, length($1)) = $1",
                    &[&prefix],
                )?,
                0,
            )
        })?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError> {
        let at = ms(now);
        let changed = self.write(|tx| {
            tx.execute(
                "UPDATE notice_outbox SET delivered_at = $2, next_attempt_at = NULL \
                 WHERE id = $1 AND delivered_at IS NULL AND given_up_at IS NULL",
                &[&id, &at],
            )
        })?;
        Ok(changed == 1)
    }

    fn outbox_given_up(
        &self,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let at = ms(now);
        let attempts = i64::from(attempts);
        let changed = self.write(|tx| {
            tx.execute(
                "UPDATE notice_outbox SET given_up_at = $2, next_attempt_at = NULL, \
                 attempts = $3 WHERE id = $1 AND delivered_at IS NULL AND given_up_at IS NULL",
                &[&id, &at, &attempts],
            )
        })?;
        Ok(changed == 1)
    }

    fn outbox_retry(&self, id: i64, attempts: u32, next: OffsetDateTime) -> Result<(), AuditError> {
        let at = ms(next);
        let attempts = i64::from(attempts);
        self.write(|tx| {
            tx.execute(
                "UPDATE notice_outbox SET attempts = $2, next_attempt_at = $3 \
                 WHERE id = $1 AND delivered_at IS NULL AND given_up_at IS NULL",
                &[&id, &attempts, &at],
            )
        })?;
        Ok(())
    }

    fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError> {
        let before = ms(before);
        self.write(|tx| {
            tx.execute(
                "DELETE FROM notice_outbox WHERE coalesce(delivered_at, given_up_at) < $1 \
                 AND left(kind, length($2)) = $2",
                &[&before, &prefix],
            )
        })
    }
}

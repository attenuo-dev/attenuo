//! [`ReplayStore`] on Postgres: `used_credentials` (schema version 3).
//!
//! [`use_all_once`](ReplayStore::use_all_once) is one statement for all its keys: an upsert of
//! their digests, sorted, that overwrites only an expired marker and returns the rows it wrote.
//! Fewer rows than keys is a replay, and the transaction rolls back. Two calls with a common key
//! meet on that key's unique-index entry: the second waits for the first to commit, then finds
//! a live marker and writes nothing for it. The sort means two calls with several common keys
//! take those entries in the same order.

use sha2::{Digest, Sha256};

use super::{get, limit, End, PostgresLeaseStore};
use crate::error::AuditError;
use crate::replay::{has_duplicate, prune_batch, ReplayOutcome, ReplayStore};

/// The stored form of a key: its SHA-256.
fn digest(key: &str) -> Vec<u8> {
    Sha256::digest(key.as_bytes()).to_vec()
}

impl ReplayStore for PostgresLeaseStore {
    /// The capacity is checked by a count in the same transaction. Two calls committing at the
    /// same moment each count without the other's markers, so the table can hold a few more
    /// than `capacity` (at most one call's keys per connection of the pool); it never grows
    /// without bound, as every call that sees it full is refused.
    ///
    /// Because of that overshoot, a call that finds the table over capacity after its prune of
    /// a batch deletes as many more expired markers as the table is over, so expired markers
    /// never keep it full. When it is still over (live markers only), the call answers `Full`:
    /// its own markers are taken out again and the prunes are kept.
    fn use_all_once(
        &self,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<ReplayOutcome, AuditError> {
        if has_duplicate(keys) {
            return Ok(ReplayOutcome::Replayed);
        }
        if keys.is_empty() {
            return Ok(ReplayOutcome::Recorded);
        }
        let mut sorted: Vec<(Vec<u8>, i64)> = keys.iter().map(|(k, e)| (digest(k), *e)).collect();
        sorted.sort();
        let (digests, expiries): (Vec<Vec<u8>>, Vec<i64>) = sorted.into_iter().unzip();
        let batch = limit(prune_batch(keys.len()));
        let capacity = limit(capacity.max(1));
        self.write_with(|tx| {
            let written = tx.query(
                "INSERT INTO used_credentials (key, expires_at) \
                 SELECT k, e FROM unnest($1::bytea[], $2::bigint[]) AS t (k, e) ORDER BY k \
                 ON CONFLICT (key) DO UPDATE SET expires_at = excluded.expires_at \
                 WHERE used_credentials.expires_at <= $3 RETURNING key",
                &[&digests, &expiries, &now],
            )?;
            if written.len() < digests.len() {
                return Ok(End::Rollback(ReplayOutcome::Replayed));
            }
            tx.execute(
                "DELETE FROM used_credentials WHERE key IN (SELECT key FROM used_credentials \
                 WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
                &[&now, &batch],
            )?;
            let count = |tx: &mut super::Tx<'_>| -> Result<i64, AuditError> {
                get(
                    &tx.query_one("SELECT count(*) FROM used_credentials", &[])?,
                    0,
                )
            };
            let mut stored = count(tx)?;
            if stored > capacity {
                let over = stored - capacity;
                stored -= i64::try_from(tx.execute(
                    "DELETE FROM used_credentials WHERE key IN (SELECT key FROM used_credentials \
                     WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
                    &[&now, &over],
                )?)
                .unwrap_or(i64::MAX);
            }
            if stored > capacity {
                // Every marker this call wrote was new or replaced an expired one, so taking
                // them out leaves the table as without the call, less what was pruned.
                tx.execute(
                    "DELETE FROM used_credentials WHERE key = ANY($1)",
                    &[&digests],
                )?;
                return Ok(End::Commit(ReplayOutcome::Full));
            }
            Ok(End::Commit(ReplayOutcome::Recorded))
        })
    }

    fn replay_markers(&self) -> Result<usize, AuditError> {
        let n: i64 = self.fenced_snapshot(|tx| {
            get(
                &tx.query_one("SELECT count(*) FROM used_credentials", &[])?,
                0,
            )
        })?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Under a place among `tenant`'s connections (`TenantConns`), as every call made on
    /// behalf of a tenant's request.
    fn use_all_once_for(
        &self,
        tenant: &attenuo_core::TenantId,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<ReplayOutcome, AuditError> {
        let _slot = self.slot_of(tenant)?;
        self.use_all_once(keys, now, capacity)
    }

    /// Under a place among `tenant`'s connections, as [`use_all_once_for`](Self::use_all_once_for).
    fn is_used_for(
        &self,
        tenant: &attenuo_core::TenantId,
        key: &str,
        now: i64,
    ) -> Result<bool, AuditError> {
        let _slot = self.slot_of(tenant)?;
        self.is_used(key, now)
    }

    fn is_used(&self, key: &str, now: i64) -> Result<bool, AuditError> {
        let key = digest(key);
        self.fenced_snapshot(|tx| {
            get(
                &tx.query_one(
                    "SELECT EXISTS (SELECT 1 FROM used_credentials WHERE key = $1 \
                     AND expires_at > $2)",
                    &[&key, &now],
                )?,
                0,
            )
        })
    }
}

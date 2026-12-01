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
            let stored: i64 = get(
                &tx.query_one("SELECT count(*) FROM used_credentials", &[])?,
                0,
            )?;
            if stored > capacity {
                return Ok(End::Rollback(ReplayOutcome::Full));
            }
            Ok(End::Commit(ReplayOutcome::Recorded))
        })
    }

    fn replay_markers(&self) -> Result<usize, AuditError> {
        let n: i64 = self.read(|tx| {
            get(
                &tx.query_one("SELECT count(*) FROM used_credentials", &[])?,
                0,
            )
        })?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    fn is_used(&self, key: &str, now: i64) -> Result<bool, AuditError> {
        let key = digest(key);
        self.read(|tx| {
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

//! The server's liveness marker on Postgres: the `audit_meta` row `dpop_max_iat`, as on
//! SQLite (`sqlite/liveness.rs`), for [`PostgresLeaseStore`]. The value is a decimal Unix
//! second and only ever grows: the upsert writes only a later second, and a trigger refuses any
//! update that lowers it (`audit_meta_guard`). The write is one write transaction behind the
//! fence, committed with `synchronous_commit = on`.

use super::{get, PostgresLeaseStore};
use crate::error::AuditError;
use crate::store::NodeMarker;

/// The `audit_meta` key of the marker.
const KEY: &str = "dpop_max_iat";

impl NodeMarker for PostgresLeaseStore {
    fn dpop_max_iat(&self) -> Result<Option<i64>, AuditError> {
        self.fenced_snapshot(|tx| {
            let v: Option<String> = tx
                .query_opt("SELECT value FROM audit_meta WHERE key = $1", &[&KEY])?
                .map(|r| get(&r, 0))
                .transpose()?;
            parse(v)
        })
    }

    fn extend_dpop_max_iat(&self, until: i64) -> Result<i64, AuditError> {
        let value = until.to_string();
        self.write(|tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            // Read back in the same transaction: the upsert holds the row's lock (or, when
            // the stored second is later, a concurrent writer can only raise it further).
            tx.execute(
                "INSERT INTO audit_meta (key, value) VALUES ($1, $2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value \
                 WHERE audit_meta.value::bigint < excluded.value::bigint",
                &[&KEY, &value],
            )?;
            let v: Option<String> = tx
                .query_opt("SELECT value FROM audit_meta WHERE key = $1", &[&KEY])?
                .map(|r| get(&r, 0))
                .transpose()?;
            Ok(parse(v)?.unwrap_or(until))
        })
    }
}

fn parse(v: Option<String>) -> Result<Option<i64>, AuditError> {
    v.map(|v| {
        v.parse::<i64>().map_err(|_| {
            AuditError::Storage(format!(
                "audit_meta `{KEY}` is `{v}`, not a Unix second; the database was changed \
                 outside attenuo"
            ))
        })
    })
    .transpose()
}

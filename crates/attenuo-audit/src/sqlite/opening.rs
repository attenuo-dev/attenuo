//! What the opening of sealed entries reads of a chain in a SQLite file ([`crate::opening`]).

use rusqlite::{params, Connection};
use uuid::Uuid;

use attenuo_core::TenantId;

use super::log::{checkpoint_from_row, entry_from_row, ENTRY_COLUMNS, RETAINED};
use super::schema::RECORD_ID_EXPR;
use super::seq_to_i64;
use super::signer::{Conn, SignerState};
use super::tenant_chain::{checkpoint_of, AnyTx};
use crate::chain::ChainRef;
use crate::chain_engine::ChainTx as _;
use crate::checkpoint::{Checkpoint, CheckpointKeys};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::opening::{OpenTx, Reads};

/// Most checkpoints of this server's key that one search looks at.
const SCAN: i64 = 256;

/// The entry in `row`. A row with a value of another type than its column's is a damaged one, and
/// not a fault of the database: who looks for the records of keys must see that it is there.
fn key_entry(row: &rusqlite::Row<'_>) -> Result<AuditEntry, AuditError> {
    entry_from_row(row).map_err(|e| match e {
        AuditError::Database(e) if e.downcast_ref().is_some_and(super::backup::wrong_type) => {
            let seq = row.get(0).ok().and_then(|seq: i64| seq.try_into().ok());
            AuditError::Corrupt {
                seq: seq.unwrap_or_default(),
                detail: e.to_string(),
            }
        }
        e => e,
    })
}

/// The entries of `tenant`'s chain (`None`: the default chain) that name `tool` in the clear
/// and no chain id, oldest first, above the newest anchor. No key record names a chain id,
/// which narrows the read by an index in both tables.
pub(super) fn key_entries(
    conn: &Connection,
    tenant: Option<&TenantId>,
    tool: &str,
) -> Result<Vec<AuditEntry>, AuditError> {
    let own = "chain_id IS NULL AND kind = 'admin' AND tool = ?1";
    match tenant {
        None => conn
            .prepare_cached(&format!(
                "SELECT {ENTRY_COLUMNS} FROM audit WHERE {own} AND {RETAINED} ORDER BY seq"
            ))?
            .query_map(params![tool], |row| Ok(key_entry(row)))?
            .map(|r| r?)
            .collect(),
        Some(t) => conn
            .prepare_cached(&format!(
                "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?2 AND {own} \
                 AND seq > COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n \
                 WHERE n.tenant = ?2), 0) ORDER BY seq"
            ))?
            .query_map(params![tool, t.as_str()], |row| Ok(key_entry(row)))?
            .map(|r| r?)
            .collect(),
    }
}

impl OpenTx for AnyTx<'_> {
    fn stored_form(&mut self) -> Result<ChainRef, AuditError> {
        match self {
            Self::Default(_) => Ok(ChainRef::default_chain()),
            Self::Tenant(t) => t.stored().cloned(),
        }
    }

    fn entries_after(
        &mut self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let (after, through) = (seq_to_i64(after)?, seq_to_i64(through)?);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let run = "seq > ?1 AND seq <= ?2";
        match self {
            Self::Default(t) => t
                .conn
                .prepare_cached(&format!(
                    "SELECT {ENTRY_COLUMNS} FROM audit WHERE {run} ORDER BY seq LIMIT ?3"
                ))?
                .query_map(params![after, through, limit], |r| Ok(entry_from_row(r)))?
                .map(|r| r?)
                .collect(),
            Self::Tenant(t) => t
                .conn
                .prepare_cached(&format!(
                    "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?4 AND {run} \
                     ORDER BY seq LIMIT ?3"
                ))?
                .query_map(params![after, through, limit, t.tenant.as_str()], |r| {
                    Ok(entry_from_row(r))
                })?
                .map(|r| r?)
                .collect(),
        }
    }

    fn seqs_of_record(&mut self, id: Uuid) -> Result<Vec<u64>, AuditError> {
        let id = id.to_string();
        let seqs: Vec<i64> = match self {
            Self::Default(t) => t
                .conn
                .prepare_cached(&format!(
                    "SELECT seq FROM audit WHERE {RECORD_ID_EXPR} = ?1"
                ))?
                .query_map(params![id], |r| r.get(0))?
                .collect::<Result<_, _>>()?,
            Self::Tenant(t) => t
                .conn
                .prepare_cached(&format!(
                    "SELECT seq FROM tenant_audit WHERE tenant = ?2 AND {RECORD_ID_EXPR} = ?1"
                ))?
                .query_map(params![id, t.tenant.as_str()], |r| r.get(0))?
                .collect::<Result<_, _>>()?,
        };
        Ok(seqs
            .into_iter()
            .map(|s| u64::try_from(s).unwrap_or(0))
            .collect())
    }

    fn key_entries(&mut self, tool: &str) -> Result<Vec<AuditEntry>, AuditError> {
        match self {
            Self::Default(t) => key_entries(t.conn, None, tool),
            Self::Tenant(t) => key_entries(t.conn, Some(t.tenant), tool),
        }
    }

    /// Among the newest [`SCAN`] rows of the key's own `kid`. This store knows no other key: the
    /// first pass after a change of key opens what the file keeps from its start.
    fn verified_checkpoint(
        &mut self,
        own: &CheckpointKeys,
    ) -> Result<Option<Checkpoint>, AuditError> {
        let head = seq_to_i64(self.head_link()?.0)?;
        let mut newest = None;
        for kid in own.kids() {
            let (chain, rows): (ChainRef, Vec<Checkpoint>) = match self {
                Self::Default(t) => (
                    ChainRef::default_chain(),
                    t.conn
                        .prepare_cached(
                            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
                             WHERE kid = ?1 AND seq <= ?2 ORDER BY seq DESC LIMIT ?3",
                        )?
                        .query_map(params![kid, head, SCAN], checkpoint_from_row)?
                        .collect::<Result<_, _>>()?,
                ),
                Self::Tenant(t) => {
                    let chain = t.stored()?.clone();
                    let rows = t
                        .conn
                        .prepare_cached(
                            "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
                             WHERE tenant = ?4 AND kid = ?1 AND seq <= ?2 \
                             ORDER BY seq DESC LIMIT ?3",
                        )?
                        .query_map(
                            params![kid, head, SCAN, t.tenant.as_str()],
                            checkpoint_of(&chain),
                        )?
                        .collect::<Result<_, _>>()?;
                    (chain, rows)
                }
            };
            let found = rows
                .into_iter()
                .find(|cp| own.verify_in(&chain, cp).is_ok());
            newest = found.or(newest);
        }
        Ok(newest)
    }
}

/// The reads of `chain` through `conn`, each under the connection's lock for as long as it runs.
pub(super) struct ChainReads<'a, 'c> {
    pub(super) conn: &'a mut Conn<'c>,
    pub(super) state: &'a SignerState,
    pub(super) chain: &'a ChainRef,
}

impl Reads for ChainReads<'_, '_> {
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let chain = self.chain;
        self.conn.with(self.state, |conn| {
            let tx = conn.transaction()?;
            f(&mut AnyTx::new(&tx, chain))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditSink;

    #[test]
    fn the_record_of_a_key_with_a_damaged_column_is_a_damaged_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        let at = time::OffsetDateTime::now_utc();
        let id = uuid::Uuid::new_v4();
        let enabled = crate::enable_encryption_record("ops", "file", "keys/kek", id, at).unwrap();
        let tool = enabled.tool.clone();
        let log = crate::SqliteAudit::open(&path).unwrap();
        log.append(enabled).unwrap();
        drop(log);
        let conn = Connection::open(&path).unwrap();
        assert_eq!(key_entries(&conn, None, &tool).unwrap().len(), 1);
        conn.execute("UPDATE audit SET chain_depth = 'x'", [])
            .unwrap();
        let read = key_entries(&conn, None, &tool);
        assert!(
            matches!(read, Err(AuditError::Corrupt { seq: 1, .. })),
            "{read:?}"
        );
        conn.execute("DROP TABLE audit", []).unwrap();
        let read = key_entries(&conn, None, &tool);
        assert!(matches!(read, Err(AuditError::Database(_))), "{read:?}");
    }
}

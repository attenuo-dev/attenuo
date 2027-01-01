//! Tenancy on SQLite ([`crate::enable`]): the facts read in one read transaction, the marker's
//! write, and `attenuo store enable-tenancy` on a file ([`enable_tenancy`]).
//!
//! **The command.** It takes the server's writer fence (`<db>.lock`) first and holds it to the
//! end, so it refuses while a server runs on the file and no server starts while it runs. Its
//! checks read the file through a read-only connection (`SQLITE_OPEN_READONLY`, `query_only`),
//! in one read transaction, and take no write lock. A dry run stops there. A real run then
//! opens the file for writing and, in one `BEGIN IMMEDIATE` transaction, checks again that no
//! marker and no tenant chain is there and writes the marker and `min_reader_version` = 2.
//! The command never migrates: a file at another schema version is refused as it is.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use super::log::{entry_from_row, query_entries, SqliteAudit, ENTRY_COLUMNS};
use super::schema::RECORD_ID_EXPR;
use crate::enable::{
    already, AuditTenancy, EnableCommand, EnableCommandError, EnableReport, TenancyFacts,
    TenancyMarker, REFUSED_CHAIN_BROKEN, REFUSED_IN_USE, REFUSED_LATCHED,
    REFUSED_NETWORK_FILESYSTEM, REFUSED_SCHEMA_NOT_CURRENT, REFUSED_TENANT_ROWS,
    TENANCY_MARKER_KEY,
};
use crate::error::AuditError;
use crate::log::AuditEntry;

/// The platform chain's name in the tenant tables.
const PLATFORM: &str = attenuo_core::tenant::PLATFORM;

/// The facts of [`crate::enable`], read on `conn` in one read transaction.
pub(super) fn facts_in(conn: &mut Connection) -> Result<TenancyFacts, AuditError> {
    let tx = conn.transaction()?;
    let facts = facts_of(&tx)?;
    tx.commit()?;
    Ok(facts)
}

/// The facts, read on `conn` (in the caller's transaction).
pub(crate) fn facts_of(conn: &Connection) -> Result<TenancyFacts, AuditError> {
    let marker = meta(conn, TENANCY_MARKER_KEY)?;
    let tenant_chains: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM chain_meta LIMIT 1)",
        [],
        |r| r.get(0),
    )?;
    let platform_rows: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = ?1)",
        [PLATFORM],
        |r| r.get(0),
    )?;
    let platform_anchor = seq_of(conn.query_row(
        "SELECT MAX(through_seq) FROM tenant_audit_anchors WHERE tenant = ?1",
        [PLATFORM],
        |r| r.get::<_, Option<i64>>(0),
    )?);
    // Only a marked store's checks ask for these two (`TenancyFacts`).
    let (default_anchor, platform_first) = if marker.is_some() {
        let anchor = seq_of(conn.query_row(
            "SELECT MAX(through_seq) FROM audit_anchors",
            [],
            |r| r.get::<_, Option<i64>>(0),
        )?);
        let first = query_entries(
            conn,
            &format!("SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 AND seq = 1"),
            &[&PLATFORM],
        )?
        .pop();
        (anchor, first)
    } else {
        (None, None)
    };
    let ids = marker
        .as_deref()
        .and_then(|m| TenancyMarker::parse(m).ok())
        .map(|m| {
            (
                m.platform_record_id.to_string(),
                m.default_record_id.to_string(),
            )
        });
    let (platform_record, default_record) = match ids {
        None => (None, None),
        Some((p, d)) => (
            by_id(
                conn,
                "SELECT {} FROM tenant_audit WHERE tenant = 'platform' AND \
                 CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END \
                 = ?1 ORDER BY seq",
                &p,
            )?,
            by_id(
                conn,
                &format!("SELECT {{}} FROM audit WHERE {RECORD_ID_EXPR} = ?1 ORDER BY seq"),
                &d,
            )?,
        ),
    };
    let head = head_seq_of(platform_record.as_ref());
    let default_at_head = match head {
        Some(seq) => conn
            .query_row("SELECT entry_hash FROM audit WHERE seq = ?1", [seq], |r| {
                r.get(0)
            })
            .optional()?,
        None => None,
    };
    let default_pruned_after_head = match head.and_then(|s| s.checked_add(1)) {
        Some(next) => conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM audit WHERE seq = ?1) \
             AND EXISTS (SELECT 1 FROM audit WHERE seq > ?1)",
            [next],
            |r| r.get(0),
        )?,
        None => false,
    };
    Ok(TenancyFacts {
        marker,
        tenant_chains,
        platform_rows,
        platform_anchor,
        platform_first,
        platform_record,
        default_record,
        default_anchor,
        default_at_head,
        default_pruned_after_head,
        import_markers: import_markers_of(conn)?,
        imported_chains: imported_chains_of(conn)?,
    })
}

/// The chains of the imported form and where each one's own section starts, in name order.
fn imported_chains_of(conn: &Connection) -> Result<Vec<(String, u64)>, AuditError> {
    let mut stmt = conn.prepare_cached(
        "SELECT tenant, v2_from_seq FROM chain_meta WHERE genesis_version = 1 \
         ORDER BY tenant COLLATE BINARY",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0)))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The import markers (`tenant_import:<tenant>`), key and value, in key order, each compared
/// byte for byte.
pub(crate) fn import_markers_of(conn: &Connection) -> Result<Vec<(String, String)>, AuditError> {
    let mut stmt = conn.prepare_cached(
        "SELECT key, value FROM audit_meta WHERE substr(key, 1, 14) = 'tenant_import:' \
         ORDER BY key COLLATE BINARY",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The entry `sql` (with `{}` for the columns) finds for the record id `id`: the first whose
/// decoded record has that id.
fn by_id(conn: &Connection, sql: &str, id: &str) -> Result<Option<AuditEntry>, AuditError> {
    let sql = sql.replacen("{}", ENTRY_COLUMNS, 1);
    let found = query_entries(conn, &sql, &[&id])?;
    Ok(found.into_iter().find(|e| e.record.id.to_string() == id))
}

/// The default head seq `record` names, when it fits a row's seq (no row has seq 0).
fn head_seq_of(record: Option<&AuditEntry>) -> Option<i64> {
    record
        .and_then(|e| e.record.tenancy.as_ref())
        .and_then(|t| t.default_head_seq)
        .and_then(|s| i64::try_from(s).ok())
}

fn seq_of(v: Option<i64>) -> Option<u64> {
    v.and_then(|s| u64::try_from(s).ok())
}

/// The `audit_meta` value of `key`.
pub(super) fn meta(conn: &Connection, key: &str) -> Result<Option<String>, AuditError> {
    Ok(conn
        .query_row("SELECT value FROM audit_meta WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()?)
}

/// Write the marker and raise `min_reader_version` to 2, in `tx` (a `BEGIN IMMEDIATE`
/// transaction): refused, with nothing written, when a marker or a tenant chain is there.
/// The marker's `reader_before` is set from the store's `min_reader_version` here, and its
/// `default_head` from the default chain's head.
fn mark_in(tx: &Connection, marker: &mut TenancyMarker) -> Result<(), AuditError> {
    if meta(tx, TENANCY_MARKER_KEY)?.is_some() {
        return Err(AuditError::Tenancy {
            code: "tenancy_marked",
            detail: "the store already holds a tenancy marker".into(),
        });
    }
    let chains: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM chain_meta) OR EXISTS (SELECT 1 FROM tenant_audit)",
        [],
        |r| r.get(0),
    )?;
    if chains {
        return Err(AuditError::Tenancy {
            code: REFUSED_TENANT_ROWS,
            detail: "the store holds a tenant chain".into(),
        });
    }
    marker.reader_before = meta(tx, "min_reader_version")?
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            AuditError::Storage(
                "audit_meta min_reader_version is missing or unreadable: the file was changed \
                 outside attenuo"
                    .into(),
            )
        })?;
    let head: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM audit", [], |r| r.get(0))?;
    marker.default_head = u64::try_from(head).unwrap_or(0);
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, ?2)",
        [TENANCY_MARKER_KEY, &marker.to_text()],
    )?;
    let raised = tx.execute(
        "UPDATE audit_meta SET value = ?1 WHERE key = 'min_reader_version'",
        [attenuo_core::RECORD_FORMAT_TENANCY.to_string()],
    )?;
    if raised != 1 {
        return Err(AuditError::Storage(
            "audit_meta min_reader_version is missing: the file was changed outside attenuo".into(),
        ));
    }
    Ok(())
}

/// The boundary of the newest anchor of the chain of `tenant` that verifies under `trust`, read
/// on `conn`.
fn pruned_through_in(
    conn: &rusqlite::Connection,
    tenant: &attenuo_core::TenantId,
    trust: &crate::CheckpointTrust,
) -> Result<Option<u64>, AuditError> {
    let chain = super::tenant_chain::stored_chain(conn, tenant)?;
    let keys = trust.uncapped_keys();
    Ok(super::tenant_retention::tenant_anchors(conn, tenant)?
        .iter()
        .rev()
        .find(|a| keys.verify_anchor_in(&chain, &a.anchor).is_ok())
        .map(|a| a.anchor.through_seq))
}

/// The newest anchor stored for the chain of `tenant`, in either state, when it does not verify
/// under `trust`, read on `conn`.
fn unverified_anchor_in(
    conn: &rusqlite::Connection,
    tenant: &attenuo_core::TenantId,
    trust: &crate::CheckpointTrust,
) -> Result<Option<crate::UnverifiedAnchor>, AuditError> {
    let chain = super::tenant_chain::stored_chain(conn, tenant)?;
    let keys = trust.uncapped_keys();
    Ok(super::tenant_retention::tenant_newest_anchor(conn, tenant)?
        .filter(|a| keys.verify_anchor_in(&chain, &a.anchor).is_err())
        .map(|a| crate::UnverifiedAnchor {
            through_seq: a.anchor.through_seq,
            kid: a.anchor.kid,
        }))
}

impl AuditTenancy for SqliteAudit {
    fn tenancy_facts(&self) -> Result<TenancyFacts, AuditError> {
        let mut conn = self.read_conn()?;
        facts_in(&mut conn)
    }

    fn tenant_file_key(&self) -> Result<crate::TenantFileKey, AuditError> {
        let key: String = self.read_conn()?.query_row(
            "SELECT value FROM budget_meta WHERE key = 'value_key'",
            [],
            |r| r.get(0),
        )?;
        crate::TenantFileKey::of_stored(&key)
    }

    fn import_rows(
        &self,
        tenant: &attenuo_core::TenantId,
        first_own: u64,
        twin: uuid::Uuid,
        trust: Option<&crate::CheckpointTrust>,
    ) -> Result<crate::ImportRows, AuditError> {
        crate::chains::tenant_chain(tenant)?;
        let section = first_own;
        let from = i64::try_from(first_own).unwrap_or(i64::MAX);
        let mut conn = self.read_conn()?;
        // One read transaction: the rows and the anchors as of one moment.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let mut rows = crate::ImportRows {
            first_own: query_entries(
                &tx,
                &format!(
                    "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 AND seq >= ?2 \
                     ORDER BY seq LIMIT 1"
                ),
                &[&tenant.as_str(), &from],
            )?
            .pop(),
            twin: by_id(
                &tx,
                "SELECT {} FROM tenant_audit WHERE tenant = 'platform' AND \
                 CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END \
                 = ?1 ORDER BY seq",
                &twin.to_string(),
            )?,
            pruned_through: None,
            unverified_anchor: None,
        };
        let gone = rows.first_own.as_ref().is_some_and(|e| e.seq > section);
        if let Some(trust) = trust {
            if gone {
                rows.pruned_through = pruned_through_in(&tx, tenant, trust)?;
            }
            rows.unverified_anchor = unverified_anchor_in(&tx, tenant, trust)?;
        }
        Ok(rows)
    }

    fn pruned_through_under(
        &self,
        tenant: &attenuo_core::TenantId,
        trust: &crate::CheckpointTrust,
    ) -> Result<Option<u64>, AuditError> {
        crate::chains::tenant_chain(tenant)?;
        let mut conn = self.read_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        pruned_through_in(&tx, tenant, trust)
    }

    fn enable_mark(&self, marker: &TenancyMarker) -> Result<TenancyMarker, AuditError> {
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stored = marker.clone();
        mark_in(&tx, &mut stored)?;
        tx.commit()?;
        Ok(stored)
    }

    fn tenant_names(&self) -> Result<Vec<crate::names::TenantName>, AuditError> {
        self.names_read()
    }

    fn tenant_names_serve(
        &self,
        names: &[attenuo_core::TenantId],
        now: time::OffsetDateTime,
    ) -> Result<Vec<attenuo_core::TenantId>, AuditError> {
        self.names_serve(names, now)
    }

    fn tenant_name_retire(
        &self,
        tenant: &attenuo_core::TenantId,
        record_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.name_retire(tenant, record_id, now)
    }

    fn tenant_name_reuse(
        &self,
        tenant: &attenuo_core::TenantId,
        record_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.name_reuse(tenant, record_id, now)
    }

    fn tenant_name_counts(
        &self,
        tenant: &attenuo_core::TenantId,
        now: time::OffsetDateTime,
    ) -> Result<crate::names::NameCounts, AuditError> {
        self.name_counts(tenant, now)
    }

    fn tenant_chain_signed(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Result<crate::names::ChainSigned, AuditError> {
        self.chain_signed(tenant)
    }
}

/// `attenuo store enable-tenancy` on the SQLite file at `path` (the server's
/// `[audit] sqlite_path`), with every server stopped. See the module's text for what it
/// reads, holds and writes. A store already pending or enabled is reported as it is.
///
/// # Errors
///
/// [`EnableCommandError::Refused`], with nothing written: `in_use` (the writer fence is
/// held), `network_filesystem`, `schema_not_current`, `latched` (a single-writer marker or an acknowledgement not
/// yet recorded), `tenant_rows`, `chain_broken`, and the refusals of
/// [`judge`](crate::enable::judge) for a marker that does not agree with the chains, and
/// `operator_invalid`; [`EnableCommandError::NotConfirmed`] when the commit failed;
/// [`EnableCommandError::Failed`] for a path that is not an attenuo
/// database, and a fault of the file.
pub fn enable_tenancy(
    path: &Path,
    ask: &EnableCommand,
) -> Result<EnableReport, EnableCommandError> {
    crate::enable::check_operator(&ask.operator)?;
    let path = super::fence::resolve(path);
    let on = super::filesystem::probe(&path);
    enable_probed(&path, on.ok(), ask)
}

/// [`enable_tenancy`] on the resolved `path`, whose filesystem is `on` (`None` when it cannot
/// be told, which is no reason to refuse).
fn enable_probed(
    path: &Path,
    on: Option<super::filesystem::Filesystem>,
    ask: &EnableCommand,
) -> Result<EnableReport, EnableCommandError> {
    let _fence = fenced(path, on)?;
    if let Some(report) = checks(path)? {
        return Ok(report);
    }
    if ask.dry_run {
        return Ok(EnableReport::DryRun);
    }
    let mut marker = TenancyMarker::new(&ask.operator, ask.at)?;
    let mut conn = read_write(path)?;
    let gate = super::connection::WriteGate::for_file(Some(path));
    let _turn = gate.hold();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(AuditError::from)?;
    // Again inside the write transaction: what the checks read is what is written over.
    schema_current(&tx, attenuo_core::RECORD_FORMAT_TENANCY)?;
    if let Some(report) = already(&facts_of(&tx)?)? {
        return Ok(report);
    }
    not_latched(&tx)?;
    mark_in(&tx, &mut marker)?;
    // A commit that fails on a disk error may still be found in the file at the next open.
    tx.commit()
        .map_err(|e| EnableCommandError::NotConfirmed(AuditError::from(e).to_string()))?;
    Ok(EnableReport::Marked(marker))
}

/// The writer fence of the file at the resolved `path`, on the filesystem `on`: taken before
/// anything is read, and held while a command runs.
pub(super) fn fenced(
    path: &Path,
    on: Option<super::filesystem::Filesystem>,
) -> Result<super::WriterFence, EnableCommandError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(EnableCommandError::Failed(AuditError::Storage(format!(
                "{} is not a regular file",
                path.display()
            ))))
        }
        Err(e) => {
            return Err(EnableCommandError::Failed(AuditError::Storage(format!(
                "cannot read {}: {}",
                path.display(),
                e.kind()
            ))))
        }
    }
    if let Some(super::filesystem::Filesystem::Network(kind)) = on {
        return Err(EnableCommandError::refused(
            REFUSED_NETWORK_FILESYSTEM,
            format!(
                "{} is on a network filesystem ({kind}), where file locks cannot show that no \
                 server has it open: copy it to a local disk with every server stopped, run \
                 this on the copy, and serve the copy",
                path.display()
            ),
        ));
    }
    match super::WriterFence::acquire(path) {
        Ok(fence) => Ok(fence),
        Err(AuditError::Fenced { .. }) => Err(EnableCommandError::refused(
            REFUSED_IN_USE,
            "a server runs on this file (its writer fence is held): stop every server first",
        )),
        Err(e) => Err(e.into()),
    }
}

/// A connection that reads the file at `path` and never writes it.
pub(super) fn read_only(path: &Path) -> Result<Connection, AuditError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "query_only", true)?;
    conn.busy_timeout(super::connection::BUSY_TIMEOUT)?;
    Ok(conn)
}

/// A connection that writes the file at `path`, with `synchronous=FULL`.
pub(super) fn read_write(path: &Path) -> Result<Connection, AuditError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(super::connection::BUSY_TIMEOUT)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(conn)
}

/// Every check of the command, on a read-only connection in one read transaction: `Some`
/// for a store already pending or enabled.
fn checks(path: &Path) -> Result<Option<EnableReport>, EnableCommandError> {
    let mut conn = read_only(path)?;
    let tx = conn.transaction().map_err(AuditError::from)?;
    schema_current(&tx, attenuo_core::RECORD_FORMAT_TENANCY)?;
    let facts = facts_of(&tx)?;
    if let Some(report) = already(&facts)? {
        return Ok(Some(report));
    }
    not_latched(&tx)?;
    if facts.tenant_chains || facts.platform_rows || facts.platform_anchor.is_some() {
        return Err(EnableCommandError::refused(
            REFUSED_TENANT_ROWS,
            "the store holds a tenant chain but no tenancy marker",
        ));
    }
    let any_tenant_row: bool = tx
        .query_row("SELECT EXISTS (SELECT 1 FROM tenant_audit)", [], |r| {
            r.get(0)
        })
        .map_err(AuditError::from)?;
    if any_tenant_row {
        return Err(EnableCommandError::refused(
            REFUSED_TENANT_ROWS,
            "the store holds tenant chain rows",
        ));
    }
    default_chain_verifies(&tx)?;
    tx.commit().map_err(AuditError::from)?;
    Ok(None)
}

/// Refuse a file that is not at this build's schema, or whose `min_reader_version` is above
/// what a build that reads records of the format `reader` reads.
pub(super) fn schema_current(conn: &Connection, reader: u32) -> Result<(), EnableCommandError> {
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(AuditError::from)?;
    if version != super::SCHEMA_VERSION {
        return Err(EnableCommandError::refused(
            REFUSED_SCHEMA_NOT_CURRENT,
            format!(
                "the file is at schema version {version}, this build's is {}: start this \
                 build's server once (or run an `attenuo audit` command that migrates) and \
                 stop it, then run this again",
                super::SCHEMA_VERSION
            ),
        ));
    }
    super::migrations::check_reader_version(conn, reader)
        .map_err(|e| EnableCommandError::refused(REFUSED_SCHEMA_NOT_CURRENT, e.to_string()))
}

/// Refuse a file whose single-writer latch closed and whose acknowledgement the next server
/// has not written into the log yet.
pub(super) fn not_latched(conn: &Connection) -> Result<(), EnableCommandError> {
    for key in [
        super::SINGLE_WRITER_MARKER_KEY,
        super::SINGLE_WRITER_ACK_KEY,
    ] {
        if meta(conn, key)?.is_some() {
            return Err(EnableCommandError::refused(
                REFUSED_LATCHED,
                "the single-writer latch closed on this file: acknowledge it with `attenuo \
                 audit single-writer --db <file> --acknowledge-head-seq <seq>`, start one server \
                 without tenancy to record it, and stop it",
            ));
        }
    }
    Ok(())
}

/// Refuse a default chain that does not verify by hash from its newest anchor (or its
/// genesis). No keys: the signed verify is the server's.
pub(super) fn default_chain_verifies(conn: &Connection) -> Result<(), EnableCommandError> {
    const PAGE: i64 = 1000;
    let anchor = super::retention::newest_anchor(conn)?;
    let first = anchor.as_ref().map_or_else(
        || (1, crate::log::GENESIS_HASH.to_string()),
        |a| {
            (
                a.anchor.through_seq.saturating_add(1),
                a.anchor.through_hash.clone(),
            )
        },
    );
    let mut next = i64::try_from(first.0).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE seq >= ?1 ORDER BY seq LIMIT ?2"
        ))
        .map_err(AuditError::from)?;
    let mut fault = None;
    let pages = std::iter::from_fn(|| {
        if fault.is_some() || next == i64::MAX {
            return None;
        }
        let rows: Result<Vec<Result<AuditEntry, AuditError>>, rusqlite::Error> = stmt
            .query_map([next, PAGE], |row| Ok(entry_from_row(row)))
            .and_then(Iterator::collect);
        match rows {
            Ok(rows) if rows.is_empty() => None,
            Ok(rows) => {
                if let Some(Ok(last)) = rows.last() {
                    next = i64::try_from(last.seq)
                        .unwrap_or(i64::MAX)
                        .saturating_add(1);
                } else {
                    next = i64::MAX;
                }
                Some(rows)
            }
            Err(e) => {
                fault = Some(AuditError::from(e));
                None
            }
        }
    })
    .flatten();
    let report = crate::log::walk_entries(
        &crate::chain::ChainRef::default_chain(),
        pages,
        Some(first),
        |_| {},
    )?;
    if let Some(e) = fault {
        return Err(e.into());
    }
    if report.ok {
        Ok(())
    } else {
        Err(EnableCommandError::refused(
            REFUSED_CHAIN_BROKEN,
            format!(
                "the audit log does not verify (first bad seq {}): run `attenuo audit verify` \
                 and restore a good copy first",
                report
                    .first_bad_seq
                    .map_or_else(|| "unknown".to_owned(), |s| s.to_string())
            ),
        ))
    }
}

#[cfg(test)]
mod tests;

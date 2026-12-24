//! `attenuo tenant import` into a SQLite file ([`crate::tenant_import`]): a stopped server's
//! file enabled for tenancy. The command takes the target's writer fence (`<db>.lock`) and
//! holds it to the end, so it refuses while a server runs on the file and no server starts
//! while it runs. It checks the target and writes the copy in one `BEGIN IMMEDIATE`
//! transaction, reads the copy back in it, and commits only when everything read back is the
//! source's; a dry run rolls back there. It never migrates the target.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use super::log::{entry_from_row, ENTRY_COLUMNS};
use crate::checkpoint::{verify_with_checkpoints_in, Checkpoint, SignedVerifyReport, Start};
use crate::error::AuditError;
use crate::store_copy::digest::{Digester, TableDigest, Value};
use crate::tenant_import::command::{
    codes, copied, Prepared, TenantImportError, TenantImportReport,
};
use crate::tenant_import::marker_key;

fn err(e: rusqlite::Error) -> TenantImportError {
    TenantImportError::Error(AuditError::from(e))
}

fn sql_value(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::Null => rusqlite::types::Value::Null,
        Value::Int(n) => rusqlite::types::Value::Integer(*n),
        Value::Text(t) => rusqlite::types::Value::Text(t.clone()),
        Value::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
    }
}

/// Import `prepared` into the SQLite file at `path` (module docs).
///
/// # Errors
///
/// As [`crate::tenant_import::tenant_import`].
pub(crate) fn tenant_import_into(
    path: &Path,
    prepared: Prepared,
) -> Result<TenantImportReport, TenantImportError> {
    let path = super::fence::resolve(path);
    let on = super::filesystem::probe(&path);
    tenant_import_probed(&path, on.ok(), prepared)
}

/// [`tenant_import`](crate::tenant_import::tenant_import) into the SQLite file `path`, taken to
/// be on `on`.
///
/// # Errors
///
/// As [`tenant_import`](crate::tenant_import::tenant_import).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn tenant_import_on_for_tests(
    path: &Path,
    on: super::Filesystem,
    ask: &crate::tenant_import::TenantImport,
) -> Result<TenantImportReport, TenantImportError> {
    let prepared = crate::tenant_import::command::prepare(ask)?;
    tenant_import_probed(&super::fence::resolve(path), Some(on), prepared)
}

/// [`tenant_import_into`] the resolved `path`, whose filesystem is `on` (`None` when it cannot
/// be told, which is no reason to refuse).
fn tenant_import_probed(
    path: &Path,
    on: Option<super::filesystem::Filesystem>,
    prepared: Prepared,
) -> Result<TenantImportReport, TenantImportError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(TenantImportError::Error(AuditError::Storage(format!(
                "{} is not a regular file",
                path.display()
            ))))
        }
        Err(e) => {
            return Err(TenantImportError::Error(AuditError::Storage(format!(
                "cannot read {}: {}",
                path.display(),
                e.kind()
            ))))
        }
    }
    if let Some(super::filesystem::Filesystem::Network(kind)) = on {
        return Err(TenantImportError::refused(
            codes::NETWORK_FILESYSTEM,
            format!(
                "the target {} is on a network filesystem ({kind}), where file locks cannot \
                 show that no server has it open: copy it to a local disk with every server \
                 stopped, import into the copy, and serve the copy",
                path.display()
            ),
        ));
    }
    let _fence = match super::WriterFence::acquire(path) {
        Ok(f) => f,
        Err(AuditError::Fenced { .. }) => {
            return Err(TenantImportError::refused(
                codes::IN_USE,
                "a server runs on the target file (its writer fence is held): stop every \
                 server first",
            ))
        }
        Err(e) => return Err(TenantImportError::Error(e)),
    };
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(err)?;
    conn.busy_timeout(super::connection::BUSY_TIMEOUT)
        .map_err(err)?;
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(err)?;
    let gate = super::connection::WriteGate::for_file(Some(path));
    let _turn = gate.hold();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(err)?;
    if let Some(report) = check_target(&tx, &prepared)? {
        return Ok(report);
    }
    let triggers = triggers(&tx).map_err(TenantImportError::Error)?;
    write(&tx, &prepared, &triggers).map_err(TenantImportError::Failed)?;
    if prepared.dry_run {
        tx.rollback()
            .map_err(|e| TenantImportError::Failed(e.into()))?;
        return Ok(TenantImportReport::DryRun(
            Box::new(prepared.marker.clone()),
            prepared.rows(),
        ));
    }
    // A commit that fails on a disk error may still be found in the file at the next open.
    tx.commit()
        .map_err(|e| TenantImportError::NotConfirmed(AuditError::from(e).to_string()))?;
    Ok(TenantImportReport::Imported(
        Box::new(prepared.marker.clone()),
        prepared.rows(),
    ))
}

/// The checks of the target, in the write transaction: `Some` for the same source imported
/// already.
fn check_target(
    tx: &Connection,
    p: &Prepared,
) -> Result<Option<TenantImportReport>, TenantImportError> {
    let version: u32 = tx
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(err)?;
    if version != super::SCHEMA_VERSION {
        return Err(TenantImportError::refused(
            codes::SCHEMA_NOT_CURRENT,
            format!(
                "the target is at schema version {version}, this build's is {}: start this \
                 build's server on it once and stop it, then import",
                super::SCHEMA_VERSION
            ),
        ));
    }
    super::migrations::check_reader_version(tx, p.reader)
        .map_err(|e| TenantImportError::refused(codes::SCHEMA_NOT_CURRENT, e.to_string()))?;
    for key in [
        super::SINGLE_WRITER_MARKER_KEY,
        super::SINGLE_WRITER_ACK_KEY,
    ] {
        if meta(tx, key)?.is_some() {
            return Err(TenantImportError::refused(
                codes::LATCHED,
                "the target's single-writer latch closed: acknowledge it and start one server \
                 to record it, then stop it and import",
            ));
        }
    }
    let facts = super::enable::facts_of(tx).map_err(TenantImportError::Error)?;
    match crate::enable::judge(&facts) {
        Ok(crate::enable::TenancyState::Enabled(done)) => {
            p.refuse_other_servers(done.platform_kid())?;
        }
        Ok(state) => {
            return Err(TenantImportError::refused(
                codes::TARGET_NOT_ENABLED,
                format!(
                    "the target is {}, not enabled for tenancy: run `attenuo store \
                     enable-tenancy` and start a server with tenancy on once",
                    state.as_str()
                ),
            ))
        }
        Err(e) => {
            return Err(TenantImportError::refused(
                codes::TARGET_NOT_ENABLED,
                format!("the target's tenancy state does not read: {e}"),
            ))
        }
    }
    let t = p.tenant.as_str();
    if let Some(text) = meta(tx, &marker_key(&p.tenant))? {
        return p.already(&text).map(Some);
    }
    let state: Option<String> = tx
        .query_row(
            "SELECT state FROM tenant_names WHERE tenant = ?1 COLLATE BINARY",
            [t],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    if state.as_deref() == Some("retired") {
        return Err(TenantImportError::refused(
            codes::TENANT_NAME_RETIRED,
            format!("the name {t} is retired: a retired name is not given to an import"),
        ));
    }
    // Every table of the file with a `tenant` column, read from the file itself, so that a
    // table a later schema adds is never missed.
    let mut stmt = tx
        .prepare(
            "SELECT m.name FROM sqlite_schema m, pragma_table_info(m.name) p \
             WHERE m.type = 'table' AND p.name = 'tenant' ORDER BY m.name COLLATE BINARY",
        )
        .map_err(err)?;
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .and_then(Iterator::collect)
        .map_err(err)?;
    drop(stmt);
    for table in &tables {
        let used: bool = tx
            .query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE tenant = ?1 COLLATE BINARY)"
                ),
                [t],
                |r| r.get(0),
            )
            .map_err(err)?;
        if used {
            return Err(TenantImportError::refused(
                codes::TENANT_EXISTS,
                format!("the target holds rows of tenant {t} in table {table}"),
            ));
        }
    }
    let mut stmt = tx
        .prepare(
            "SELECT kid FROM checkpoints UNION SELECT kid FROM audit_anchors \
             UNION SELECT kid FROM tenant_checkpoints UNION SELECT kid FROM tenant_audit_anchors",
        )
        .map_err(err)?;
    let signed: BTreeSet<String> = stmt
        .query_map([], |r| r.get(0))
        .and_then(Iterator::collect)
        .map_err(err)?;
    drop(stmt);
    p.refuse_shared(&signed, &facts.import_markers)?;
    let mut found = Vec::new();
    for (i, (c, ids)) in copied().iter().zip(&p.unique).enumerate() {
        let Some(column) = c.unique else { continue };
        if ids.is_empty() {
            continue;
        }
        let json = serde_json::to_string(ids)
            .map_err(|e| TenantImportError::Error(AuditError::Storage(e.to_string())))?;
        let mut stmt = tx
            .prepare(&format!(
                "SELECT DISTINCT {column} FROM {} WHERE tenant IS NOT NULL AND {column} \
                 COLLATE BINARY IN (SELECT value FROM json_each(?1)) ORDER BY {column} LIMIT 10",
                c.target
            ))
            .map_err(err)?;
        let hits: Vec<String> = stmt
            .query_map([json], |r| r.get(0))
            .and_then(Iterator::collect)
            .map_err(err)?;
        found.push((i, hits));
    }
    Prepared::refuse_collisions(&found)?;
    Ok(None)
}

fn meta(tx: &Connection, key: &str) -> Result<Option<String>, TenantImportError> {
    tx.query_row(
        "SELECT value FROM audit_meta WHERE key = ?1 COLLATE BINARY",
        [key],
        |r| r.get(0),
    )
    .optional()
    .map_err(err)
}

/// The triggers of the file, by name and text: the import turns none off, and checks that the
/// set is the same after the copy.
fn triggers(tx: &Connection) -> Result<Vec<(String, String)>, AuditError> {
    let mut stmt = tx.prepare(
        "SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' ORDER BY name COLLATE BINARY",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The copy, the read back, and the marker, in `tx`.
fn write(
    tx: &Connection,
    p: &Prepared,
    triggers_before: &[(String, String)],
) -> Result<(), AuditError> {
    super::tenant_chain::import_in(tx, &p.chain, &p.import)?;
    let t = p.tenant.as_str();
    for c in copied() {
        let columns: Vec<&str> = c.columns().collect();
        let marks: Vec<String> = (1..=columns.len() + 1).map(|i| format!("?{i}")).collect();
        let insert = format!(
            "INSERT INTO {} ({}, tenant) VALUES ({})",
            c.target,
            columns.join(", "),
            marks.join(", ")
        );
        let mut stmt = tx.prepare(&insert)?;
        let mut fault = None;
        p.source
            .rows_where(c.spec, c.filter, &[], |values| {
                let mut row: Vec<rusqlite::types::Value> =
                    c.project(values).iter().map(sql_value).collect();
                row.push(rusqlite::types::Value::Text(t.to_owned()));
                if let Err(e) = stmt.execute(rusqlite::params_from_iter(row)) {
                    fault = Some(e);
                    return Err(crate::store_copy::ImportError::Failed(AuditError::Storage(
                        format!("table {}", c.target),
                    )));
                }
                Ok(())
            })
            .map_err(|e| match fault.take() {
                Some(f) => AuditError::Storage(format!("table {}: {f}", c.target)),
                None => AuditError::Storage(e.to_string()),
            })?;
    }
    p.check_digests(&read_back(tx, t)?)?;
    p.check_verify(&verify_back(tx, p)?)?;
    if triggers(tx)? != triggers_before {
        return Err(AuditError::Storage(
            "the target's triggers changed during the import".into(),
        ));
    }
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, ?2)",
        params![marker_key(&p.tenant), p.marker.to_text()],
    )?;
    let stored: Option<String> = tx
        .query_row(
            "SELECT value FROM audit_meta WHERE key = ?1 COLLATE BINARY",
            [marker_key(&p.tenant)],
            |r| r.get(0),
        )
        .optional()?;
    if stored.as_deref() != Some(p.marker.to_text().as_str()) {
        return Err(AuditError::Storage(
            "the import marker read back is not the one written".into(),
        ));
    }
    p.source
        .finish()
        .map_err(|e| AuditError::Storage(e.to_string()))?;
    Ok(())
}

/// The digest of each copied table read back from the target, rows of `tenant` only, in the
/// source's order.
fn read_back(tx: &Connection, tenant: &str) -> Result<Vec<TableDigest>, AuditError> {
    let mut out = Vec::new();
    for c in copied() {
        let columns: Vec<&str> = c.columns().collect();
        let types: Vec<crate::store_copy::Ty> = c
            .spec
            .columns
            .iter()
            .filter(|(n, _)| columns.contains(n))
            .map(|(_, ty)| *ty)
            .collect();
        let mut stmt = tx.prepare(&format!(
            "SELECT {} FROM {} WHERE tenant = ?1 COLLATE BINARY ORDER BY {}",
            columns.join(", "),
            c.target,
            c.order()
        ))?;
        let mut rows = stmt.query([tenant])?;
        let mut d = Digester::new(c.target);
        while let Some(row) = rows.next()? {
            let mut values = Vec::with_capacity(columns.len());
            for (i, (column, ty)) in columns.iter().zip(&types).enumerate() {
                let v =
                    crate::sqlite::import_source::value_of(row, i, *ty, c.target, column, &|| {
                        String::new()
                    })
                    .map_err(|e| AuditError::Storage(e.to_string()))?;
                values.push(v);
            }
            d.row(&values);
        }
        out.push(d.finish());
    }
    Ok(out)
}

/// The signed verify of the tenant's chain read back from the target, under the source's
/// keys, in the chain's form.
fn verify_back(tx: &Connection, p: &Prepared) -> Result<SignedVerifyReport, AuditError> {
    let t = p.tenant.as_str();
    let mut stmt = tx.prepare(&format!(
        "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 COLLATE BINARY ORDER BY seq"
    ))?;
    let entries: Vec<Result<crate::log::AuditEntry, AuditError>> = stmt
        .query_map([t], |r| Ok(entry_from_row(r)))?
        .collect::<Result<_, _>>()?;
    let mut stmt = tx.prepare(
        "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
         WHERE tenant = ?1 COLLATE BINARY ORDER BY seq",
    )?;
    let checkpoints: Vec<Checkpoint> = stmt
        .query_map([t], |r| {
            Ok(Checkpoint {
                seq: super::retention::u64_of(r.get(0)?),
                head_hash: r.get(1)?,
                at: r.get(2)?,
                kid: r.get(3)?,
                signature: r.get(4)?,
                tenant: None,
            })
        })?
        .collect::<Result<_, _>>()?;
    let mut stmt = tx.prepare(&format!(
        "SELECT {} FROM tenant_audit_anchors WHERE tenant = ?1 COLLATE BINARY \
         ORDER BY through_seq",
        super::retention::ANCHOR_COLUMNS
    ))?;
    let anchors: Vec<crate::prune::StoredAnchor> = stmt
        .query_map([t], super::retention::anchor_from_row)?
        .collect::<Result<_, _>>()?;
    if anchors.is_empty() {
        verify_with_checkpoints_in(&p.chain, entries, &checkpoints, &p.keys, Start::Genesis)
    } else {
        crate::chain_engine::verify_pruned_in(
            &p.chain,
            |after| {
                entries
                    .iter()
                    .filter(move |e| match (e, after) {
                        (Ok(e), Some(a)) => e.seq > a,
                        _ => true,
                    })
                    .map(|e| match e {
                        Ok(e) => Ok(e.clone()),
                        Err(e) => Err(AuditError::Storage(e.to_string())),
                    })
            },
            &checkpoints,
            &anchors,
            &p.keys,
        )
    }
}

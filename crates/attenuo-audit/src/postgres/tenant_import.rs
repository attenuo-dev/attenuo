//! `attenuo tenant import` into a Postgres schema ([`crate::tenant_import`]), enabled for
//! tenancy, every node stopped, logged in as the schema's owner (the imported section of a
//! chain, and the import marker, are the owner's to write).
//!
//! One `REPEATABLE READ` transaction in the platform scope (it reads every tenant's rows for
//! its checks, and writes the new tenant's under that tenant's setting): the migration's
//! advisory lock tried for the transaction (`in_use` when held), the leader lease's row
//! locked (`in_use` while a node's lease runs, while another session holds the row past the
//! timeout of the wait, or when a node changed the row meanwhile), the checks of the target,
//! the copy at the leader epoch the database holds, then, read back in the same transaction,
//! the digests, the chain's signed verify and the triggers; the marker; and the commit. A dry
//! run rolls back there. A `COMMIT` that fails, or comes with the warning of a commit that was not
//! replicated, is not confirmed (exit code 4): run the import again, the marker answers.

use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use tokio_postgres::types::ToSql;

use super::pool::Deadline;
use super::{get, lock_id, Connector, PostgresConfig, Scope, Tx};
use crate::checkpoint::{verify_with_checkpoints_in, SignedVerifyReport, Start};
use crate::error::AuditError;
use crate::store_copy::digest::{Digester, TableDigest, Value};
use crate::store_copy::Ty;
use crate::tenant_import::command::{
    codes, copied, Prepared, TenantImportError, TenantImportReport,
};
use crate::tenant_import::marker_key;

/// `sql` as a statement that lives as long as the process: each distinct text once.
fn static_sql(sql: String) -> &'static str {
    static SEEN: OnceLock<Mutex<BTreeSet<&'static str>>> = OnceLock::new();
    let mut seen = SEEN
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(s) = seen.get(sql.as_str()) {
        return s;
    }
    let s: &'static str = Box::leak(sql.into_boxed_str());
    seen.insert(s);
    s
}

fn failed(e: AuditError) -> TenantImportError {
    TenantImportError::Error(e)
}

/// Import `prepared` into the schema of `config` (module docs).
///
/// # Errors
///
/// As [`crate::tenant_import::tenant_import`].
pub(crate) fn tenant_import_into(
    config: &PostgresConfig,
    prepared: Prepared,
) -> Result<TenantImportReport, TenantImportError> {
    let mut conn = Connector::new(config)
        .and_then(|c| c.connect())
        .map_err(failed)?;
    let budget = config.io_timeout.max(std::time::Duration::from_secs(300));
    let mut tx = Tx {
        conn: &mut conn,
        deadline: Deadline::after(budget),
        schema: &config.schema,
        open: false,
        epoch: None,
    };
    let begin = format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ;{}",
        Scope::Platform.settings_sql().map_err(failed)?
    );
    tx.batch(&begin).map_err(failed)?;
    tx.open = true;
    let out = (|| -> Result<Option<TenantImportReport>, TenantImportError> {
        if let Some(report) = check_target(&mut tx, &prepared)? {
            return Ok(Some(report));
        }
        write(&mut tx, &prepared, budget).map_err(TenantImportError::Failed)?;
        Ok(None)
    })();
    match out {
        Ok(None) if !prepared.dry_run => {
            let before = tx.conn.warnings();
            let committed = tx.batch("COMMIT");
            tx.open = false;
            if let Err(e) = committed {
                tx.conn.poison();
                return Err(TenantImportError::NotConfirmed(e.to_string()));
            }
            if tx.conn.warnings() > before {
                tx.conn.poison();
                return Err(TenantImportError::NotConfirmed(
                    "the commit came with a warning that it may not be on the standby".into(),
                ));
            }
            Ok(TenantImportReport::Imported(Box::new(prepared.marker)))
        }
        Ok(found) => {
            if tx.batch("ROLLBACK").is_err() {
                tx.conn.poison();
            }
            tx.open = false;
            Ok(found.unwrap_or(TenantImportReport::DryRun(Box::new(prepared.marker))))
        }
        Err(e) => {
            if tx.batch("ROLLBACK").is_err() {
                tx.conn.poison();
            }
            tx.open = false;
            Err(e)
        }
    }
}

/// The checks of the target, in the transaction: `Some` for the same source imported already.
fn check_target(
    tx: &mut Tx<'_>,
    p: &Prepared,
) -> Result<Option<TenantImportReport>, TenantImportError> {
    let migrate = lock_id(tx.schema, "migrate", &[]);
    let locked: bool = get(
        &tx.query_one("SELECT pg_try_advisory_xact_lock($1)", &[&migrate])
            .map_err(failed)?,
        0,
    )
    .map_err(failed)?;
    if !locked {
        return Err(in_use());
    }
    match super::migrations::current(tx).map_err(failed)? {
        Some((v, _)) if v == super::POSTGRES_SCHEMA_VERSION => {}
        _ => {
            return Err(TenantImportError::refused(
                codes::SCHEMA_NOT_CURRENT,
                format!(
                    "the schema is not at this build's version {}: migrate it with this \
                     build's `attenuo store migrate`",
                    super::POSTGRES_SCHEMA_VERSION
                ),
            ))
        }
    }
    super::migrations::audit_ready(tx, super::POSTGRES_SCHEMA_VERSION).map_err(failed)?;
    let meta = super::log::format_meta(tx).map_err(failed)?;
    super::log::format_verdict(&meta, p.reader)
        .map_err(|e| TenantImportError::refused(codes::SCHEMA_NOT_CURRENT, e.to_string()))?;
    let owner = tx
        .query_one(
            "SELECT pg_catalog.pg_has_role(current_user, \
             (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = to_regclass('audit')), \
             'MEMBER')",
            &[],
        )
        .map_err(failed)?;
    if !get::<bool>(&owner, 0).map_err(failed)? {
        return Err(TenantImportError::refused(
            "not_owner",
            "the login is not a member of the role that owns the schema's tables: import with \
             the migration login (`attenuo_migrate`), never with the runtime login",
        ));
    }
    // A node whose lease runs leads: refused. The row stays locked to the end, so no node
    // takes the lease meanwhile.
    let leading: bool = get(
        &tx.query_one(
            "SELECT lease_until > now() FROM cluster_lease WHERE id = 1 FOR UPDATE",
            &[],
        )
        .map_err(|e| {
            if super::retryable(&e) {
                // A node changed the lease while this waited: it is taking over.
                in_use()
            } else if super::waited_out(&e) {
                TenantImportError::refused(codes::IN_USE, super::enable::STILL_HELD)
            } else {
                failed(e)
            }
        })?,
        0,
    )
    .map_err(failed)?;
    if leading {
        return Err(in_use());
    }
    let facts = super::enable::facts_in(tx, &super::trust::Trust::default()).map_err(failed)?;
    match crate::enable::judge(&facts) {
        Ok(crate::enable::TenancyState::Enabled(_)) => {}
        Ok(state) => {
            return Err(TenantImportError::refused(
                codes::TARGET_NOT_ENABLED,
                format!(
                    "the target is {}, not enabled for tenancy: run `attenuo store \
                     enable-tenancy` and start a node with tenancy on once",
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
    let key = marker_key(&p.tenant);
    if let Some(text) = facts
        .import_markers
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.clone())
    {
        return p.already(&text).map(Some);
    }
    let state: Option<String> = tx
        .query_opt("SELECT state FROM tenant_names WHERE tenant = $1", &[&t])
        .map_err(failed)?
        .map(|r| get(&r, 0))
        .transpose()
        .map_err(failed)?;
    if state.as_deref() == Some("retired") {
        return Err(TenantImportError::refused(
            codes::TENANT_NAME_RETIRED,
            format!("the name {t} is retired: a retired name is not given to an import"),
        ));
    }
    // Every table of the schema with a `tenant` column, read from the catalog, so that a
    // table a later schema adds (and `used_credentials`, which has no policy) is never missed.
    let tables: Vec<String> = tx
        .query(
            "SELECT c.relname::text FROM pg_catalog.pg_attribute a \
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
             WHERE c.relnamespace = to_regnamespace(current_schema()) AND c.relkind = 'r' \
             AND a.attname = 'tenant' AND NOT a.attisdropped ORDER BY 1",
            &[],
        )
        .map_err(failed)?
        .iter()
        .map(|r| get(r, 0))
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    for table in &tables {
        let sql = static_sql(format!(
            "SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE tenant = $1)"
        ));
        let used: bool = get(&tx.query_one(sql, &[&t]).map_err(failed)?, 0).map_err(failed)?;
        if used {
            return Err(TenantImportError::refused(
                codes::TENANT_EXISTS,
                format!("the target holds rows of tenant {t} in table {table}"),
            ));
        }
    }
    let signed = super::trust::every_signing_kid(tx).map_err(failed)?;
    p.refuse_shared(&signed, &facts.import_markers)?;
    let mut found = Vec::new();
    for (i, (c, ids)) in copied().iter().zip(&p.unique).enumerate() {
        let Some(column) = c.unique else { continue };
        if ids.is_empty() {
            continue;
        }
        let sql = static_sql(format!(
            "SELECT DISTINCT {column} COLLATE \"C\" FROM {} WHERE tenant IS NOT NULL \
             AND {column} = ANY($1::text[]) ORDER BY 1 LIMIT 10",
            c.target
        ));
        let hits: Vec<String> = tx
            .query(sql, &[ids])
            .map_err(failed)?
            .iter()
            .map(|r| get(r, 0))
            .collect::<Result<_, _>>()
            .map_err(failed)?;
        found.push((i, hits));
    }
    Prepared::refuse_collisions(&found)?;
    Ok(None)
}

fn in_use() -> TenantImportError {
    TenantImportError::refused(
        codes::IN_USE,
        "a node holds the leader lease, or another session holds the migration's lock: stop \
         every node first",
    )
}

/// One value as a Postgres parameter of the column type `ty`.
fn param(v: &Value, ty: Ty) -> Box<dyn ToSql + Sync> {
    match (ty, v) {
        (Ty::Bool, Value::Int(n)) => Box::new(Some(*n != 0)),
        (Ty::Bool, _) => Box::new(None::<bool>),
        (Ty::Int | Ty::OptInt, Value::Int(n)) => Box::new(Some(*n)),
        (Ty::Int | Ty::OptInt, _) => Box::new(None::<i64>),
        (Ty::Blob | Ty::OptBlob, Value::Blob(b)) => Box::new(Some(b.clone())),
        (Ty::Blob | Ty::OptBlob, _) => Box::new(None::<Vec<u8>>),
        (Ty::Text | Ty::OptText, Value::Text(s)) => Box::new(Some(s.clone())),
        (Ty::Text | Ty::OptText, _) => Box::new(None::<String>),
    }
}

/// The types of the copied columns of `c`.
fn types(c: &crate::tenant_import::command::Copied) -> Vec<Ty> {
    let columns: Vec<&str> = c.columns().collect();
    c.spec
        .columns
        .iter()
        .filter(|(n, _)| columns.contains(n))
        .map(|(_, ty)| *ty)
        .collect()
}

/// The copy, the read back and the marker, in `tx`.
fn write(tx: &mut Tx<'_>, p: &Prepared, budget: std::time::Duration) -> Result<(), AuditError> {
    let t = p.tenant.as_str();
    // The rows go in at the leader epoch the database holds; no node leads (the lease row is
    // locked and not running).
    let epoch: i64 = get(
        &tx.query_one("SELECT epoch FROM cluster_epoch WHERE id = 1", &[])?,
        0,
    )?;
    tx.epoch = Some(epoch);
    tx.query("SELECT set_config('attenuo.tenant', $1, true)", &[&t])?;
    super::tenant_chain::import_in(tx, &p.chain, &p.import)?;
    for c in copied() {
        let columns: Vec<&str> = c.columns().collect();
        let quoted: Vec<String> = columns.iter().map(|n| format!("\"{n}\"")).collect();
        let marks: Vec<String> = (1..=columns.len() + 1).map(|i| format!("${i}")).collect();
        let insert = static_sql(format!(
            "INSERT INTO {} ({}, tenant) VALUES ({})",
            c.target,
            quoted.join(", "),
            marks.join(", ")
        ));
        let tys = types(c);
        let mut fault = None;
        p.source
            .rows_where(c.spec, c.filter, &[], |values| {
                let mut row: Vec<Box<dyn ToSql + Sync>> = c
                    .project(values)
                    .iter()
                    .zip(&tys)
                    .map(|(v, ty)| param(v, *ty))
                    .collect();
                row.push(Box::new(t.to_owned()));
                let refs: Vec<&(dyn ToSql + Sync)> = row.iter().map(|b| &**b).collect();
                tx.deadline = Deadline::after(budget);
                if let Err(e) = tx.execute(insert, &refs) {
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
    p.check_verify(&verify_back(tx, p, budget)?)?;
    super::migrations::audit_ready(tx, super::POSTGRES_SCHEMA_VERSION)?;
    let key = marker_key(&p.tenant);
    let text = p.marker.to_text();
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES ($1, $2)",
        &[&key, &text],
    )?;
    let stored: Option<String> = tx
        .query_opt("SELECT value FROM audit_meta WHERE key = $1", &[&key])?
        .map(|r| get(&r, 0))
        .transpose()?;
    if stored.as_deref() != Some(text.as_str()) {
        return Err(AuditError::Storage(
            "the import marker read back is not the one written".into(),
        ));
    }
    p.source
        .finish()
        .map_err(|e| AuditError::Storage(e.to_string()))?;
    Ok(())
}

/// The digest of each copied table read back, rows of `tenant` only, in the source's order.
fn read_back(tx: &mut Tx<'_>, tenant: &str) -> Result<Vec<TableDigest>, AuditError> {
    let mut out = Vec::new();
    for c in copied() {
        let columns: Vec<String> = c.columns().map(|n| format!("\"{n}\"")).collect();
        let order = match c.target {
            "approvals" => "position".to_owned(),
            "notice_outbox" => "id".to_owned(),
            "tenant_export_cursors" => "name COLLATE \"C\"".to_owned(),
            _ => c.spec.pg_order.to_owned(),
        };
        let sql = static_sql(format!(
            "SELECT {} FROM {} WHERE tenant = $1 ORDER BY {order}",
            columns.join(", "),
            c.target
        ));
        let tys = types(c);
        let mut d = Digester::new(c.target);
        for row in tx.query(sql, &[&tenant])? {
            let values = tys
                .iter()
                .enumerate()
                .map(|(i, ty)| {
                    Ok(match ty {
                        Ty::Text => Value::Text(get(&row, i)?),
                        Ty::OptText => {
                            get::<Option<String>>(&row, i)?.map_or(Value::Null, Value::Text)
                        }
                        Ty::Int => Value::Int(get(&row, i)?),
                        Ty::OptInt => get::<Option<i64>>(&row, i)?.map_or(Value::Null, Value::Int),
                        Ty::Blob => Value::Blob(get(&row, i)?),
                        Ty::OptBlob => {
                            get::<Option<Vec<u8>>>(&row, i)?.map_or(Value::Null, Value::Blob)
                        }
                        Ty::Bool => Value::Int(i64::from(get::<bool>(&row, i)?)),
                    })
                })
                .collect::<Result<Vec<_>, AuditError>>()?;
            d.row(&values);
        }
        out.push(d.finish());
    }
    Ok(out)
}

/// The signed verify of the tenant's chain read back, under the source's keys, in the chain's
/// form.
fn verify_back(
    tx: &mut Tx<'_>,
    p: &Prepared,
    budget: std::time::Duration,
) -> Result<SignedVerifyReport, AuditError> {
    let (checkpoints, anchors) = super::trust::tenant_rows_for_verify(tx, &p.chain)?;
    let checkpoints: Vec<_> = checkpoints.into_iter().map(|u| u.for_verify()).collect();
    let anchors: Vec<_> = anchors.into_iter().map(|u| u.for_verify()).collect();
    let tenant = p.tenant.as_str().to_owned();
    let cell = std::cell::RefCell::new(tx);
    let entries =
        |after: u64| super::import::pg_entries_in(&cell, Some(tenant.as_str()), after, budget);
    if anchors.is_empty() {
        verify_with_checkpoints_in(&p.chain, entries(0), &checkpoints, &p.keys, Start::Genesis)
    } else {
        crate::chain_engine::verify_pruned_in(
            &p.chain,
            |after| entries(after.unwrap_or(0)),
            &checkpoints,
            &anchors,
            &p.keys,
        )
    }
}

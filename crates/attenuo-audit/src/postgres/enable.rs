//! Tenancy on Postgres ([`crate::enable`]): the facts read in one snapshot in the platform
//! scope, the marker's write, and `attenuo store enable-tenancy` on a schema
//! ([`enable_tenancy`]).
//!
//! **Who writes the marker.** `audit_meta_guard` lets only a member of the schema owner's role
//! insert the `tenancy` marker or raise `min_reader_version`, and nobody change either after.
//! The command logs in as the owner; the server's runtime role is refused by the guard, so
//! [`AuditTenancy::enable_mark`] on a server's store fails there with nothing written.
//!
//! **Row-level security.** `chain_meta` and `tenant_audit` are under forced row-level
//! security, the owner included, so every transaction here first sets the platform scope
//! (`SET LOCAL attenuo.scope = 'platform'`): without it a read of them sees no row, and a
//! store with tenant chains would read as one without.
//!
//! **The command** runs its checks and its write in one transaction (`READ ONLY` for a dry
//! run), with the migration's advisory lock taken without waiting (`in_use` when another
//! session holds it), so no `attenuo store migrate` or second command runs meanwhile. A real
//! run also locks the leader lease's row (`in_use` when a node's lease is live), so a node
//! that takes the lease meanwhile waits for the commit and then reads the raised
//! `min_reader_version`, which a build that reads record format 1 only refuses. It locks
//! `cluster_in_force` against inserts before its snapshot, so the newest record of the digests in
//! force it names in the marker stays the newest until its commit. A `COMMIT` that fails, or
//! comes with the warning of a commit that was not replicated, is not confirmed (exit code 4):
//! the command run again reads the marker.

use tokio_postgres::Row;

use super::chain_key_reads::KeyReads;
use super::log::entry_of;
use super::migrations::POSTGRES_SCHEMA_VERSION;
use super::pool::Deadline;
use super::tenant_chain::{Ceilings, KeyChange};
use super::{get, lock_id, pooler_sign, Connector, PostgresConfig, Scope, Tx};
use crate::enable::{
    already, AuditTenancy, EnableCommand, EnableCommandError, EnableReport, InForceMark,
    TenancyFacts, TenancyMarker, REFUSED_CHAIN_BROKEN, REFUSED_IMPORT_PENDING, REFUSED_IN_USE,
    REFUSED_NOT_OWNER, REFUSED_PRUNE_UNFINISHED, REFUSED_SCHEMA_NOT_CURRENT, REFUSED_SESSION_MOVED,
    REFUSED_TENANT_ROWS,
};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::PostgresAudit;

/// The columns of an entry, in the order [`entry_of`] reads them, on `audit` and on
/// `tenant_audit` alike.
macro_rules! columns {
    () => {
        "seq, prev_hash, entry_hash, decision, reason, originating_subject, agents, \
         chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
         policy_ids, record_json, kind, chain_id"
    };
}

/// The facts of [`crate::enable`], read in `tx` (begun in the platform scope). The default
/// chain's anchor is the newest one `trust` lets a read start after
/// ([`super::trust::trusted_anchor`]): one the prune role marked done, or one still deleting
/// whose signature verifies. The runtime role may insert an anchor row, and may move the head
/// past a seq no row holds, which leaves a gap in `audit` with no prune; neither is taken for
/// a prune of the default chain's record.
pub(super) fn facts_in(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
) -> Result<TenancyFacts, AuditError> {
    let marker: Option<String> = tx
        .query_opt("SELECT value FROM audit_meta WHERE key = 'tenancy'", &[])?
        .map(|r| get(&r, 0))
        .transpose()?;
    let tenant_chains: bool = get(
        &tx.query_one("SELECT EXISTS (SELECT 1 FROM chain_meta LIMIT 1)", &[])?,
        0,
    )?;
    let platform_rows: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = 'platform')",
            &[],
        )?,
        0,
    )?;
    let platform_anchor = seq_of(get(
        &tx.query_one(
            "SELECT max(through_seq) FROM tenant_audit_anchors WHERE tenant = 'platform'",
            &[],
        )?,
        0,
    )?);
    // Only a marked store's checks ask for these two (`TenancyFacts`): the anchors' read fails
    // when too many do not verify, and a store never enabled for tenancy must still open.
    let (default_anchor, platform_first) = if marker.is_some() {
        let anchor = super::trust::trusted_anchor(tx, trust)?.map(|a| a.anchor.through_seq);
        let first = tx
            .query_opt(
                concat!(
                    "SELECT ",
                    columns!(),
                    " FROM tenant_audit WHERE tenant = 'platform' AND seq = 1"
                ),
                &[],
            )?
            .map(|r| entry_of(&r))
            .transpose()?;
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
        Some((p, d)) => {
            let p_rows = tx.query(
                concat!(
                    "SELECT ",
                    columns!(),
                    " FROM tenant_audit WHERE tenant = 'platform' AND record_id = $1 \
                     ORDER BY seq"
                ),
                &[&p],
            )?;
            let d_rows = tx.query(
                concat!(
                    "SELECT ",
                    columns!(),
                    " FROM audit WHERE record_id = $1 ORDER BY seq"
                ),
                &[&d],
            )?;
            (first_with_id(&p_rows, &p)?, first_with_id(&d_rows, &d)?)
        }
    };
    let head_seq = platform_record
        .as_ref()
        .and_then(|e| e.record.tenancy.as_ref())
        .and_then(|t| t.default_head_seq)
        .and_then(|s| i64::try_from(s).ok());
    let default_at_head = match head_seq {
        Some(seq) => tx
            .query_opt("SELECT entry_hash FROM audit WHERE seq = $1", &[&seq])?
            .map(|r| get::<String>(&r, 0))
            .transpose()?,
        None => None,
    };
    let default_pruned_after_head = match head_seq.and_then(|s| s.checked_add(1)) {
        Some(next) => get(
            &tx.query_one(
                "SELECT NOT EXISTS (SELECT 1 FROM audit WHERE seq = $1) \
                 AND EXISTS (SELECT 1 FROM audit WHERE seq > $1)",
                &[&next],
            )?,
            0,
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
        import_markers: import_markers_in(tx)?,
        imported_chains: imported_chains_in(tx)?,
    })
}

/// The chains of the imported form and where each one's own section starts, in name order.
fn imported_chains_in(tx: &mut Tx<'_>) -> Result<Vec<(String, u64)>, AuditError> {
    tx.query(
        "SELECT tenant, v2_from_seq FROM chain_meta WHERE genesis_version = 1 \
         ORDER BY tenant COLLATE \"C\"",
        &[],
    )?
    .iter()
    .map(|r| Ok((get(r, 0)?, u64::try_from(get::<i64>(r, 1)?).unwrap_or(0))))
    .collect()
}

/// The import markers (`tenant_import:<tenant>`), key and value, in key order.
pub(super) fn import_markers_in(tx: &mut Tx<'_>) -> Result<Vec<(String, String)>, AuditError> {
    tx.query(
        "SELECT key, value FROM audit_meta WHERE left(key, 14) = 'tenant_import:' \
         ORDER BY key COLLATE \"C\"",
        &[],
    )?
    .iter()
    .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
    .collect()
}

/// The first of `rows` whose decoded record has the id `id`.
fn first_with_id(rows: &[Row], id: &str) -> Result<Option<AuditEntry>, AuditError> {
    for r in rows {
        let e = entry_of(r)?;
        if e.record.id.to_string() == id {
            return Ok(Some(e));
        }
    }
    Ok(None)
}

fn seq_of(v: Option<i64>) -> Option<u64> {
    v.and_then(|s| u64::try_from(s).ok())
}

/// Write the marker and raise `min_reader_version` to 2, in `tx`: refused, with nothing
/// written, when a marker or a tenant chain is there. The guard refuses both writes to a role
/// that is not a member of the schema's owner.
/// The marker's `reader_before` is set from the schema's `min_reader_version` here, and its
/// `default_head` from the default chain's head.
fn mark_in(tx: &mut Tx<'_>, marker: &mut TenancyMarker) -> Result<(), AuditError> {
    let marked: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM audit_meta WHERE key = 'tenancy')",
            &[],
        )?,
        0,
    )?;
    if marked {
        return Err(AuditError::Tenancy {
            code: "tenancy_marked",
            detail: "the store already holds a tenancy marker".into(),
        });
    }
    let chains: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM chain_meta) OR EXISTS (SELECT 1 FROM tenant_audit)",
            &[],
        )?,
        0,
    )?;
    if chains {
        return Err(AuditError::Tenancy {
            code: REFUSED_TENANT_ROWS,
            detail: "the store holds a tenant chain".into(),
        });
    }
    marker.reader_before = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
            &[],
        )?
        .map(|r| get::<String>(&r, 0))
        .transpose()?
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            AuditError::Storage(
                "audit_meta min_reader_version is missing or unreadable: the schema was \
                 changed outside attenuo"
                    .into(),
            )
        })?;
    // The head as the store's reads take it (`audit_head`), which the server's first record
    // names: a row above it, which no commit leaves, never raises the mark past that record.
    let head: i64 = tx
        .query_opt("SELECT seq FROM audit_head WHERE id = 1", &[])?
        .map(|r| get(&r, 0))
        .transpose()?
        .unwrap_or(0);
    marker.default_head = u64::try_from(head).unwrap_or(0);
    // The newest record of the digests in force: the last one an `[issuer]` signature may
    // vouch for once the store is enabled. The command's run holds `cluster_in_force` in
    // `SHARE` mode from before its snapshot to its commit ([`enable_tenancy`]), so no row is
    // added between this read and the marker's commit; a node that was writing one when the
    // command began is waited for and its row is seen. A row added after the commit (a node
    // that missed the end of its lease) is not the marked one and is refused once the store
    // is enabled: that fails closed.
    marker.pre_enable_in_force = tx
        .query_opt(
            "SELECT epoch, seq FROM cluster_in_force ORDER BY epoch DESC, seq DESC LIMIT 1",
            &[],
        )?
        .map(|r| -> Result<InForceMark, AuditError> {
            let (epoch, seq): (i64, i64) = (get(&r, 0)?, get(&r, 1)?);
            Ok(InForceMark {
                epoch: u64::try_from(epoch)
                    .map_err(|_| AuditError::Storage("cluster_in_force epoch < 0".into()))?,
                seq: u64::try_from(seq)
                    .map_err(|_| AuditError::Storage("cluster_in_force seq < 0".into()))?,
            })
        })
        .transpose()?;
    let text = marker.to_text();
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('tenancy', $1)",
        &[&text],
    )?;
    let version = attenuo_core::RECORD_FORMAT_TENANCY.to_string();
    let raised = tx.execute(
        "UPDATE audit_meta SET value = $1 WHERE key = 'min_reader_version'",
        &[&version],
    )?;
    if raised != 1 {
        return Err(AuditError::Storage(
            "audit_meta min_reader_version is missing: the schema was changed outside attenuo"
                .into(),
        ));
    }
    Ok(())
}

impl PostgresAudit {
    /// What `read` finds of the anchors of `tenant`'s chain under `trust`, in one snapshot. The
    /// store adds the keys under a ceiling stored for the chain (`with_stored_ceilings`). This
    /// only asks: nothing is put in force, so no key is reported as no longer trusted.
    fn anchors_under<R>(
        &self,
        tenant: &attenuo_core::TenantId,
        trust: &crate::CheckpointTrust,
        read: impl Fn(
            &mut Tx<'_>,
            &super::trust::Trust,
            &crate::chain::ChainRef,
        ) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let change = KeyChange::of(self);
        let imported = self.imported_kids(tenant, &KeyReads::default())?;
        let plan = trust.clone().for_chain(tenant);
        let (plan, _) =
            self.with_stored_ceilings(&change, tenant, plan, &imported, Ceilings::Asked)?;
        let trust = super::trust::Trust::default();
        trust.apply(plan, None);
        crate::chain_share::key_step(|| {
            self.inner.store.tenant_snapshot(tenant, |tx| {
                let chain = super::tenant_chain::stored_in(tx, tenant)?;
                read(tx, &trust, &chain)
            })
        })
    }
}

impl AuditTenancy for PostgresAudit {
    fn tenancy_facts(&self) -> Result<TenancyFacts, AuditError> {
        let trust = std::sync::Arc::clone(&self.inner.trust);
        self.inner
            .store
            .platform_snapshot(|tx| facts_in(tx, &trust))
    }

    /// Of the keys this handle read at open: a node whose keys an import replaced since does
    /// not lead ([`crate::ClusterStore::check_versions`]). There is none when the keys are
    /// stored sealed.
    fn tenant_file_key(&self) -> Result<crate::TenantFileKey, AuditError> {
        self.inner
            .store
            .tenant_file_key
            .clone()
            .ok_or_else(|| AuditError::Storage("value_key is not 32 bytes in clear hex".into()))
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
        let (t, twin) = (tenant.as_str(), twin.to_string());
        let mut rows = self.inner.store.platform_snapshot(|tx| {
            let first_own = tx
                .query_opt(
                    concat!(
                        "SELECT ",
                        columns!(),
                        " FROM tenant_audit WHERE tenant = $1 AND seq >= $2 AND seq <= \
                         (SELECT seq FROM tenant_audit_heads WHERE tenant = $1) \
                         ORDER BY seq LIMIT 1"
                    ),
                    &[&t, &from],
                )?
                .map(|r| entry_of(&r))
                .transpose()?;
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    columns!(),
                    " FROM tenant_audit WHERE tenant = 'platform' AND record_id = $1 \
                     ORDER BY seq"
                ),
                &[&twin],
            )?;
            Ok(crate::ImportRows {
                first_own,
                twin: first_with_id(&rows, &twin)?,
                pruned_through: None,
                unverified_anchor: None,
            })
        })?;
        let gone = rows.first_own.as_ref().is_some_and(|e| e.seq > section);
        if let Some(trust) = trust {
            (rows.pruned_through, rows.unverified_anchor) =
                self.anchors_under(tenant, trust, |tx, trust, chain| {
                    let signed = if gone {
                        super::trust::tenant_newest_signed(tx, trust, chain)?
                    } else {
                        None
                    };
                    Ok((
                        signed.map(|a| a.anchor.through_seq),
                        super::trust::tenant_newest_unsigned(tx, trust, chain)?,
                    ))
                })?;
        }
        Ok(rows)
    }

    fn pruned_through_under(
        &self,
        tenant: &attenuo_core::TenantId,
        trust: &crate::CheckpointTrust,
    ) -> Result<Option<u64>, AuditError> {
        crate::chains::tenant_chain(tenant)?;
        self.anchors_under(tenant, trust, |tx, trust, chain| {
            Ok(super::trust::tenant_newest_signed(tx, trust, chain)?.map(|a| a.anchor.through_seq))
        })
    }

    fn enable_mark(&self, marker: &TenancyMarker) -> Result<TenancyMarker, AuditError> {
        self.inner.store.platform_write_with(|tx| {
            let mut stored = marker.clone();
            mark_in(tx, &mut stored)?;
            Ok(super::End::Commit(stored))
        })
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

    /// Refused: serving a retired name again is the schema owner's step on Postgres
    /// (`tenant_names_guard` refuses the runtime role any move from `retired`).
    fn tenant_name_reuse(
        &self,
        tenant: &attenuo_core::TenantId,
        _record_id: &str,
        _now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        crate::names::check_name(tenant)?;
        Err(AuditError::ChainNotServed(format!(
            "on Postgres serving the retired name {tenant} again is a step of the schema's \
             owner, not of the server"
        )))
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

/// `attenuo store enable-tenancy` on the Postgres schema of `config`, logged in as the
/// schema's owner, with every node stopped. See the module's text for what it holds and
/// writes. A store already pending or enabled is reported as it is.
///
/// # Errors
///
/// [`EnableCommandError::Refused`], with nothing written: `schema_not_current`, `not_owner`
/// (the login does not have the rights of the role that owns the tables), `in_use` (a node's
/// lease is in the future by the database's clock, or another session holds the migration's
/// lock, or still holds the cluster's digests in force or its lease row when the wait for them
/// times out), `session_moved`, `import_pending`, `tenant_rows`, `prune_unfinished`,
/// `chain_broken`, and the refusals of [`judge`](crate::enable::judge), and
/// `operator_invalid`;
/// [`EnableCommandError::NotConfirmed`] when the commit's outcome is not known;
/// [`EnableCommandError::Failed`] for a config this crate refuses, a connection that fails,
/// and any other error of the database.
pub fn enable_tenancy(
    config: &PostgresConfig,
    ask: &EnableCommand,
) -> Result<EnableReport, EnableCommandError> {
    crate::enable::check_operator(&ask.operator)?;
    enable_with(config, ask, None)
}

/// [`enable_tenancy`] with `between` run on the command's connection after the checks made
/// before the transaction and before the transaction begins: what a pooler that changes or
/// resets the server session leaves the command with.
///
/// # Errors
///
/// As [`enable_tenancy`].
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn enable_tenancy_between_for_tests(
    config: &PostgresConfig,
    ask: &EnableCommand,
    between: &str,
) -> Result<EnableReport, EnableCommandError> {
    enable_with(config, ask, Some(between))
}

fn enable_with(
    config: &PostgresConfig,
    ask: &EnableCommand,
    between: Option<&str>,
) -> Result<EnableReport, EnableCommandError> {
    // A pooler in transaction mode can also answer that a statement the connection prepared is
    // not there. An error of the commit is never mapped: it is `NotConfirmed`.
    enable_on_one_session(config, ask, between).map_err(or_moved)
}

/// `e`, or `session_moved` when it is a pooler's sign, whichever statement it came from.
fn or_moved(e: EnableCommandError) -> EnableCommandError {
    match e {
        EnableCommandError::Failed(e) if pooler_sign(&e) => session_moved(),
        e => e,
    }
}

/// [`enable_with`], with a pooler's own errors left as the database's.
fn enable_on_one_session(
    config: &PostgresConfig,
    ask: &EnableCommand,
    between: Option<&str>,
) -> Result<EnableReport, EnableCommandError> {
    let mut marker = TenancyMarker::new(&ask.operator, ask.at)?;
    let budget = config.io_timeout.max(std::time::Duration::from_secs(60));
    let how = OneSession {
        budget,
        read_only: ask.dry_run,
        // A real run locks `cluster_in_force` against inserts (an insert's `ROW EXCLUSIVE`
        // conflicts with `SHARE`) before any statement takes the transaction's snapshot: `SET
        // LOCAL` and `LOCK TABLE` take none, so the snapshot is taken after the lock is
        // granted and sees every row committed before it. The newest row the mark names is
        // then the newest there is until the commit (a dry run writes nothing and takes no
        // lock, which a read-only transaction may not).
        lock: if ask.dry_run {
            ""
        } else {
            "LOCK TABLE cluster_in_force IN SHARE MODE"
        },
        between,
    };
    on_one_session(config, &how, |tx| {
        let out = (|| -> Result<Option<EnableReport>, EnableCommandError> {
            checks(tx, !ask.dry_run)?;
            if let Some(report) = checks_report(tx, budget)? {
                return Ok(Some(report));
            }
            if ask.dry_run {
                return Ok(Some(EnableReport::DryRun));
            }
            mark_in(tx, &mut marker)?;
            Ok(None)
        })();
        finish(tx, out, &marker)
    })
}

/// How [`on_one_session`] runs an offline command.
pub(super) struct OneSession<'a> {
    /// How long one statement, and the transaction between two, may take.
    pub(super) budget: std::time::Duration,
    /// The transaction writes nothing.
    pub(super) read_only: bool,
    /// The statement that takes the transaction's table lock, before its snapshot; empty for
    /// none. A wait for the lock that times out is `in_use`.
    pub(super) lock: &'a str,
    /// Run after the checks made before the transaction ([`enable_tenancy_between_for_tests`]).
    pub(super) between: Option<&'a str>,
}

/// Run `body` in the one transaction of an offline command (`store enable-tenancy`, `tenant
/// import`), on a session that holds the migration's lock and is the schema owner's. `body`
/// ends the transaction; one it left open is rolled back.
///
/// # Errors
///
/// `in_use` when another session holds the migration's lock, or still holds the table lock when
/// the wait for it times out, `not_owner`, `schema_not_current`,
/// `session_moved`, an error of the database, and what `body` answers.
pub(super) fn on_one_session<T, E: From<EnableCommandError> + From<AuditError>>(
    config: &PostgresConfig,
    how: &OneSession<'_>,
    body: impl FnOnce(&mut Tx<'_>) -> Result<T, E>,
) -> Result<T, E> {
    let mut conn = Connector::new(config)?.connect()?;
    let budget = how.budget;
    let mode = if how.read_only {
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"
    } else {
        "BEGIN ISOLATION LEVEL REPEATABLE READ;"
    };
    let mut tx = Tx {
        conn: &mut conn,
        deadline: Deadline::after(budget),
        schema: &config.schema,
        open: false,
        epoch: None,
    };
    // The migration's lock, held by this session before the transaction begins: the
    // transaction's snapshot is taken after it, so a migration (or another offline command)
    // that held it is wholly seen.
    // A pooler in transaction mode may run the transaction on another server session, which
    // the lock does not cover: the transaction asks whether its own session holds it.
    let migrate = lock_id(&config.schema, "migrate", &[]);
    lock_offline(&mut tx, migrate)?;
    let result = (|| -> Result<T, E> {
        check_login(&mut tx)?;
        if let Some(sql) = how.between {
            tx.batch(sql)?;
        }
        // The search path is set again for this transaction, so on another server session the
        // lock names the same table and the check of the session below is what refuses.
        begin_offline(&mut tx, mode, budget)?;
        // A failure of any of these leaves the transaction to be rolled back below.
        let out = (|| -> Result<T, E> {
            if !how.lock.is_empty() {
                // A statement of its own, so that its timeout is the wait for this lock.
                tx.batch(how.lock).map_err(still_held)?;
            }
            if !get::<bool>(&tx.query_one(HOLDS_LOCK, &[&migrate])?, 0)? {
                return Err(session_moved().into());
            }
            body(&mut tx)
        })();
        if tx.open {
            end(&mut tx);
        }
        out
    })();
    unlock_offline(&mut tx, migrate);
    result
}

/// Take the migration's lock for the session of `tx`, without waiting.
pub(super) fn lock_offline(tx: &mut Tx<'_>, migrate: i64) -> Result<(), EnableCommandError> {
    let locked: bool = get(
        &tx.query_one("SELECT pg_try_advisory_lock($1)", &[&migrate])?,
        0,
    )?;
    if locked {
        Ok(())
    } else {
        Err(locked_out())
    }
}

/// Give back the session's lock; a connection that cannot answer, or answers that it did not
/// hold the lock, is closed. On a direct connection, or through a pooler in session mode, that
/// frees it. Through a pooler in transaction mode the lock stays with the server session
/// that took it, which closing the client connection does not end; the check in each
/// transaction refuses before anything is written there, and the lock is then the pooler's to
/// free.
pub(super) fn unlock_offline(tx: &mut Tx<'_>, migrate: i64) {
    let unlocked = !tx.open
        && tx
            .query_one("SELECT pg_advisory_unlock($1)", &[&migrate])
            .and_then(|r| get::<bool>(&r, 0))
            .unwrap_or(false);
    if !unlocked {
        tx.conn.poison();
    }
}

/// Begin a transaction of an offline command with `mode`, in the platform scope, on the search
/// path of its schema. The caller asks first
/// whether the session holds the migration's lock ([`HOLDS_LOCK`]).
///
/// As every transaction of the store: the commit waits for the standby, and the warning that it
/// did not comes through, whatever the login's own defaults are.
///
/// The server's limits for a call of a running store are too short for a page of the walk and
/// for the commit: a statement has the budget the client gives it, and the transaction as long
/// as the walk takes.
pub(super) fn begin_offline(
    tx: &mut Tx<'_>,
    mode: &str,
    budget: std::time::Duration,
) -> Result<(), AuditError> {
    let millis = budget.as_millis().min(i32::MAX as u128);
    let whole = if tx.conn.server_version >= 170_000 {
        " SET LOCAL transaction_timeout = 0;"
    } else {
        ""
    };
    let begin = format!(
        "{mode} SET LOCAL search_path TO {}; SET LOCAL client_min_messages = warning; \
         SET LOCAL synchronous_commit = on; SET LOCAL statement_timeout = {millis}; \
         SET LOCAL idle_in_transaction_session_timeout = {millis};{whole}{}",
        tx.schema,
        Scope::Platform.settings_sql()?
    );
    tx.batch(&begin)?;
    tx.open = true;
    Ok(())
}

/// Commit a transaction of an offline command. A `COMMIT` that fails, or comes with a warning,
/// is not confirmed.
pub(super) fn commit_offline(tx: &mut Tx<'_>) -> Result<(), EnableCommandError> {
    let before = tx.conn.warnings();
    let committed = tx.batch("COMMIT");
    tx.open = false;
    if let Err(e) = committed {
        tx.conn.poison();
        return Err(EnableCommandError::NotConfirmed(e.to_string()));
    }
    if tx.conn.warnings() > before {
        tx.conn.poison();
        return Err(EnableCommandError::NotConfirmed(
            "the commit came with a warning that it may not be on the standby".into(),
        ));
    }
    Ok(())
}

/// The command's transaction ended: committed for `Ok(None)`, rolled back otherwise.
fn finish(
    tx: &mut Tx<'_>,
    out: Result<Option<EnableReport>, EnableCommandError>,
    marker: &TenancyMarker,
) -> Result<EnableReport, EnableCommandError> {
    match out {
        Ok(None) => {
            commit_offline(tx)?;
            Ok(EnableReport::Marked(marker.clone()))
        }
        Ok(Some(report)) => {
            end(tx);
            Ok(report)
        }
        Err(e) => {
            end(tx);
            Err(e)
        }
    }
}

/// The refusal of a connection whose statements reach more than one server session.
pub(super) fn session_moved() -> EnableCommandError {
    EnableCommandError::refused(
        REFUSED_SESSION_MOVED,
        "the command's statements ran on more than one server session, and the migration's lock \
         covers only the one that took it (a pooler in transaction mode?): connect directly, or \
         through a pooler in session mode. If the next run answers `in_use` with every node \
         stopped, the pooler still keeps the session that holds the lock: make it close its \
         server connections (for PgBouncer, `RECONNECT`)",
    )
}

/// The refusal while a node leads.
pub(super) fn in_use() -> EnableCommandError {
    EnableCommandError::refused(
        REFUSED_IN_USE,
        "a node holds the leader lease, or held it moments ago: stop every node first",
    )
}

/// The refusal while another session holds the migration's lock.
fn locked_out() -> EnableCommandError {
    EnableCommandError::refused(
        REFUSED_IN_USE,
        "another session holds the migration's lock: `attenuo store migrate` or another \
         offline store command runs on this schema, or a pooler in transaction mode kept the \
         lock of an earlier run of this one (make the pooler close its server connections, for \
         PgBouncer with `RECONNECT`, and connect directly)",
    )
}

/// What an operator reads when the wait for the lock on the cluster's digests in force or on its
/// lease ended with the lock still held ([`super::waited_out`]).
const STILL_HELD: &str =
    "another session still holds the cluster's digests or its lease: stop every node first, then \
     run the command again; nothing was changed";

/// `e`, the failure of a statement that waits for one lock: `in_use` when the wait timed out.
fn still_held(e: AuditError) -> EnableCommandError {
    if super::waited_out(&e) {
        EnableCommandError::refused(REFUSED_IN_USE, STILL_HELD)
    } else {
        e.into()
    }
}

/// The advisory lock id the migration and this command hold, for a test that holds it.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn migrate_lock_id_for_tests(schema: &str) -> i64 {
    lock_id(schema, "migrate", &[])
}

/// Roll the command's transaction back.
pub(super) fn end(tx: &mut Tx<'_>) {
    if tx.batch("ROLLBACK").is_err() {
        tx.conn.poison();
    }
    tx.open = false;
}

/// Whether the server session of the statement holds the advisory lock `$1`: `pg_locks` has the
/// high and the low half of its number apart.
pub(super) const HOLDS_LOCK: &str = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l \
     WHERE l.locktype = 'advisory' AND l.granted AND l.pid = pg_backend_pid() \
     AND l.database = (SELECT d.oid FROM pg_catalog.pg_database d \
     WHERE d.datname = current_database()) AND l.objsubid = 1 \
     AND ((l.classid::bigint << 32) | l.objid::bigint) = $1)";

/// Whether the login may act as the owner of the audit tables and has the owner's rights
/// without a `SET ROLE` (`NULL` when it finds no `audit` table), its name, whether the table
/// the command locks is there, the search path of the server session that answers, and whether
/// the login may use the schema `$1` (`NULL` when there is none).
const LOGIN_CHECK: &str = "SELECT (SELECT pg_catalog.pg_has_role(c.relowner, 'MEMBER') \
     AND pg_catalog.pg_has_role(c.relowner, 'USAGE') FROM pg_catalog.pg_class c \
     WHERE c.oid = to_regclass('audit')), current_user::text, \
     to_regclass('cluster_in_force') IS NOT NULL, current_setting('search_path'), \
     (SELECT pg_catalog.has_schema_privilege(n.oid, 'USAGE') FROM pg_catalog.pg_namespace n \
     WHERE n.nspname = $1)";

/// Whether a session's search path is `schema` alone. The server puts a name that is one of its
/// keywords (`values`) in double quotes; a schema's name holds none of its own.
fn path_is(path: &str, schema: &str) -> bool {
    path.strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(path)
        == schema
}

/// Refuse a schema without the tables the command locks and a login that may not act as their
/// owner, before the command's transaction begins: a dry run would pass where a real run is
/// refused by the database, and a real run's first statement, the lock on `cluster_in_force`,
/// would fail in the database's words for either. An answer from a server session
/// without the search path this connection set when it was made (a pooler in transaction mode)
/// would be about the tables of another schema: it is `session_moved`.
pub(super) fn check_login(tx: &mut Tx<'_>) -> Result<(), EnableCommandError> {
    let schema = tx.schema;
    let row = tx.query_one(LOGIN_CHECK, &[&schema])?;
    let (owner, login): (Option<bool>, String) = (get(&row, 0)?, get(&row, 1)?);
    let (locks, path): (bool, String) = (get(&row, 2)?, get(&row, 3)?);
    if !path_is(&path, schema) {
        return Err(session_moved());
    }
    let usable: Option<bool> = get(&row, 4)?;
    match owner {
        Some(true) if locks => Ok(()),
        // A login that may not use the schema finds no table in it.
        _ if owner == Some(false) || usable == Some(false) => Err(EnableCommandError::refused(
            REFUSED_NOT_OWNER,
            format!(
                "the login {login:?} does not have the rights of the role that owns the schema's \
                 tables (it is no member of it, or does not inherit its rights): use the migration \
                 login (`attenuo_migrate`), as for `attenuo store migrate`, never the runtime \
                 login"
            ),
        )),
        _ => Err(not_current(super::migrations::current(tx)?.map(|(v, _)| v))),
    }
}

/// The refusal of a schema that is not at this build's version.
pub(super) fn not_current(found: Option<u32>) -> EnableCommandError {
    EnableCommandError::refused(
        REFUSED_SCHEMA_NOT_CURRENT,
        format!(
            "the schema is at version {}, this build's is {POSTGRES_SCHEMA_VERSION}: run \
             `attenuo store migrate` first",
            found.map_or_else(|| "none".to_owned(), |v| v.to_string())
        ),
    )
}

/// Refuse while a node leads (`in_use`). With `lock`, the lease's row stays locked to the end of
/// the transaction, so no node takes the lease meanwhile. A row that another session still holds
/// when the wait for it times out, or changed since this transaction began, is `in_use` too.
pub(super) fn no_node_leads(tx: &mut Tx<'_>, lock: bool) -> Result<(), EnableCommandError> {
    let lease = if lock {
        "SELECT lease_until > now() FROM cluster_lease WHERE id = 1 FOR UPDATE"
    } else {
        "SELECT lease_until > now() FROM cluster_lease WHERE id = 1"
    };
    let row = match tx.query_one(lease, &[]) {
        Ok(row) => row,
        // A node that changed the lease since this transaction began is taking over.
        Err(e) if super::retryable(&e) => return Err(in_use()),
        Err(e) if lock || super::lock_not_granted(&e) => return Err(still_held(e)),
        // A dry run's plain read waits for no row, only for a lock on the whole table. The
        // lock's own timeout above ends that wait: `lock_timeout` is the config's (5 s by
        // default), while a statement here has the command's budget (60 s, or `io_timeout` when
        // that is longer). With a `lock_timeout` as long as the budget the client's own deadline,
        // begun earlier, ends it. That, and a statement that is cancelled, do not say what the
        // statement waited for: they stay errors.
        Err(e) => return Err(e.into()),
    };
    if get::<bool>(&row, 0)? {
        return Err(in_use());
    }
    Ok(())
}

/// The schema, the lease and the import: refused unless current, unheld and finished. With
/// `lock`, the lease's row stays locked to the end of the transaction, so a node's takeover
/// waits for the marker's commit and then reads the raised `min_reader_version`.
fn checks(tx: &mut Tx<'_>, lock: bool) -> Result<(), EnableCommandError> {
    let Some((found, _)) = super::migrations::current(tx)? else {
        return Err(not_current(None));
    };
    no_node_leads(tx, lock)?;
    if found != POSTGRES_SCHEMA_VERSION {
        return Err(not_current(Some(found)));
    }
    let import: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'import_from_sqlite'",
            &[],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    if super::log::import_verdict(import.as_deref()).is_err() {
        return Err(EnableCommandError::refused(
            REFUSED_IMPORT_PENDING,
            "an `attenuo store import` into this schema did not finish",
        ));
    }
    let reader: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
            &[],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    crate::log::check_reader_version(reader.as_deref(), attenuo_core::RECORD_FORMAT_TENANCY)
        .map_err(|e| EnableCommandError::refused(REFUSED_SCHEMA_NOT_CURRENT, e.to_string()))
}

/// The marker and the chains: `Some` for a store already pending or enabled; refused for a
/// tenant chain without a marker and for a default chain that does not verify.
fn checks_report(
    tx: &mut Tx<'_>,
    budget: std::time::Duration,
) -> Result<Option<EnableReport>, EnableCommandError> {
    // The command holds no key: only an anchor the prune role marked done counts.
    let facts = facts_in(tx, &super::trust::Trust::default())?;
    if let Some(report) = already(&facts)? {
        return Ok(Some(report));
    }
    let rows: bool = get(
        &tx.query_one("SELECT EXISTS (SELECT 1 FROM tenant_audit)", &[])?,
        0,
    )?;
    if facts.tenant_chains || rows {
        return Err(EnableCommandError::refused(
            REFUSED_TENANT_ROWS,
            "the store holds a tenant chain but no tenancy marker",
        ));
    }
    default_chain_verifies(tx, budget)?;
    Ok(None)
}

/// Refuse a default chain that does not verify by hash from the anchor the store's facts stand
/// on ([`facts_in`]), or from its genesis, to the head the store keeps. The command holds no
/// key, so that is the newest anchor the prune role marked done; a newer one still deleting is
/// passed over, since the runtime role may insert such a row. The rows below it are then still
/// there and are walked, or a prune has begun to delete them: that is `prune_unfinished`, not a
/// broken chain. No keys: the signed verify is the server's.
pub(super) fn default_chain_verifies(
    tx: &mut Tx<'_>,
    budget: std::time::Duration,
) -> Result<(), EnableCommandError> {
    const PAGE: i64 = 1000;
    let first = match super::trust::trusted_anchor(tx, &super::trust::Trust::default())? {
        None => (1u64, crate::log::GENESIS_HASH.to_string()),
        Some(a) => (
            a.anchor.through_seq.saturating_add(1),
            a.anchor.through_hash,
        ),
    };
    let mut next = i64::try_from(first.0).unwrap_or(i64::MAX);
    // A prune deletes the lowest rows first, up to its anchor: the rows it took are missing
    // from the start of what is walked here.
    let unfinished: Option<i64> = get(
        &tx.query_one(
            "SELECT (SELECT min(a.through_seq) FROM audit_anchors a WHERE a.state = 'deleting' \
             AND x.low > $1 AND a.through_seq >= x.low - 1) \
             FROM (SELECT min(seq) AS low FROM audit WHERE seq >= $1) x",
            &[&next],
        )?,
        0,
    )?;
    if let Some(through) = unfinished {
        return Err(EnableCommandError::refused(
            REFUSED_PRUNE_UNFINISHED,
            format!(
                "a prune of the audit log through seq {through} began to delete rows and did \
                 not finish: start the server, without tenancy, until it has finished the \
                 prune, stop it, and run this again. A prune the server does not finish is \
                 named in its log; `attenuo audit verify` then says what is missing"
            ),
        ));
    }
    let mut entries: Vec<Result<AuditEntry, AuditError>> = Vec::new();
    // Paged into memory one page at a time, then walked: the walk needs an iterator, and a
    // page holds at most `PAGE` rows.
    let mut report = None;
    let mut expected = Some(first);
    let mut after_sealed = crate::sealed_log::AfterSealed::default();
    loop {
        // Each page has the budget of a whole run, so a long log takes the time it needs while a
        // database that stops answering still ends the command.
        tx.deadline = Deadline::after(budget);
        let rows = tx.query(
            concat!(
                "SELECT ",
                columns!(),
                " FROM audit WHERE seq >= $1 ORDER BY seq LIMIT $2"
            ),
            &[&next, &PAGE],
        )?;
        if rows.is_empty() {
            break;
        }
        entries.clear();
        for r in &rows {
            entries.push(entry_of(r));
        }
        let last = entries
            .last()
            .and_then(|e| e.as_ref().ok())
            .map(|e| (e.seq, e.entry_hash.clone()));
        let page = crate::log::walk_page(
            &crate::chain::ChainRef::default_chain(),
            entries.drain(..),
            expected.take(),
            &mut after_sealed,
            |_| {},
        )?;
        if !page.ok {
            report = Some(page);
            break;
        }
        match last {
            Some((seq, hash)) => {
                next = i64::try_from(seq).unwrap_or(i64::MAX).saturating_add(1);
                expected = Some((seq.saturating_add(1), hash));
            }
            None => break,
        }
    }
    tx.deadline = Deadline::after(budget);
    if report.is_none() {
        // The last row walked is the head: rows gone from the end link to nothing that is left.
        let row = tx.query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?;
        let (seq, hash): (i64, String) = (get(&row, 0)?, get(&row, 1)?);
        if expected != Some((super::log::seq_of(seq)?.saturating_add(1), hash)) {
            return Err(EnableCommandError::refused(
                REFUSED_CHAIN_BROKEN,
                format!(
                    "the audit log does not end at its head, seq {seq}: run `attenuo audit \
                     verify` first"
                ),
            ));
        }
    }
    match report {
        None => Ok(()),
        Some(r) => Err(EnableCommandError::refused(
            REFUSED_CHAIN_BROKEN,
            format!(
                "the audit log does not verify (first bad seq {}): run `attenuo audit verify` \
                 first",
                r.first_bad_seq
                    .map_or_else(|| "unknown".to_owned(), |s| s.to_string())
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::pool::{db_error, ServerError};
    use super::{or_moved, path_is, still_held};

    /// Of a statement that waits for one lock, a wait that timed out is `in_use`, a pooler's sign
    /// is `session_moved`, and any other error stays the database's.
    #[test]
    fn an_error_of_a_wait_for_a_lock_keeps_its_cause() {
        for (sqlstate, code) in [
            ("55P03", Some("in_use")),
            ("57014", Some("in_use")),
            ("26000", Some("session_moved")),
            ("42P05", Some("session_moved")),
            ("42P01", None),
        ] {
            let e = or_moved(still_held(db_error(ServerError::for_tests(
                "ERROR", sqlstate, "m",
            ))));
            let found = match &e {
                super::EnableCommandError::Refused { code, .. } => Some(*code),
                _ => None,
            };
            assert_eq!(found, code, "{sqlstate}: {e}");
        }
    }

    #[test]
    fn a_search_path_is_the_schema_alone() {
        for path in ["values", "\"values\""] {
            assert!(path_is(path, "values"), "{path}");
        }
        for path in ["\"$user\", public", "", "\"\"", "values, public", "values2"] {
            assert!(!path_is(path, "values"), "{path}");
        }
    }
}

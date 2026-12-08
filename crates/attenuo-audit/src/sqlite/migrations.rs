//! Versioned schema migrations for the database file of the audit log and the lease store.
//!
//! **The version.** A file's schema version is SQLite's `PRAGMA user_version`. [`MIGRATIONS`] is
//! the one ordered list of changes: migration `N` takes a file from version `N - 1` to `N`, and
//! [`SCHEMA_VERSION`] is the last one. Every store open ([`SqliteAudit`](super::SqliteAudit) and
//! [`SqliteLeaseStore`](super::SqliteLeaseStore), file or memory) calls [`migrate`] on its
//! writer connection before it does anything else with the file. Each migration runs in its own
//! `BEGIN IMMEDIATE` transaction that also sets `user_version` to its number, so a file is always
//! at one version: a migration that fails leaves the file at the version before it.
//!
//! **One file, one migration.** The list covers every table either store keeps, because the
//! server keeps both in one file: whichever store opens a file first migrates it, and the second
//! finds it current and only reads `user_version`. A store on a file of its own migrates that
//! file the same way (so such a file also carries the other store's tables, empty).
//!
//! **Newer files.** A file whose version is above [`SCHEMA_VERSION`] was written by a newer
//! binary; [`AuditError::SchemaTooNew`] refuses it before anything is read or written. There is
//! no downgrade.
//!
//! **Adoption.** Files written before this list existed have `user_version` 0 and tables that
//! the stores created ad hoc (`CREATE TABLE IF NOT EXISTS` at every open, `ALTER TABLE` for the
//! two `approvals` columns that came later). [`adopt_pre_versioning`] brings such a file to
//! version 1 in one transaction: it refuses the audit tables this version cannot read, then
//! creates whatever of version 1 is missing and adds the missing columns. Rows are never
//! rewritten, so the hash chain and its checkpoints are what they were.
//!
//! **Adding migration N + 1.** Append one [`Migration`] with the next number and a one-line
//! description, raise [`SCHEMA_VERSION`] (a compile-time check keeps the two in step), write it
//! as plain DDL that assumes version N exactly (no `IF NOT EXISTS`, no probing for columns), and
//! test it on a file at version N with rows in every table it touches. Never edit or reorder a
//! migration that has been merged: a file that ran it will not run it again.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::connection::{file_of, WriteGate};
use super::console::CONSOLE_SCHEMA;
use super::export_cursor::EXPORT_CURSOR_SCHEMA;
use super::outbox::OUTBOX_SCHEMA;
use super::replay::REPLAY_SCHEMA;
use super::schema::{
    create_record_id_index, ANCHOR_SCHEMA, AUDIT_SCHEMA, CHECKPOINT_SCHEMA, LEASE_SCHEMA,
    META_SCHEMA,
};
use super::tenant_chain::{TENANT_CHAIN_SCHEMA, TENANT_PRUNE_SCHEMA};
use super::tenant_export_cursor::TENANT_EXPORT_CURSOR_SCHEMA;
use crate::error::AuditError;
use crate::log::ENTRY_HASH_VERSION;

/// The schema version this build writes and reads: the number of the last migration in the
/// crate's list. A file above it is refused ([`AuditError::SchemaTooNew`]).
pub const SCHEMA_VERSION: u32 = 17;

/// One step of the schema: from version `version - 1` to `version`.
pub(crate) struct Migration {
    /// The version the file is at once this step has run; numbered from 1 without gaps.
    pub(crate) version: u32,
    /// What the step does, one line, for errors and the design page.
    pub(super) description: &'static str,
    /// The step itself, run inside the migration's transaction.
    pub(super) apply: fn(&Connection) -> Result<(), AuditError>,
}

/// Every migration, oldest first. Append only.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        description: "the schema as first versioned: audit log, checkpoints, audit_meta, leases \
                      and their bindings, subjects and sessions, run labels, approvals, run-limit \
                      counters and charges, hop limits, span index, per-user windows, notice \
                      outbox",
        apply: v1_initial_schema,
    },
    Migration {
        version: 2,
        description: "approvals get a `position` that is never reused (INTEGER PRIMARY KEY \
                      AUTOINCREMENT, from each row's rowid); `id` stays unique",
        apply: v2_approval_position,
    },
    Migration {
        version: 3,
        description: "single-use credential markers: `used_credentials` (SHA-256 of the replay \
                      key, expiry) and its expiry index, so a credential redeemed before a \
                      restart stays redeemed",
        apply: v3_used_credentials,
    },
    Migration {
        version: 4,
        description: "lease subjects get the originating user's `issuer` (nullable text), so \
                      the admin lease tree can show the run's user's per-user windows",
        apply: v4_lease_subject_issuer,
    },
    Migration {
        version: 5,
        description: "audit retention: `audit_anchors`, one signed anchor per prune of the log \
                      (the last seq pruned, its hash, the prune record, the archive digest, the \
                      deletion state); empty until the first prune",
        apply: v5_audit_anchors,
    },
    Migration {
        version: 6,
        description: "approvals get `x5t_s256` (nullable text): the certificate thumbprint the \
                      request that asked for an approval showed, so only that certificate can \
                      consume it; existing approvals have none",
        apply: v6_approval_certificate,
    },
    Migration {
        version: 7,
        description: "`lease_resources`: the RFC 8707 resources of each lease whose token is \
                      bound to some (JSON list), so an AuthZEN body chain is held to them \
                      (ADR-0032); empty for every lease issued before",
        apply: v7_lease_resources,
    },
    Migration {
        version: 8,
        description: "`lease_cnf`: the proof-of-possession binding (`cnf` member and \
                      thumbprint, or none) of the token each lease was issued for, so a \
                      PEP's unsigned chain cannot open an unbound twin of a bound hop's \
                      approval (ADR-0033); no row for a lease issued before",
        apply: v8_lease_cnf,
    },
    Migration {
        version: 9,
        description: "`audit_export_cursors`: one row per `[[audit.export]]` sink, how far it \
                      has delivered the log (seq and hash), the batch in flight, the records a \
                      prune dropped before it delivered them, and whether it is configured \
                      (ADR-0036); empty until a sink is configured",
        apply: v9_audit_export_cursors,
    },
    Migration {
        version: 10,
        description: "`run_span_counts`: how many span-index rows each run holds, filled from \
                      `run_spans` and written by each writer of it, so a tool result checks the \
                      run's cap without reading the run's whole index; an update of a \
                      `run_spans` row is refused",
        apply: v10_run_span_counts,
    },
    Migration {
        version: 11,
        description: "a `tenant` column (text, not null, default 'default') on every lease-store \
                      table: leases and their bindings, subjects, resources and cnf, hop limits, \
                      run labels, span index and counts, approvals, run-limit counters and \
                      charges, per-user windows and their charges; `lease_sessions` rebuilt with \
                      `(tenant, session, server)` as its key (ADR-0039); every existing row is the \
                      default tenant's",
        apply: v11_tenant_column,
    },
    Migration {
        version: 12,
        description: "console sign-in (ADR-0039 section 9): `console_logins` (sign-ins in \
                      progress: SHA-256 of the `state` and of the login cookie, the client's \
                      address key, times) and `console_sessions` (SHA-256 of the session id and \
                      of its CSRF token, who signed in, the claims the role mappings read, the \
                      role, times), platform tables with no `tenant` column; both empty",
        apply: v12_console_sessions,
    },
    Migration {
        version: 13,
        description: "no change on SQLite: version 13 is row-level security on the Postgres \
                      tenant tables (ADR-0039 section 7), which SQLite does not have; the step \
                      keeps the two lists at the same versions",
        apply: v13_nothing,
    },
    Migration {
        version: 14,
        description: "one audit chain per tenant (ADR-0039 section 6): `chain_meta` (one row per \
                      tenant chain: genesis version 2 from seq 1, and its genesis hash), \
                      `tenant_audit`, `tenant_checkpoints` and `tenant_audit_anchors` (the \
                      columns of `audit`, `checkpoints` and `audit_anchors`, keyed by the tenant \
                      first), and the guards that keep them append-only and each row linked to \
                      its tenant's chain; all empty, the default chain unchanged",
        apply: v14_tenant_chains,
    },
    Migration {
        version: 15,
        description: "a tenant's chain is pruned behind its own anchor (ADR-0039 section 6): \
                      the guards that refused every delete and every anchor on the tenant \
                      tables become the checks of the default chain's (a row deleted only at \
                      or below its tenant's newest anchor, a checkpoint only below it, an anchor \
                      stored deleting at its tenant's head and changed only in its state and \
                      shipped_at), and an index of `tenant_audit` by tenant, run and seq; no \
                      row is read or written",
        apply: v15_tenant_prune,
    },
    Migration {
        version: 16,
        description: "each tenant's quotas (ADR-0039 section 8): the partial indexes \
                      `leases_tenant_expiry_idx` on `leases (tenant, expires_at)` and \
                      `leases_tenant_offset_idx` on `leases (tenant)` for the expiries not \
                      written in UTC, both of the leases not revoked, and \
                      `approvals_tenant_pending_idx` on `approvals (tenant, expires_at)` and \
                      `approvals_tenant_pending_offset_idx` on `approvals (tenant)` likewise, \
                      both of the pending approvals, which count a tenant's live leases and \
                      pending approvals; and a `tenant` column (text, not null, default \
                      'default') on `used_credentials`, the tenant whose request recorded each \
                      single-use credential marker, with `used_credentials_tenant_idx` on \
                      `(tenant, expires_at)`; every existing marker is the default tenant's; no \
                      row is rewritten",
        apply: v16_tenant_quotas,
    },
    Migration {
        version: 17,
        description: "each tenant's notifiers and export sinks (ADR-0039 sections 6 and 7): a \
                      `tenant` column (text, not null, default 'default') on `notice_outbox`, \
                      the tenant whose notifier stores each notice, every existing notice the \
                      default tenant's; and `tenant_export_cursors`, the cursors of the \
                      `[[audit.export]]` sinks of the tenants' chains, keyed by tenant and \
                      sink name, empty; no row is rewritten",
        apply: v17_tenant_notify,
    },
];

const _: () = assert!(
    MIGRATIONS[MIGRATIONS.len() - 1].version == SCHEMA_VERSION,
    "SCHEMA_VERSION must be the number of the last migration"
);

/// What opening a store found and did to its file's schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaState {
    /// The file's schema version once the store is open: always [`SCHEMA_VERSION`].
    pub version: u32,
    /// The version the file had when this open migrated it: 0 for a new file or one from before
    /// schema versions. `None` when the file was current already (an earlier start, or the
    /// other store on the same file, migrated it).
    pub migrated_from: Option<u32>,
}

/// Bring the file of `conn` to [`SCHEMA_VERSION`], or refuse it.
///
/// A current file costs one read of `user_version` and takes no lock. Otherwise the file's
/// [`WriteGate`] is held for the whole migration, and every step runs in a `BEGIN IMMEDIATE`
/// transaction that reads the version again first, so a store or process that migrated the file
/// meanwhile is noticed and nothing runs twice.
///
/// # Errors
///
/// [`AuditError::SchemaTooNew`] for a file above [`SCHEMA_VERSION`]; [`AuditError::Storage`]
/// for a file this version refuses to adopt (see [`adopt_pre_versioning`]), a step that failed,
/// or a `user_version` that is not one this crate writes; [`AuditError::Database`] when the
/// version cannot be read or a transaction cannot be started or committed.
pub(super) fn migrate(conn: &mut Connection) -> Result<SchemaState, AuditError> {
    run(conn, MIGRATIONS)
}

fn run(conn: &mut Connection, migrations: &[Migration]) -> Result<SchemaState, AuditError> {
    let latest = migrations.last().map_or(0, |m| m.version);
    let found = user_version(conn)?;
    refuse_newer(found, latest)?;
    if found == latest {
        return Ok(SchemaState {
            version: latest,
            migrated_from: None,
        });
    }
    // Writes queue on the gate (see `WriteGate`); taken before the SQLite lock, as everywhere.
    let gate = WriteGate::for_file(file_of(conn).as_deref());
    let _turn = gate.hold();
    let mut migrated_from = None;
    loop {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let at = user_version(&tx)?;
        refuse_newer(at, latest)?;
        if at == latest {
            break;
        }
        migrated_from.get_or_insert(at);
        let next = if at == 0 && has_tables(&tx)? {
            adopt_pre_versioning(&tx)?;
            1
        } else {
            let step = migrations
                .iter()
                .find(|m| m.version == at + 1)
                .ok_or_else(|| {
                    AuditError::Storage(format!("no schema migration from version {at}"))
                })?;
            (step.apply)(&tx).map_err(|e| {
                AuditError::Storage(format!(
                    "schema migration {} ({}) failed; the file stays at version {at}: {e}",
                    step.version, step.description
                ))
            })?;
            step.version
        };
        tx.pragma_update(None, "user_version", next)?;
        tx.commit()?;
    }
    Ok(SchemaState {
        version: latest,
        migrated_from,
    })
}

/// The file's `PRAGMA user_version`.
pub(super) fn user_version(conn: &Connection) -> Result<u32, AuditError> {
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    u32::try_from(v).map_err(|_| {
        AuditError::Storage(format!(
            "the database's user_version is {v}, which is not a schema version attenuo writes"
        ))
    })
}

fn refuse_newer(found: u32, supported: u32) -> Result<(), AuditError> {
    if found > supported {
        return Err(AuditError::SchemaTooNew { found, supported });
    }
    Ok(())
}

/// Whether the file has any table: a file at version 0 with tables was written before schema
/// versions and is adopted, one without is new.
fn has_tables(conn: &Connection) -> Result<bool, AuditError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%')",
        [],
        |r| r.get(0),
    )?)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, AuditError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |r| r.get(0),
    )?)
}

/// Migration 1: every table, index and key of the schema as first versioned. Its statements
/// keep `IF NOT EXISTS` and `INSERT OR IGNORE` because [`adopt_pre_versioning`] runs them too,
/// to fill in what an older file lacks; later migrations do not need that.
fn v1_initial_schema(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(AUDIT_SCHEMA)?;
    conn.execute_batch(CHECKPOINT_SCHEMA)?;
    conn.execute_batch(META_SCHEMA)?;
    create_record_id_index(conn)?;
    conn.execute_batch(LEASE_SCHEMA)?;
    conn.execute_batch(OUTBOX_SCHEMA)?;
    conn.execute(
        "INSERT OR IGNORE INTO audit_meta (key, value) VALUES ('entry_hash', ?1)",
        [ENTRY_HASH_VERSION],
    )?;
    Ok(())
}

/// Migration 2: the `approvals` table rebuilt with `position INTEGER PRIMARY KEY AUTOINCREMENT`.
///
/// The position of an approval is what `GET /admin/approvals` pages by. In version 1 it was the
/// implicit `rowid`, which SQLite gives as one more than the largest rowid in the table: once
/// the newest approvals are deleted (`remove_approval` after a failed audit append, or the
/// run-state prune) the next approval gets a position a client may already hold a cursor
/// above, and `VACUUM` may renumber an implicit rowid. `AUTOINCREMENT` gives each new row a
/// position above every one the table has ever had (kept in `sqlite_sequence`), and an
/// `INTEGER PRIMARY KEY` is the rowid itself, so `VACUUM` keeps it.
///
/// The steps are SQLite's procedure for a table change `ALTER TABLE` cannot make: create the
/// new table, copy every row with its rowid as its position, drop the old table (and with it
/// `approvals_call_idx`), rename the new one, create the index again. Every column keeps its
/// name, type, nullability and place; `position` comes last. `id` was the `TEXT PRIMARY KEY`
/// and is now `NOT NULL UNIQUE`, which SQLite enforces with the same kind of automatic index.
/// No other table refers to `approvals`. A position given before this migration and freed
/// before it ran is not known to it and can be given once more; every one given after it is
/// never given again.
fn v2_approval_position(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "CREATE TABLE approvals_v2 (
             id               TEXT NOT NULL UNIQUE,
             chain_id         TEXT NOT NULL,
             lease            TEXT NOT NULL,
             call_hash        TEXT NOT NULL,
             server           TEXT NOT NULL,
             tool             TEXT NOT NULL,
             arguments        TEXT NOT NULL,
             labels           TEXT NOT NULL,
             decision_id      TEXT NOT NULL,
             chain            TEXT NOT NULL,
             created_at       TEXT NOT NULL,
             expires_at       TEXT NOT NULL,
             state            TEXT NOT NULL,
             approver_subject TEXT NULL,
             approver_method  TEXT NULL,
             decided_at       TEXT NULL,
             consumed_by      TEXT NULL,
             jkt              TEXT NULL,
             untrusted_args   TEXT NULL,
             position         INTEGER PRIMARY KEY AUTOINCREMENT
         );
         INSERT INTO approvals_v2 (position, id, chain_id, lease, call_hash, server, tool,
             arguments, labels, decision_id, chain, created_at, expires_at, state,
             approver_subject, approver_method, decided_at, consumed_by, jkt, untrusted_args)
         SELECT rowid, id, chain_id, lease, call_hash, server, tool, arguments, labels,
             decision_id, chain, created_at, expires_at, state, approver_subject,
             approver_method, decided_at, consumed_by, jkt, untrusted_args
         FROM approvals ORDER BY rowid;
         DROP TABLE approvals;
         ALTER TABLE approvals_v2 RENAME TO approvals;
         CREATE INDEX approvals_call_idx ON approvals(chain_id, call_hash, state);",
    )?;
    Ok(())
}

/// Migration 3: the `used_credentials` table of the credential replay cache
/// ([`crate::replay`]): one row per single-use credential redeemed, keyed by the SHA-256 of
/// its replay key, with the Unix second after which it could not be accepted anyway. It starts
/// empty: a credential redeemed by the build before the upgrade was only in that process's
/// memory, so the upgrade itself is the last restart that forgets one.
fn v3_used_credentials(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(REPLAY_SCHEMA)?;
    Ok(())
}

/// Migration 4: `lease_subjects.issuer`, the originating user's IdP issuer, next to the
/// subject the issuer already recorded for each lease. A per-user window is keyed by issuer and
/// subject together ([`crate::window`]), so the admin lease tree needs both to show the run's
/// user's windows. Nullable text added at the end: a lease registered before this migration
/// keeps its subject and has no issuer, and nothing fills one in later (its windows are not
/// shown rather than guessed from a configured issuer).
fn v4_lease_subject_issuer(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch("ALTER TABLE lease_subjects ADD COLUMN issuer TEXT NULL;")?;
    Ok(())
}

/// Migration 5: the `audit_anchors` table of audit retention (ADR-0015). One row per prune:
/// the signed [`Anchor`](crate::checkpoint::Anchor) that says the log starts after
/// `through_seq`, and `state`, `deleting` until the batched deletes of the rows at or below
/// `through_seq` are done, then `done`; and `shipped_at`, the time `[audit.sink]` delivered the
/// anchor, null until then (the server queues an anchor again while it is null). It starts empty, and no existing row changes: a file
/// that is never pruned keeps its chain and checkpoints exactly as they were.
fn v5_audit_anchors(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(ANCHOR_SCHEMA)?;
    Ok(())
}

/// Migration 6: `approvals.x5t_s256`, the holder binding of an approval asked for with a
/// certificate-bound token (ADR-0027), next to `jkt`. Nullable text: an approval stored before
/// reads as one asked for without a certificate, which is what it was. No row changes.
fn v6_approval_certificate(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch("ALTER TABLE approvals ADD COLUMN x5t_s256 TEXT NULL;")?;
    Ok(())
}

/// Migration 7: `lease_resources`, keyed by lease id like `lease_bindings`. A lease issued
/// before has no row and reads as bound to no resource, which is what every token issued
/// before resource indicators was. No row changes.
fn v7_lease_resources(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "CREATE TABLE lease_resources (
             id        TEXT PRIMARY KEY,
             resources TEXT NOT NULL
         );",
    )?;
    Ok(())
}

/// Migration 8: `lease_cnf`, keyed by lease id like `lease_resources`. A row for every lease
/// issued from now on, a bearer token's too (`member` and `thumbprint` both NULL); a lease
/// issued before has no row, which reads as "binding unknown", never as "bound to nothing"
/// (ADR-0033). No row changes.
fn v8_lease_cnf(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "CREATE TABLE lease_cnf (
             id         TEXT PRIMARY KEY,
             member     TEXT,
             thumbprint TEXT,
             CHECK ((member IS NULL) = (thumbprint IS NULL))
         );",
    )?;
    Ok(())
}

/// Migration 9: `audit_export_cursors` ([`super::export_cursor`]), keyed by sink name. It
/// starts empty: a sink gets its row at the first start that configures it. No row changes.
fn v9_audit_export_cursors(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(EXPORT_CURSOR_SCHEMA)?;
    Ok(())
}

/// Migration 10: `run_span_counts`, one row per run that has span-index rows, with how many
/// ([`super::span_counts`]). `add_spans` read the run's whole index (up to `MAX_SPANS_PER_RUN`
/// rows) on every tool result to learn the run's size, which made one busy run the server's
/// ceiling. The table is filled from the rows the file holds; from then on each writer of
/// `run_spans` writes the count in its own transaction. A trigger refuses an `UPDATE` of an
/// index row (no code updates one; a changed `chain_id` would move a row between counts); it
/// fires on `UPDATE` only, so inserts and deletes cost what they did. No other row changes.
fn v10_run_span_counts(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(SPAN_COUNT_TABLE)?;
    conn.execute_batch(SPAN_COUNT_TRIGGER)?;
    Ok(())
}

/// The lease-store tables migration 11 adds the `tenant` column to with `ALTER TABLE ... ADD
/// COLUMN`, which changes only the table's definition: SQLite reads the column of a row written
/// before as its default, so no row is rewritten and the step takes the same time whatever the
/// tables hold. `lease_sessions` is not here: its key changes, so it is rebuilt.
pub(crate) const TENANT_TABLES: &[&str] = &[
    "leases",
    "lease_bindings",
    "lease_subjects",
    "lease_resources",
    "lease_cnf",
    "hop_limits",
    "run_labels",
    "run_spans",
    "run_span_counts",
    "approvals",
    "budget_counters",
    "budget_charges",
    "user_windows",
    "user_window_charges",
];

/// Migration 11: the tenant of every lease-store row (ADR-0039 section 7, "Columns").
///
/// Each table of [`TENANT_TABLES`] gets `tenant TEXT NOT NULL DEFAULT 'default'`: every
/// existing row is the default tenant's, read as such without being written. Keys stay as
/// they are: the tables keyed by a lease, chain, approval or decision id the server made keep
/// that key (an id is unique in the whole store), and `user_windows` keeps its digest key,
/// which takes the tenant into its input for every tenant but the default
/// ([`crate::window`]). Every statement of the stores filters on the column.
///
/// The span index's `(chain_id, seq)` index is made again with `tenant` as its last column, so
/// that the reads and deletes of one run's results, which now filter on the tenant, stay on
/// the index alone (`run_spans` has no rowid, and its key does not hold the tenant). This
/// builds the index again, which reads the table once; it does not rewrite the table.
///
/// `lease_sessions` is keyed by what the agent's MCP session and the upstream are called, which
/// two tenants may share, so it is rebuilt with `(tenant, session, server)` as its key: SQLite's
/// procedure for a change `ALTER TABLE` cannot make (new table, copy, drop, rename). Each row
/// keeps its `rowid`, where a session prune pass resumes. The table is pruned and small, so the
/// copy is short.
///
/// The audit tables, `used_credentials`, `notice_outbox`, `budget_meta` and the export cursors
/// are not changed (plan PRs 5, 11 and 12).
fn v11_tenant_column(conn: &Connection) -> Result<(), AuditError> {
    for table in TENANT_TABLES {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';"
        ))?;
    }
    conn.execute_batch(
        "CREATE TABLE lease_sessions_v11 (
             session  TEXT NOT NULL,
             server   TEXT NOT NULL,
             chain_id TEXT NOT NULL,
             bound_at TEXT NOT NULL,
             tenant   TEXT NOT NULL DEFAULT 'default',
             PRIMARY KEY (tenant, session, server)
         );
         INSERT INTO lease_sessions_v11 (rowid, session, server, chain_id, bound_at)
             SELECT rowid, session, server, chain_id, bound_at FROM lease_sessions ORDER BY rowid;
         DROP TABLE lease_sessions;
         ALTER TABLE lease_sessions_v11 RENAME TO lease_sessions;
         DROP INDEX run_spans_seq_idx;
         CREATE INDEX run_spans_seq_idx ON run_spans(chain_id, seq, tenant);",
    )?;
    Ok(())
}

/// Migration 12: the console's sign-ins in progress and sessions ([`crate::console`]). New
/// tables only; no existing row changes. They hold no tenant: console operators are platform
/// operators.
fn v12_console_sessions(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(CONSOLE_SCHEMA)?;
    Ok(())
}

/// Version 13 changes nothing on SQLite: it only moves `user_version`, so that a version names
/// the same point in both schemas (Postgres adds row-level security at 13, `postgres/migrations.rs`).
#[allow(clippy::unnecessary_wraps)]
fn v13_nothing(_conn: &Connection) -> Result<(), AuditError> {
    Ok(())
}

/// Migration 14: the tables of the tenants' chains and their guards
/// ([`TENANT_CHAIN_SCHEMA`]). New tables only: no row of the default chain is read or written.
fn v14_tenant_chains(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(TENANT_CHAIN_SCHEMA)?;
    Ok(())
}

/// Migration 15: the guards that let a tenant's chain be pruned behind its own anchor, and the
/// index its live-run guard reads ([`TENANT_PRUNE_SCHEMA`]). Triggers and an index only: no row
/// is read or written.
fn v15_tenant_prune(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(TENANT_PRUNE_SCHEMA)?;
    Ok(())
}

/// The statements of migration 16 ([`v16_tenant_quotas`]).
pub(super) const TENANT_QUOTA_SCHEMA: &str =
    "CREATE INDEX leases_tenant_expiry_idx ON leases(tenant, expires_at) WHERE revoked_at IS NULL;
     CREATE INDEX leases_tenant_offset_idx ON leases(tenant) \
         WHERE substr(expires_at, -1) <> 'Z' AND revoked_at IS NULL;
     CREATE INDEX approvals_tenant_pending_idx ON approvals(tenant, expires_at) \
         WHERE state = 'pending';
     CREATE INDEX approvals_tenant_pending_offset_idx ON approvals(tenant) \
         WHERE state = 'pending' AND substr(expires_at, -1) <> 'Z';
     ALTER TABLE used_credentials ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
     CREATE INDEX used_credentials_tenant_idx ON used_credentials(tenant, expires_at);";

/// Migration 16: each tenant's quotas (ADR-0039 section 8).
///
/// Four partial indexes count what a tenant holds against its quotas ([`crate::quota`]): its live leases
/// through `leases (tenant, expires_at)` of the leases not revoked, and its pending approvals
/// through `approvals (tenant, expires_at)` of the approvals still pending (an approval stays
/// `pending` once it has expired, until its lease is pruned). A count reads the range from the
/// second of `now` on, so it reads no revoked lease, no expired lease and no expired approval;
/// a pending approval whose lease was revoked is read (and not counted) until it expires. An expiry is text, which sorts as time only between times written in UTC (`Z`):
/// `leases_tenant_offset_idx` and `approvals_tenant_pending_offset_idx` hold, for each tenant,
/// those whose expiry was written with another offset, which the count reads and compares one
/// by one (none, for a lease or an approval the server wrote). Each index is built from the
/// table once; no row is rewritten.
///
/// `used_credentials` gets `tenant TEXT NOT NULL DEFAULT 'default'`: the tenant whose request
/// recorded a single-use credential marker, so that each tenant's count of live markers can be
/// read back after a restart. The key stays global (a credential is used once anywhere,
/// ADR-0039 section 7). Every existing marker reads as the default tenant's without being
/// written, which is what it is: a store at version 15 was written with tenancy off (a server
/// refuses `[tenancy] enabled = true`). `used_credentials_tenant_idx` on `(tenant,
/// expires_at)` reads one tenant's live markers.
fn v16_tenant_quotas(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(TENANT_QUOTA_SCHEMA)?;
    Ok(())
}

/// Migration 17: each tenant's notifiers and export sinks (plan PR 12).
///
/// `notice_outbox` gets `tenant TEXT NOT NULL DEFAULT 'default'`: the tenant whose notifier
/// stored each notice, so that each tenant's notifier reads, settles and prunes its own rows
/// only, also after a restart ([`crate::NoticeOutboxIn`]). Every existing notice reads as the
/// default tenant's without being written, which is what it is: a store at version 16 was
/// written with tenancy off. `event_id` stays unique in the whole table.
///
/// `tenant_export_cursors` holds the cursors of the `[[audit.export]]` sinks a tenant's file
/// names, keyed by `(tenant, name)`, with the columns of `audit_export_cursors`; it starts
/// empty. The default chain's cursors stay in `audit_export_cursors`, unchanged.
fn v17_tenant_notify(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "ALTER TABLE notice_outbox ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';",
    )?;
    conn.execute_batch(TENANT_EXPORT_CURSOR_SCHEMA)?;
    Ok(())
}

/// The SQL of [`undo_tenant_notify_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenant_notify {
    () => {
        "DROP TABLE tenant_export_cursors; ALTER TABLE notice_outbox DROP COLUMN tenant; "
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 16, before
/// migration 17 (`tenant_export_cursors` dropped, and the `tenant` column of
/// `notice_outbox`), so that a test can make a file of version 16 from a new one. The other
/// `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_notify_sql() -> &'static str {
    undo_tenant_notify!()
}

/// The SQL of [`undo_tenant_quotas_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenant_quotas {
    () => {
        concat!(undo_tenant_notify!(), "DROP INDEX leases_tenant_expiry_idx; DROP INDEX leases_tenant_offset_idx; \
         DROP INDEX approvals_tenant_pending_idx; \
         DROP INDEX approvals_tenant_pending_offset_idx; DROP INDEX used_credentials_tenant_idx; \
         ALTER TABLE used_credentials DROP COLUMN tenant; ")
    };
}

/// Tests only (`testing` feature): run the migrations of `conn`'s file up to `version` and no
/// further, so that a test can measure some steps apart from the later ones.
///
/// # Errors
///
/// As [`migrate`], and [`AuditError::Storage`] for a `version` that is not one of the list.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn migrate_to_for_tests(
    conn: &mut Connection,
    version: u32,
) -> Result<SchemaState, AuditError> {
    let upto = MIGRATIONS
        .iter()
        .position(|m| m.version == version)
        .ok_or_else(|| AuditError::Storage(format!("no schema migration to version {version}")))?;
    run(conn, &MIGRATIONS[..=upto])
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 15, before
/// migration 16 (after [`undo_tenant_notify_sql`]: its four indexes dropped, and the `tenant`
/// column of `used_credentials`),
/// so that a test can make a file of version 15 from a new one. The other `undo_` SQL of this
/// module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_quotas_sql() -> &'static str {
    undo_tenant_quotas!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 14, before
/// migration 15 (the guards of migration 14 put back, the index dropped), so that a test can
/// make a file of version 14 from a new one.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_prune_sql() -> &'static str {
    concat!(
        undo_tenant_quotas!(),
        "DROP INDEX tenant_audit_chain_id_idx;
     DROP TRIGGER tenant_audit_delete;
     DROP TRIGGER tenant_checkpoints_delete;
     DROP TRIGGER tenant_audit_anchors_insert;
     DROP TRIGGER tenant_audit_anchors_update;
     CREATE TRIGGER tenant_audit_no_delete BEFORE DELETE ON tenant_audit BEGIN
         SELECT RAISE(ABORT, 'attenuo: DELETE on tenant_audit is refused: a tenant chain is not pruned by this version');
     END;
     CREATE TRIGGER tenant_checkpoints_no_delete BEFORE DELETE ON tenant_checkpoints BEGIN
         SELECT RAISE(ABORT, 'attenuo: DELETE on tenant_checkpoints is refused: a tenant chain is not pruned by this version');
     END;
     CREATE TRIGGER tenant_audit_anchors_no_insert BEFORE INSERT ON tenant_audit_anchors BEGIN
         SELECT RAISE(ABORT, 'attenuo: a tenant chain is not pruned by this version: no anchor is written');
     END;
     CREATE TRIGGER tenant_audit_anchors_no_update BEFORE UPDATE ON tenant_audit_anchors BEGIN
         SELECT RAISE(ABORT, 'attenuo: UPDATE on tenant_audit_anchors is refused');
     END;"
    )
}

/// The SQL of [`undo_tenant_chains_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenant_chains {
    () => {
        concat!(
            undo_tenant_quotas!(),
            "DROP TABLE IF EXISTS chain_meta; DROP TABLE IF EXISTS tenant_audit; \
         DROP TABLE IF EXISTS tenant_checkpoints; DROP TABLE IF EXISTS tenant_audit_anchors; "
        )
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to the tables of version
/// 11, before migration 12 (the tenant chain tables of migration 14 and the console tables
/// dropped), so that a test can make a file of an
/// older version from a new one.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_console_tables_sql() -> &'static str {
    concat!(
        undo_tenant_chains!(),
        "DROP TABLE console_logins; DROP TABLE console_sessions; "
    )
}

/// Tests only (`testing` feature): SQL that takes a current file back to the tables of version
/// 13, before migration 14 (the tenant chain tables dropped, with their triggers), so that a
/// test can make a file of an older version from a new one.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_chains_sql() -> &'static str {
    undo_tenant_chains!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to the tables of version
/// 10, before migration 11 (the console tables of migration 12 dropped
/// ([`undo_console_tables_sql`]), the `tenant` column dropped from each table of
/// [`TENANT_TABLES`], `lease_sessions` rebuilt with its old key), so that a test can make a
/// file of an older version from a new one. Every row must be the default tenant's.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_column_sql() -> String {
    let mut sql = String::from(undo_console_tables_sql());
    sql.push_str("DROP INDEX run_spans_seq_idx; ");
    sql.extend(
        TENANT_TABLES
            .iter()
            .map(|t| format!("ALTER TABLE {t} DROP COLUMN tenant; ")),
    );
    sql.push_str(
        "CREATE TABLE lease_sessions_v10 (
             session  TEXT NOT NULL,
             server   TEXT NOT NULL,
             chain_id TEXT NOT NULL,
             bound_at TEXT NOT NULL,
             PRIMARY KEY (session, server)
         );
         INSERT INTO lease_sessions_v10 (rowid, session, server, chain_id, bound_at)
             SELECT rowid, session, server, chain_id, bound_at FROM lease_sessions ORDER BY rowid;
         DROP TABLE lease_sessions;
         ALTER TABLE lease_sessions_v10 RENAME TO lease_sessions;
         CREATE INDEX run_spans_seq_idx ON run_spans(chain_id, seq); ",
    );
    sql
}

/// Tests only (`testing` feature): [`undo_tenant_column_sql`] on a file that may lack some of
/// the tables (a test's copy of an older file): only the tables there with a `tenant` column
/// are changed, and the console tables are dropped when they are there.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenant_column(conn: &Connection) -> rusqlite::Result<()> {
    let has = |table: &str| -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = 'tenant')",
            [table],
            |r| r.get(0),
        )
    };
    // Migration 17's table and column, where the copy has them.
    conn.execute_batch("DROP TABLE IF EXISTS tenant_export_cursors;")?;
    if has("notice_outbox")? {
        conn.execute_batch("ALTER TABLE notice_outbox DROP COLUMN tenant;")?;
    }
    // Migration 16's indexes and column, where the copy has them.
    conn.execute_batch(
        "DROP INDEX IF EXISTS leases_tenant_expiry_idx; \
         DROP INDEX IF EXISTS leases_tenant_offset_idx; \
         DROP INDEX IF EXISTS approvals_tenant_pending_idx; \
         DROP INDEX IF EXISTS approvals_tenant_pending_offset_idx; \
         DROP INDEX IF EXISTS used_credentials_tenant_idx;",
    )?;
    if has("used_credentials")? {
        conn.execute_batch("ALTER TABLE used_credentials DROP COLUMN tenant;")?;
    }
    conn.execute_batch(concat!(
        "DROP TABLE IF EXISTS chain_meta; DROP TABLE IF EXISTS tenant_audit; \
         DROP TABLE IF EXISTS tenant_checkpoints; DROP TABLE IF EXISTS tenant_audit_anchors; ",
        "DROP TABLE IF EXISTS console_logins; DROP TABLE IF EXISTS console_sessions;"
    ))?;
    // The index of migration 11 holds the column, so it goes first and comes back after.
    conn.execute_batch("DROP INDEX IF EXISTS run_spans_seq_idx;")?;
    for t in TENANT_TABLES {
        if has(t)? {
            conn.execute_batch(&format!("ALTER TABLE {t} DROP COLUMN tenant;"))?;
        }
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS run_spans_seq_idx ON run_spans(chain_id, seq);",
    )?;
    if has("lease_sessions")? {
        conn.execute_batch(
            "CREATE TABLE lease_sessions_v10 (
                 session  TEXT NOT NULL,
                 server   TEXT NOT NULL,
                 chain_id TEXT NOT NULL,
                 bound_at TEXT NOT NULL,
                 PRIMARY KEY (session, server)
             );
             INSERT INTO lease_sessions_v10 (rowid, session, server, chain_id, bound_at)
                 SELECT rowid, session, server, chain_id, bound_at FROM lease_sessions
                 ORDER BY rowid;
             DROP TABLE lease_sessions;
             ALTER TABLE lease_sessions_v10 RENAME TO lease_sessions;",
        )?;
    }
    Ok(())
}

/// Migration 10's objects created again on a current file that lost them (a table dropped by
/// hand), inside the caller's transaction: the table filled from the index, and the trigger.
/// The store does this at open ([`super::span_counts::repair_at_open`]).
pub(super) fn restore_span_counts(
    conn: &Connection,
    table: bool,
    trigger: bool,
) -> Result<(), AuditError> {
    if table {
        // The table as migration 11 left it (with its `tenant`), counted per tenant and run.
        conn.execute_batch(
            "CREATE TABLE run_span_counts (
                 chain_id TEXT    PRIMARY KEY,
                 spans    INTEGER NOT NULL CHECK (typeof(spans) = 'integer' AND spans > 0),
                 tenant   TEXT    NOT NULL DEFAULT 'default'
             ) WITHOUT ROWID;
             INSERT INTO run_span_counts (tenant, chain_id, spans)
                 SELECT tenant, chain_id, COUNT(*) FROM run_spans GROUP BY tenant, chain_id;",
        )?;
    }
    if trigger {
        conn.execute_batch(SPAN_COUNT_TRIGGER)?;
    }
    Ok(())
}

/// The table of migration 10, filled from the index. The check refuses a count that is not a
/// positive integer: the table is not `STRICT`, so `INTEGER` alone would keep `'abc'` or 99.5.
const SPAN_COUNT_TABLE: &str = "
CREATE TABLE run_span_counts (
    chain_id TEXT    PRIMARY KEY,
    spans    INTEGER NOT NULL CHECK (typeof(spans) = 'integer' AND spans > 0)
) WITHOUT ROWID;
INSERT INTO run_span_counts (chain_id, spans)
    SELECT chain_id, COUNT(*) FROM run_spans GROUP BY chain_id;
";

/// The trigger of migration 10.
const SPAN_COUNT_TRIGGER: &str = "
CREATE TRIGGER run_spans_no_update BEFORE UPDATE ON run_spans BEGIN
    SELECT RAISE(ABORT, 'run_spans rows are never updated (run_span_counts counts them)');
END;
";

/// Bring a file written before schema versions (`user_version` 0, tables present) to version 1,
/// inside the caller's transaction. This is where the ad-hoc upgrades the stores used to run at
/// every open now live, once:
///
/// 1. Refuse an `audit` table from before records had `kind` and `chain_id`, and a log whose
///    entries were hashed with another construction than [`ENTRY_HASH_VERSION`] (no
///    `audit_meta` row while entries exist, or another value). Nothing has been written yet,
///    and the transaction is rolled back, so a refused file is left as it was.
/// 2. Run migration 1's statements, which create only what is missing: tables and indexes added
///    after the file was made (from `checkpoints` to `user_windows` and `notice_outbox`), the
///    record-id index, and the `budget_meta` keys (`value_key`, `span_key`, `user_key`) a store
///    lacks. Keys already stored are kept, and an empty log gets its `entry_hash` row.
/// 3. Add the `approvals` columns that came after the table, `jkt` and then `untrusted_args`,
///    as nullable text: an approval stored before reads as one with no key binding and no
///    matched arguments.
///
/// No row of any table is changed.
fn adopt_pre_versioning(conn: &Connection) -> Result<(), AuditError> {
    refuse_audit_without_record_fields(conn)?;
    check_entry_hash(conn, true)?;
    v1_initial_schema(conn)?;
    add_approval_columns(conn)?;
    Ok(())
}

/// Refuse a log created before records had `kind` and `chain_id` (a pre-release shape): its
/// rows lack the columns and its hashes do not cover the fields.
fn refuse_audit_without_record_fields(conn: &Connection) -> Result<(), AuditError> {
    let cols = columns(conn, "audit")?;
    if !cols.is_empty() && !cols.iter().any(|c| c == "kind") {
        return Err(AuditError::Storage(
            "this audit log was written before records had `kind` and `chain_id` (a pre-release \
             build) and cannot be read by this version; move the file aside and start a new log"
                .into(),
        ));
    }
    Ok(())
}

/// Add the `approvals` columns that came after the table: `jkt` (approval tokens) and
/// `untrusted_args` (output labelling phase 2), each in the same release cycle as the table.
/// A missing value reads as `NULL`.
fn add_approval_columns(conn: &Connection) -> Result<(), AuditError> {
    let cols = columns(conn, "approvals")?;
    for column in ["jkt", "untrusted_args"] {
        if !cols.iter().any(|c| c == column) {
            conn.execute_batch(&format!(
                "ALTER TABLE approvals ADD COLUMN {column} TEXT NULL"
            ))?;
        }
    }
    Ok(())
}

fn columns(conn: &Connection, table: &str) -> Result<Vec<String>, AuditError> {
    Ok(conn
        .prepare("SELECT name FROM pragma_table_info(?1)")?
        .query_map([table], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Check that the log was hashed with [`ENTRY_HASH_VERSION`].
///
/// When `adopting` a file from before schema versions, a log with no entries and no
/// `audit_meta` row is fine: migration 1's statements record the construction. Otherwise (every
/// open of the audit log, after [`migrate`]) the row must be there, because migration 1 writes
/// it; this check only reads.
pub(super) fn check_entry_hash(conn: &Connection, adopting: bool) -> Result<(), AuditError> {
    let stored: Option<String> = if table_exists(conn, "audit_meta")? {
        conn.query_row(
            "SELECT value FROM audit_meta WHERE key = 'entry_hash'",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    match stored {
        Some(v) if v == ENTRY_HASH_VERSION => Ok(()),
        Some(v) => Err(AuditError::Storage(format!(
            "this audit log was written with entry hash `{v}`; this version reads only \
             `{ENTRY_HASH_VERSION}`"
        ))),
        None => {
            let has_entries = table_exists(conn, "audit")?
                && conn.query_row("SELECT EXISTS (SELECT 1 FROM audit)", [], |r| r.get(0))?;
            if has_entries {
                Err(AuditError::Storage(format!(
                    "this audit log was written by an earlier attenuo (entry hash v1, before \
                     RFC 8785 canonical JSON) and cannot be verified or extended by this \
                     version, which hashes `{ENTRY_HASH_VERSION}`; move the file aside and \
                     start a new log"
                )))
            } else if adopting {
                Ok(())
            } else {
                Err(AuditError::Storage(
                    "the audit log has no `entry_hash` row in `audit_meta`, which schema version \
                     1 always writes; the file was changed outside attenuo"
                        .into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(conn: &Connection) -> u32 {
        user_version(conn).unwrap()
    }

    fn object_exists(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// The list is numbered 1, 2, … without gaps, and every step says what it does.
    #[test]
    fn migrations_are_numbered_in_order_and_described() {
        for (i, m) in MIGRATIONS.iter().enumerate() {
            assert_eq!(m.version as usize, i + 1);
            assert!(!m.description.trim().is_empty());
        }
        assert_eq!(MIGRATIONS.last().unwrap().version, SCHEMA_VERSION);
    }

    fn create_a(conn: &Connection) -> Result<(), AuditError> {
        conn.execute_batch("CREATE TABLE a (x INTEGER)")?;
        Ok(())
    }

    fn create_b_then_fail(conn: &Connection) -> Result<(), AuditError> {
        conn.execute_batch("CREATE TABLE b (y INTEGER); INSERT INTO a VALUES (1);")?;
        Err(AuditError::Storage("step 2 fails on purpose".into()))
    }

    fn create_b(conn: &Connection) -> Result<(), AuditError> {
        conn.execute_batch("CREATE TABLE b (y INTEGER); INSERT INTO a VALUES (1);")?;
        Ok(())
    }

    /// Each step commits with its version; a failing step leaves the file at the version
    /// before it, with nothing of the failed step kept, and running again resumes there.
    #[test]
    fn a_failed_step_rolls_back_to_the_version_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        let mut conn = Connection::open(&path).unwrap();
        let failing = [
            Migration {
                version: 1,
                description: "create a",
                apply: create_a,
            },
            Migration {
                version: 2,
                description: "create b",
                apply: create_b_then_fail,
            },
        ];
        let err = run(&mut conn, &failing).unwrap_err().to_string();
        assert!(
            err.contains("schema migration 2 (create b) failed"),
            "{err}"
        );
        assert!(err.contains("stays at version 1"), "{err}");
        assert_eq!(version(&conn), 1);
        assert!(object_exists(&conn, "a"));
        assert!(
            !object_exists(&conn, "b"),
            "the failed step's DDL is rolled back"
        );
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM a", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "the failed step's rows are rolled back");

        let fixed = [
            Migration {
                version: 1,
                description: "create a",
                apply: create_a,
            },
            Migration {
                version: 2,
                description: "create b",
                apply: create_b,
            },
        ];
        let state = run(&mut conn, &fixed).unwrap();
        assert_eq!(
            state,
            SchemaState {
                version: 2,
                migrated_from: Some(1)
            }
        );
        assert_eq!(version(&conn), 2);
        // Current: nothing runs again.
        let again = run(&mut conn, &fixed).unwrap();
        assert_eq!(again.migrated_from, None);
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM a", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    /// A file one version ahead of the list is refused before anything runs.
    #[test]
    fn a_newer_file_is_refused_by_the_runner() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
        let only_one = [Migration {
            version: 1,
            description: "create a",
            apply: create_a,
        }];
        match run(&mut conn, &only_one).unwrap_err() {
            AuditError::SchemaTooNew { found, supported } => {
                assert_eq!((found, supported), (2, 1));
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
        assert!(!object_exists(&conn, "a"));
    }

    /// A build whose list ends before `last` refuses a file this build migrated, before
    /// reading or writing anything; this build finds it current.
    fn a_build_ending_at_refuses_a_migrated_file(last: u32) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("current.sqlite");
        let mut conn = Connection::open(&path).unwrap();
        assert_eq!(migrate(&mut conn).unwrap().version, SCHEMA_VERSION);
        let older: Vec<Migration> = MIGRATIONS[..last as usize]
            .iter()
            .map(|m| Migration {
                version: m.version,
                description: m.description,
                apply: m.apply,
            })
            .collect();
        match run(&mut conn, &older).unwrap_err() {
            AuditError::SchemaTooNew { found, supported } => {
                assert_eq!((found, supported), (SCHEMA_VERSION, last));
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let mut second = Connection::open(&path).unwrap();
        assert_eq!(migrate(&mut second).unwrap().migrated_from, None);
    }

    /// A build from before migration 5 (its list ends at 4) refuses a migrated file. So a
    /// build that does not know anchors never opens, and never reports as broken, a pruned log.
    #[test]
    fn a_build_before_migration_5_refuses_a_migrated_file() {
        a_build_ending_at_refuses_a_migrated_file(4);
    }

    /// A build from before migration 6 (its list ends at 5) refuses a migrated file. So a
    /// build that does not check an approval's certificate never consumes one with another
    /// certificate, or with none (ADR-0027).
    #[test]
    fn a_build_before_migration_6_refuses_a_migrated_file() {
        a_build_ending_at_refuses_a_migrated_file(5);
    }

    /// A build from before migration 7 (its list ends at 6) refuses a migrated file. So a
    /// build that does not keep a lease's resources never reads a PEP's chain of a bound
    /// token as unbound (ADR-0032).
    #[test]
    fn a_build_before_migration_7_refuses_a_migrated_file() {
        a_build_ending_at_refuses_a_migrated_file(6);
    }

    /// A build from before migration 8 (its list ends at 7) refuses a migrated file. So a
    /// build that does not record a lease's `cnf` never lets a PEP's unsigned chain open an
    /// unbound twin of a bound hop's approval (ADR-0033).
    #[test]
    fn a_build_before_migration_8_refuses_a_migrated_file() {
        a_build_ending_at_refuses_a_migrated_file(7);
    }

    /// A negative `user_version` was not written by attenuo.
    #[test]
    fn a_negative_user_version_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", -1).unwrap();
        let err = migrate(&mut conn).unwrap_err().to_string();
        assert!(err.contains("user_version is -1"), "{err}");
    }
}

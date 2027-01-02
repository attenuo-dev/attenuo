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
    META_SCHEMA, RECORD_ID_EXPR,
};
use super::tenant_chain::{IMPORTED_CHAIN_SCHEMA, TENANT_CHAIN_SCHEMA, TENANT_PRUNE_SCHEMA};
use super::tenant_export_cursor::TENANT_EXPORT_CURSOR_SCHEMA;
use crate::error::AuditError;
use crate::log::ENTRY_HASH_VERSION;

/// The schema version this build writes and reads: the number of the last migration in the
/// crate's list. A file above it is refused ([`AuditError::SchemaTooNew`]).
pub const SCHEMA_VERSION: u32 = crate::user_connections::USER_CONNECTIONS_SCHEMA;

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
    Migration {
        version: 18,
        description: "the record format gate and the tenancy markers (ADR-0039 sections 7 and \
                      10): `audit_meta` gets `min_reader_version` = 1, which every open checks \
                      against the record format the build reads, and triggers that refuse to \
                      lower or remove it and to change or remove the markers `tenancy` and \
                      `tenant_import:*` once written; and `tenant_names` (each name a tenant \
                      was served under, and whether it is retired), whose rows are never \
                      deleted or renamed, empty; no row is rewritten",
        apply: v18_tenancy_gate,
    },
    Migration {
        version: 19,
        description: "imported chains in the tenant tables (ADR-0039 section 6, point 15): \
                      `chain_meta` is made again with `base_seq` (integer, not null, default \
                      0) and checks that allow a chain imported from a single-tenant store \
                      (genesis version 1, the global genesis, `v2_from_seq` past `base_seq`) \
                      beside a chain started here (version 2 from seq 1), its rows copied as \
                      they are; the guards of `tenant_audit`, `tenant_checkpoints` and \
                      `tenant_audit_anchors` that name it are made again for both forms; no \
                      other row is read or written",
        apply: v19_imported_chains,
    },
    Migration {
        version: 20,
        description: "key ceilings per chain (ADR-0039 section 6): a step of the version only, \
                      in step with Postgres, whose `audit_key_ceilings` gets the chain of a \
                      ceiling; the SQLite store keeps no key ceilings, so a key a tenant's \
                      keys dropped is not trusted for its chain at all; nothing is read or \
                      written",
        apply: v20_key_ceilings_per_chain,
    },
    Migration {
        version: 21,
        description: "customer-held encryption keys (ADR-0040 section 8): `encryption_keys`, \
                      `encryption_state` and `encryption_forget`, empty, a sealing time and a \
                      forget marker kept by triggers; record ids unique among a chain's rows (the \
                      expression indexes of `audit` and `tenant_audit` made again unique, a \
                      file that holds a record id twice in a chain refused); `audit_meta` \
                      gets `entry_hash_sealed`; `audit_export_cursors` and \
                      `tenant_export_cursors` made again with `blind_key_wrapped` beside a \
                      nullable `blind_key`, exactly one of them set, their rows copied as they \
                      are; a sealed audit row refused in a form the schema does not know, \
                      before min_reader_version is 3, or under a key the file does not hold; no row of a chain is written",
        apply: v21_customer_keys,
    },
    Migration {
        version: 22,
        description: "accounts and groups of console operators (ADR-0045): `console_accounts`, \
                      `console_groups`, `console_group_members` and `console_scim_state`, \
                      platform tables with no `tenant` column, empty; `console_logins` gets \
                      `started_at_change` (0 for a sign-in in progress), `console_sessions` \
                      gets `external_id` and `client_id` (null for a session made before); no \
                      row is rewritten",
        apply: v22_console_accounts,
    },
    Migration {
        version: crate::delegated_keys::DELEGATED_KEYS_SCHEMA,
        description: "delegated token keys (ADR-0041 section 2): `delegated_keys`, empty, one \
                      row per key of a tenant with the certificate of the authority, and the \
                      index `delegated_keys_in_force_idx`; triggers keep a row as it was \
                      written but for `withdrawn_at`, which is set once, and refuse a \
                      delete; no other table is read or written",
        apply: v23_delegated_keys,
    },
    Migration {
        version: 24,
        description: "an index of the allowed admin records of a tenant's chain by tool \
                      (`tenant_audit_admin_idx`), as on Postgres, whose step also indexes the \
                      deliveries of a chain (SQLite keeps no such table); no row is written",
        apply: v24_admin_index,
    },
    Migration {
        version: 25,
        description: "nothing: on Postgres the step adds the entries of the digests in force of \
                      a cluster, which SQLite does not record",
        apply: |_| Ok(()),
    },
    Migration {
        version: 26,
        description: "nothing: on Postgres the step makes room for a second ceiling of a key that \
                      was dropped twice, and SQLite stores no key ceilings",
        apply: |_| Ok(()),
    },
    Migration {
        version: crate::chains::SINK_NOTES_STEP,
        description: "`sink_notes`, empty: the newest checkpoint of each chain that the \
                      checkpoint sink took, so that a start does not send it once more \
                      (tenancy design section 4.19)",
        apply: |conn| Ok(conn.execute_batch(super::sink_notes::SINK_NOTES_SCHEMA)?),
    },
    Migration {
        version: crate::key_rows::REPLACED_KEYS_SCHEMA,
        description: "nothing: on Postgres the step adds the two functions that replace a wrapped \
                      key and the sealed run-limit keys, and the table of what they replaced. On \
                      SQLite the server writes the rows itself, and whoever can write the file \
                      could change them all along",
        apply: |_| Ok(()),
    },
    Migration {
        version: crate::console::SIGN_INS_SCHEMA,
        description: "console sign-ins without a row (ADR-0050): `console_logins` is dropped with \
                      its rows, so a sign-in in progress has to be started again; \
                      `console_used_sign_ins`, empty, holds the marks of used sign-ins; \
                      `console_scim_state` gets `cancel_counter` (0); no session is read or \
                      written",
        apply: |conn| Ok(conn.execute_batch(super::console::SIGN_INS_STEP)?),
    },
    Migration {
        version: crate::spans::LEFT_OUT_SCHEMA,
        description: "`run_labels.left_out`: whether the span index of the run may lack some of \
                      what its results held, 1 on every row there is; `approvals.index_incomplete` and `approvals.args_left_out` \
                      (0): what an approval shows of it; no row is rewritten",
        apply: |conn| Ok(conn.execute_batch(LEFT_OUT_STEP)?),
    },
    Migration {
        version: crate::key_history::KEY_HISTORY_SCHEMA,
        description: "the key history: `key_history`, empty: from when on a key signed the \
                      audit chain or the tokens of a tenant; triggers let a row only be added, \
                      one more than the tenant's highest, and refuse every change and delete; \
                      no other table is read or written",
        apply: key_history_table,
    },
    Migration {
        version: crate::user_connections::USER_CONNECTIONS_SCHEMA,
        description: "the sign-ins of users at the tools behind attenuo (ADR-0046 section 8): \
                      `user_connections`, empty, one row per tenant, provider and user with the \
                      credential and the user sealed; triggers keep whose a row is and count its \
                      version up at every change; no other table is read or written",
        apply: user_connections,
    },
];

/// The step of [`LEFT_OUT_SCHEMA`](crate::spans::LEFT_OUT_SCHEMA).
const LEFT_OUT_STEP: &str = "ALTER TABLE run_labels
    ADD COLUMN left_out INTEGER NOT NULL DEFAULT 1 CHECK (left_out IN (0, 1));
ALTER TABLE approvals
    ADD COLUMN index_incomplete INTEGER NOT NULL DEFAULT 0 CHECK (index_incomplete IN (0, 1));
ALTER TABLE approvals
    ADD COLUMN args_left_out INTEGER NOT NULL DEFAULT 0 CHECK (args_left_out >= 0);";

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

/// The migration that gave `audit_meta` its `min_reader_version` ([`v18_tenancy_gate`]).
pub(super) const READER_GATE_VERSION: u32 = 18;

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
/// written, which is what it is: a store at version 15 was written with tenancy off (no
/// server that writes version 15 can turn it on). `used_credentials_tenant_idx` on `(tenant,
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

/// The `audit_meta` value of migration 18: the record format every build that may open the
/// file reads.
const FIRST_READER_VERSION: &str = "1";

/// Migration 18's guards of `audit_meta` ([`v18_tenancy_gate`]).
///
/// `min_reader_version` is never removed (deleted, renamed, or replaced) and never lowered,
/// and is a decimal integer from 1; the markers `tenancy` and `tenant_import:<tenant>` are
/// written once and then never changed, renamed, replaced or removed. Keys are matched
/// exactly, as text: a key that is not text is refused, so a blob spelling of `tenancy` cannot
/// make a second row.
///
/// SQLite runs no delete trigger for a row that a `REPLACE` conflict removes, so each way a
/// statement can make one is closed before SQLite resolves the conflict: an insert of a guarded
/// key already there (`audit_meta_markers_insert`), an insert that names the rowid of a
/// guarded row (`audit_meta_rowid_insert`), and an update that moves any row to another rowid
/// (`audit_meta_rowid_update`). A guarded row is never stored at a rowid below 1
/// (`audit_meta_rowid_positive`, after the insert, when the rowid is known): before an insert
/// that names no rowid, SQLite gives `NEW.rowid` as -1, so a guarded row at -1 would make
/// `audit_meta_rowid_insert` refuse every later insert. `INSERT ... ON CONFLICT (key) DO UPDATE` of an unguarded key
/// (the DPoP marker) keeps working: it changes no rowid.
///
/// SQLite has no roles: whoever can write the file can drop the triggers too, so the checks
/// of the stored markers against the chains are what catch a marker changed by hand; these
/// keep the server's own statements, and anyone who does not drop them, from doing it by
/// mistake.
pub(super) const AUDIT_META_GUARDS: &str = r#"
CREATE TRIGGER audit_meta_markers_insert BEFORE INSERT ON audit_meta
WHEN typeof(NEW.key) IS NOT 'text' OR NEW.key IN ('tenancy', 'min_reader_version')
  OR substr(NEW.key, 1, 14) = 'tenant_import:'
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta keys are text')
        WHERE typeof(NEW.key) IS NOT 'text';
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version and the tenancy markers are written once')
        WHERE EXISTS (SELECT 1 FROM audit_meta m WHERE m.key = NEW.key);
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version is a decimal integer from 1')
        WHERE NEW.key = 'min_reader_version'
          AND NOT (typeof(NEW.value) = 'text' AND length(NEW.value) BETWEEN 1 AND 9
                   AND NEW.value GLOB '[1-9]*' AND NEW.value NOT GLOB '*[^0-9]*');
END;
CREATE TRIGGER audit_meta_rowid_insert BEFORE INSERT ON audit_meta
WHEN EXISTS (SELECT 1 FROM audit_meta m WHERE m.rowid = NEW.rowid
             AND (m.key IN ('tenancy', 'min_reader_version')
                  OR substr(m.key, 1, 14) = 'tenant_import:'))
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version and the tenancy markers are never replaced');
END;
CREATE TRIGGER audit_meta_markers_update BEFORE UPDATE ON audit_meta
WHEN OLD.key IN ('tenancy', 'min_reader_version') OR substr(OLD.key, 1, 14) = 'tenant_import:'
  OR NEW.key IN ('tenancy', 'min_reader_version') OR substr(NEW.key, 1, 14) = 'tenant_import:'
  OR typeof(NEW.key) IS NOT 'text'
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta keys are text')
        WHERE typeof(NEW.key) IS NOT 'text';
    SELECT RAISE(ABORT, 'attenuo: audit_meta tenancy markers are written once and never changed')
        WHERE OLD.key = 'tenancy' OR substr(OLD.key, 1, 14) = 'tenant_import:'
           OR NEW.key = 'tenancy' OR substr(NEW.key, 1, 14) = 'tenant_import:';
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version is never renamed')
        WHERE NEW.key IS NOT OLD.key;
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version is a decimal integer from 1')
        WHERE NOT (typeof(NEW.value) = 'text' AND length(NEW.value) BETWEEN 1 AND 9
                   AND NEW.value GLOB '[1-9]*' AND NEW.value NOT GLOB '*[^0-9]*');
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version only grows')
        WHERE CAST(NEW.value AS INTEGER) < CAST(OLD.value AS INTEGER);
END;
CREATE TRIGGER audit_meta_rowid_update BEFORE UPDATE ON audit_meta
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta rows never change their rowid');
END;
CREATE TRIGGER audit_meta_rowid_positive AFTER INSERT ON audit_meta
WHEN NEW.rowid < 1
  AND (NEW.key IN ('tenancy', 'min_reader_version') OR substr(NEW.key, 1, 14) = 'tenant_import:')
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version and the tenancy markers are stored at a rowid from 1');
END;
CREATE TRIGGER audit_meta_markers_delete BEFORE DELETE ON audit_meta
WHEN OLD.key IN ('tenancy', 'min_reader_version') OR substr(OLD.key, 1, 14) = 'tenant_import:'
BEGIN
    SELECT RAISE(ABORT, 'attenuo: audit_meta min_reader_version and the tenancy markers are never deleted');
END;
"#;

/// Migration 18's table `tenant_names`: one row per name a tenant was served under (never
/// `default` or `platform`, never a name the system reserves, always text), with its state,
/// `served` or `retired`, when that last changed and the record that says so. A row is never
/// deleted, renamed or replaced; its state, time and record change. SQLite has no roles, so
/// unlike the Postgres store it does not limit who moves a name between `served` and
/// `retired`: on Postgres serving a retired name again, or repairing a row, is a step of the
/// schema's owner, in the platform scope (`attenuo.scope` = `platform`), since the table's
/// row-level security is forced there. The table is `WITHOUT ROWID`, so the insert guard
/// covers every `REPLACE`.
pub(super) const TENANT_NAMES_SCHEMA: &str = r#"
CREATE TABLE tenant_names (
    tenant     TEXT NOT NULL PRIMARY KEY
               CHECK (typeof(tenant) = 'text' AND length(tenant) BETWEEN 1 AND 40
                      AND tenant GLOB '[a-z]*' AND tenant NOT GLOB '*[^a-z0-9-]*'
                      AND tenant NOT IN ('default', 'platform')
                      AND substr(tenant, 1, 7) <> 'attenuo'),
    state      TEXT NOT NULL CHECK (state IN ('served', 'retired')),
    changed_at TEXT NOT NULL,
    record_id  TEXT NULL
) WITHOUT ROWID;
CREATE TRIGGER tenant_names_insert BEFORE INSERT ON tenant_names BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant name is inserted once; change its row instead')
        WHERE EXISTS (SELECT 1 FROM tenant_names n WHERE n.tenant = NEW.tenant);
END;
CREATE TRIGGER tenant_names_no_rename BEFORE UPDATE ON tenant_names
WHEN NEW.tenant IS NOT OLD.tenant
BEGIN
    SELECT RAISE(ABORT, 'attenuo: tenant_names rows are never renamed');
END;
CREATE TRIGGER tenant_names_no_delete BEFORE DELETE ON tenant_names BEGIN
    SELECT RAISE(ABORT, 'attenuo: tenant_names rows are never deleted');
END;
"#;

/// Migration 18's guards of the tenants' chains against a `REPLACE`. Their tables are
/// `WITHOUT ROWID`, but a `REPLACE` that meets a primary key or a unique key removes the row
/// there without running its delete guard, which migrations 14 and 15 did not stop:
///
/// - `chain_meta`: a second row for a tenant that is the same row is ignored, as the store's
///   own `INSERT OR IGNORE` of it always was (the store writes the same row every time); one
///   that differs (another genesis) is refused;
/// - `tenant_audit`: a row whose `entry_hash` its tenant already holds is refused (the next
///   seq is already held to the head by `tenant_audit_chain`);
/// - `tenant_checkpoints`: a second checkpoint at a seq is ignored, as the signer's own
///   `INSERT OR IGNORE` of it always was, whether or not it is the same row: two signers that
///   race sign the same head at different times, and the store reads the stored row back and
///   reports one that names another head (`store_checkpoint`), which an abort here would turn
///   into a plain storage error;
/// - `tenant_audit_anchors`: an anchor whose `prune_seq` its tenant already holds is refused.
pub(super) const TENANT_CHAIN_REPLACE_GUARDS: &str = r#"
CREATE TRIGGER chain_meta_once BEFORE INSERT ON chain_meta
WHEN EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant''s chain_meta row is written once and never replaced')
        WHERE NOT EXISTS (SELECT 1 FROM chain_meta m
                          WHERE m.tenant = NEW.tenant
                            AND m.genesis_version IS NEW.genesis_version
                            AND m.v2_from_seq IS NEW.v2_from_seq
                            AND m.genesis_hash IS NEW.genesis_hash);
    SELECT RAISE(IGNORE);
END;
CREATE TRIGGER tenant_audit_entry_hash_once BEFORE INSERT ON tenant_audit
WHEN EXISTS (SELECT 1 FROM tenant_audit a
             WHERE a.tenant = NEW.tenant AND a.entry_hash = NEW.entry_hash)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row repeats an entry hash of its tenant');
END;
CREATE TRIGGER tenant_checkpoints_once BEFORE INSERT ON tenant_checkpoints
WHEN EXISTS (SELECT 1 FROM tenant_checkpoints c WHERE c.tenant = NEW.tenant AND c.seq = NEW.seq)
BEGIN
    SELECT RAISE(IGNORE);
END;
CREATE TRIGGER tenant_audit_anchors_prune_once BEFORE INSERT ON tenant_audit_anchors
WHEN EXISTS (SELECT 1 FROM tenant_audit_anchors n
             WHERE n.tenant = NEW.tenant AND n.prune_seq = NEW.prune_seq)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: an anchor repeats a prune record of its tenant');
END;
"#;

/// Migration 18's record format gate in the database, on the default chain and on the
/// tenants' chains: a row whose record has a member of record format 2 (`tenancy` or
/// `access`, not `null`) is refused while `min_reader_version` is below 2, whatever
/// statement inserts it. The Rust gate ([`crate::log::check_format_gate`]) refuses it first,
/// with its own error; this one holds for any other writer of the file that does not drop it.
/// A record that is not JSON is not looked at here: no reader decodes it as a record.
pub(super) const FORMAT_GATE_TRIGGERS: &str = r#"
CREATE TRIGGER audit_format_gate BEFORE INSERT ON audit
WHEN json_valid(NEW.record_json)
 AND (COALESCE(json_type(NEW.record_json, '$.tenancy'), 'null') IS NOT 'null'
      OR COALESCE(json_type(NEW.record_json, '$.access'), 'null') IS NOT 'null')
 AND COALESCE((SELECT CAST(m.value AS INTEGER) FROM audit_meta m
               WHERE m.key = 'min_reader_version'), 1) < 2
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a record of format 2 needs min_reader_version 2');
END;
CREATE TRIGGER tenant_audit_format_gate BEFORE INSERT ON tenant_audit
WHEN json_valid(NEW.record_json)
 AND (COALESCE(json_type(NEW.record_json, '$.tenancy'), 'null') IS NOT 'null'
      OR COALESCE(json_type(NEW.record_json, '$.access'), 'null') IS NOT 'null')
 AND COALESCE((SELECT CAST(m.value AS INTEGER) FROM audit_meta m
               WHERE m.key = 'min_reader_version'), 1) < 2
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a record of format 2 needs min_reader_version 2');
END;
"#;

/// Migration 18: the record format gate and the tenancy markers (ADR-0039 sections 7 and 10;
/// the tenancy design, section 3.2).
///
/// `audit_meta` gets `min_reader_version` = 1. Every open of the file checks it against the
/// record format the build reads ([`check_reader_version`]), as the Postgres store has done
/// since its version 1, so a store that holds records of a later format (`tenancy` and
/// `access`, record format 2) is refused by a build that cannot read them, rather than read
/// wrong or written to. Before this the file had no such gate: only its schema version made an
/// older build refuse it. The triggers of [`AUDIT_META_GUARDS`] keep the value and the
/// tenancy markers as they are written, and `tenant_names` starts empty.
///
/// One row inserted, no row rewritten.
fn v18_tenancy_gate(conn: &Connection) -> Result<(), AuditError> {
    conn.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('min_reader_version', ?1)",
        [FIRST_READER_VERSION],
    )?;
    conn.execute_batch(AUDIT_META_GUARDS)?;
    conn.execute_batch(TENANT_NAMES_SCHEMA)?;
    conn.execute_batch(TENANT_CHAIN_REPLACE_GUARDS)?;
    conn.execute_batch(FORMAT_GATE_TRIGGERS)?;
    Ok(())
}

/// Migration 19: imported chains ([`IMPORTED_CHAIN_SCHEMA`]; the tenancy design, section
/// 4.1). SQLite cannot drop a column check, so `chain_meta` is made again and its rows (one per
/// tenant chain, every one of them version 2 from seq 1) copied with `base_seq` 0; no other
/// table is rebuilt and no row of a chain is read or written.
fn v19_imported_chains(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(IMPORTED_CHAIN_SCHEMA)?;
    Ok(())
}

/// Migration 20: key ceilings per chain (the tenancy design, section 4.8). Only the version
/// moves: the SQLite store keeps no key ceilings (one node, no takeover), so a tenant's chain
/// keeps trusting no key under a ceiling, and nothing of the file is read or written.
fn v20_key_ceilings_per_chain(_conn: &Connection) -> Result<(), AuditError> {
    Ok(())
}

/// Migration 21's new tables and their guards (ADR-0040 section 8), as Postgres's version 21
/// has them; on SQLite, which has no roles, the guards catch mistakes only.
///
/// `encryption_keys` holds the wrapped DEKs and index keys, one row per `(tenant, dek_id)`;
/// it has no trigger of its own: a key row changes state and is deleted by a shred. `encryption_state`
/// holds the time each tenant's values were all sealed: a row is written once, never renamed
/// or deleted, and `values_sealed_at` once set never changes. `encryption_forget` holds each
/// tenant's forget marker: written once at 1, never renamed or deleted, its generation moved
/// up by exactly one. The times are RFC 3339 and real times, as Postgres's cast takes them: a
/// date that `strftime` gives back unchanged (so no month 13 or 30 February), not the year 0,
/// and an offset of at most 15:59. `claimed_by`
/// is a node id (`<name>/<32 hex digits>`). `audit_sealed_form` and `tenant_audit_sealed_form`
/// refuse a row whose record has a `sealed` member other than the string
/// `attenuo-sealed-record-v1` or a `dek` that is not a string, a sealed row while
/// `audit_meta.min_reader_version` is below 3 (the format of sealed records), and a sealed row
/// whose envelope's `dek` names no `dek` key row of its tenant (`default` for the default
/// chain), read when the row is inserted. On SQLite a writer of the file can do all of that
/// itself; the triggers stop mistakes.
/// SQLite runs no delete trigger for a row that a `REPLACE` conflict removes, so the second
/// insert of a tenant is refused before SQLite resolves the conflict, and a row is changed only
/// by an `UPDATE`. All three are `WITHOUT ROWID`.
const ENCRYPTION_SCHEMA: &str = r#"
CREATE TABLE encryption_keys (
    tenant        TEXT    NOT NULL CHECK (length(tenant) BETWEEN 1 AND 40
                                          AND tenant GLOB '[a-z]*'
                                          AND tenant NOT GLOB '*[^a-z0-9-]*'),
    dek_id        TEXT    NOT NULL CHECK (length(dek_id) BETWEEN 1 AND 64
                                          AND dek_id NOT GLOB '*[^A-Za-z0-9_-]*'),
    purpose       TEXT    NOT NULL CHECK (purpose IN ('dek', 'index')),
    kek_backend   TEXT    NOT NULL CHECK (length(kek_backend) BETWEEN 1 AND 32
                                          AND kek_backend NOT GLOB '*[^a-z0-9-]*'),
    kek_ref       TEXT    NOT NULL CHECK (length(kek_ref) BETWEEN 1 AND 512),
    kek_version   INTEGER NOT NULL CHECK (kek_version >= 1),
    wrapped       BLOB    NOT NULL CHECK (typeof(wrapped) = 'blob'
                                          AND length(wrapped) BETWEEN 1 AND 8192),
    commitment    TEXT    NOT NULL CHECK (length(commitment) = 64
                                          AND commitment NOT GLOB '*[^0-9a-f]*'),
    state         TEXT    NOT NULL CHECK (state IN ('spare', 'active', 'retired')),
    claimed_by    TEXT    NULL CHECK (claimed_by IS NULL OR typeof(claimed_by) = 'text'
                                          AND length(claimed_by) BETWEEN 34 AND 97
                                          AND substr(claimed_by, -33, 1) = '/'
                                          AND substr(claimed_by, -32) NOT GLOB '*[^0-9a-f]*'
                                          AND substr(claimed_by, 1, length(claimed_by) - 33)
                                              NOT GLOB '*[^!-~]*'),
    claimed_epoch INTEGER NULL CHECK (claimed_epoch >= 0),
    created_at    TEXT    NOT NULL CHECK (
    (typeof(created_at) = 'text' AND length(created_at) BETWEEN 20 AND 35
        AND substr(created_at, 1, 19) GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'
        AND substr(created_at, 1, 4) <> '0000'
        AND strftime('%Y-%m-%d', substr(created_at, 1, 10)) IS substr(created_at, 1, 10)
        AND substr(created_at, 12, 2) <= '23'
        AND (substr(created_at, 20) = 'Z'
             OR (substr(created_at, 20) GLOB '[+-][01][0-9]:[0-5][0-9]' AND substr(created_at, 21, 2) <= '15')
             OR (substr(created_at, 20) GLOB '.[0-9]*Z' AND length(created_at) <= 30
                 AND substr(created_at, 21, length(created_at) - 21) NOT GLOB '*[^0-9]*')
             OR (substr(created_at, 20) GLOB '.[0-9]*[+-][01][0-9]:[0-5][0-9]'
                 AND substr(created_at, -5, 2) <= '15'
                 AND substr(created_at, 21, length(created_at) - 26) NOT GLOB '*[^0-9]*')))),
    retired_at    TEXT    NULL CHECK (retired_at IS NULL OR
    (typeof(retired_at) = 'text' AND length(retired_at) BETWEEN 20 AND 35
        AND substr(retired_at, 1, 19) GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'
        AND substr(retired_at, 1, 4) <> '0000'
        AND strftime('%Y-%m-%d', substr(retired_at, 1, 10)) IS substr(retired_at, 1, 10)
        AND substr(retired_at, 12, 2) <= '23'
        AND (substr(retired_at, 20) = 'Z'
             OR (substr(retired_at, 20) GLOB '[+-][01][0-9]:[0-5][0-9]' AND substr(retired_at, 21, 2) <= '15')
             OR (substr(retired_at, 20) GLOB '.[0-9]*Z' AND length(retired_at) <= 30
                 AND substr(retired_at, 21, length(retired_at) - 21) NOT GLOB '*[^0-9]*')
             OR (substr(retired_at, 20) GLOB '.[0-9]*[+-][01][0-9]:[0-5][0-9]'
                 AND substr(retired_at, -5, 2) <= '15'
                 AND substr(retired_at, 21, length(retired_at) - 26) NOT GLOB '*[^0-9]*')))),
    PRIMARY KEY (tenant, dek_id),
    CHECK (state <> 'spare' OR (claimed_by IS NOT NULL AND claimed_epoch IS NOT NULL)),
    CHECK ((state = 'retired') = (retired_at IS NOT NULL))
) WITHOUT ROWID;
CREATE TABLE encryption_state (
    tenant           TEXT NOT NULL PRIMARY KEY CHECK (length(tenant) BETWEEN 1 AND 40
                                                     AND tenant GLOB '[a-z]*'
                                                     AND tenant NOT GLOB '*[^a-z0-9-]*'),
    values_sealed_at TEXT NULL CHECK (values_sealed_at IS NULL OR
    (typeof(values_sealed_at) = 'text' AND length(values_sealed_at) BETWEEN 20 AND 35
        AND substr(values_sealed_at, 1, 19) GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'
        AND substr(values_sealed_at, 1, 4) <> '0000'
        AND strftime('%Y-%m-%d', substr(values_sealed_at, 1, 10)) IS substr(values_sealed_at, 1, 10)
        AND substr(values_sealed_at, 12, 2) <= '23'
        AND (substr(values_sealed_at, 20) = 'Z'
             OR (substr(values_sealed_at, 20) GLOB '[+-][01][0-9]:[0-5][0-9]' AND substr(values_sealed_at, 21, 2) <= '15')
             OR (substr(values_sealed_at, 20) GLOB '.[0-9]*Z' AND length(values_sealed_at) <= 30
                 AND substr(values_sealed_at, 21, length(values_sealed_at) - 21) NOT GLOB '*[^0-9]*')
             OR (substr(values_sealed_at, 20) GLOB '.[0-9]*[+-][01][0-9]:[0-5][0-9]'
                 AND substr(values_sealed_at, -5, 2) <= '15'
                 AND substr(values_sealed_at, 21, length(values_sealed_at) - 26) NOT GLOB '*[^0-9]*'))))
) WITHOUT ROWID;
CREATE TABLE encryption_forget (
    tenant     TEXT    NOT NULL PRIMARY KEY CHECK (length(tenant) BETWEEN 1 AND 40
                                                   AND tenant GLOB '[a-z]*'
                                                   AND tenant NOT GLOB '*[^a-z0-9-]*'),
    generation INTEGER NOT NULL CHECK (generation >= 1)
) WITHOUT ROWID;
CREATE TRIGGER encryption_state_once BEFORE INSERT ON encryption_state
WHEN EXISTS (SELECT 1 FROM encryption_state s WHERE s.tenant = NEW.tenant)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant''s encryption_state row is written once');
END;
CREATE TRIGGER encryption_state_no_delete BEFORE DELETE ON encryption_state BEGIN
    SELECT RAISE(ABORT, 'attenuo: encryption_state rows are never deleted');
END;
CREATE TRIGGER encryption_state_update BEFORE UPDATE ON encryption_state BEGIN
    SELECT RAISE(ABORT, 'attenuo: encryption_state rows are never renamed')
        WHERE NEW.tenant IS NOT OLD.tenant;
    SELECT RAISE(ABORT, 'attenuo: the values of a tenant are sealed; values_sealed_at never changes')
        WHERE OLD.values_sealed_at IS NOT NULL
          AND NEW.values_sealed_at IS NOT OLD.values_sealed_at;
END;
CREATE TRIGGER encryption_forget_once BEFORE INSERT ON encryption_forget BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant''s forget marker is written once, then only advanced')
        WHERE EXISTS (SELECT 1 FROM encryption_forget f WHERE f.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a forget marker starts at 1')
        WHERE NEW.generation IS NOT 1;
END;
CREATE TRIGGER encryption_forget_no_delete BEFORE DELETE ON encryption_forget BEGIN
    SELECT RAISE(ABORT, 'attenuo: encryption_forget rows are never deleted');
END;
CREATE TRIGGER encryption_forget_update BEFORE UPDATE ON encryption_forget BEGIN
    SELECT RAISE(ABORT, 'attenuo: encryption_forget rows are never renamed')
        WHERE NEW.tenant IS NOT OLD.tenant;
    SELECT RAISE(ABORT, 'attenuo: a forget marker moves up by one')
        WHERE NEW.generation IS NOT OLD.generation + 1;
END;
CREATE TRIGGER audit_sealed_form BEFORE INSERT ON audit
WHEN json_valid(NEW.record_json) AND json_type(NEW.record_json, '$.sealed') IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'attenuo: the audit row is sealed in a form this schema does not know')
        WHERE json_type(NEW.record_json, '$.sealed') IS NOT 'text'
           OR json_extract(NEW.record_json, '$.sealed') IS NOT 'attenuo-sealed-record-v1'
           OR json_type(NEW.record_json, '$.dek') IS NOT 'text';
    SELECT RAISE(ABORT, 'attenuo: a sealed record needs min_reader_version 3')
        WHERE COALESCE((SELECT CAST(m.value AS INTEGER) FROM audit_meta m
                        WHERE m.key = 'min_reader_version'), 1) < 3;
    SELECT RAISE(ABORT, 'attenuo: the audit row is sealed under a key the store does not hold')
        WHERE NOT EXISTS (SELECT 1 FROM encryption_keys k WHERE k.tenant = 'default'
                          AND k.purpose = 'dek'
                          AND k.dek_id = json_extract(NEW.record_json, '$.dek'));
END;
CREATE TRIGGER tenant_audit_sealed_form BEFORE INSERT ON tenant_audit
WHEN json_valid(NEW.record_json) AND json_type(NEW.record_json, '$.sealed') IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'attenuo: the audit row is sealed in a form this schema does not know')
        WHERE json_type(NEW.record_json, '$.sealed') IS NOT 'text'
           OR json_extract(NEW.record_json, '$.sealed') IS NOT 'attenuo-sealed-record-v1'
           OR json_type(NEW.record_json, '$.dek') IS NOT 'text';
    SELECT RAISE(ABORT, 'attenuo: a sealed record needs min_reader_version 3')
        WHERE COALESCE((SELECT CAST(m.value AS INTEGER) FROM audit_meta m
                        WHERE m.key = 'min_reader_version'), 1) < 3;
    SELECT RAISE(ABORT, 'attenuo: the audit row is sealed under a key the store does not hold')
        WHERE NOT EXISTS (SELECT 1 FROM encryption_keys k WHERE k.tenant = NEW.tenant
                          AND k.purpose = 'dek'
                          AND k.dek_id = json_extract(NEW.record_json, '$.dek'));
END;
"#;

/// Migration 21's export cursor tables: each made again, with the columns of migrations 9 and
/// 17, `blind_key` nullable and `blind_key_wrapped` (a wrapped blind key, from 1 to 1024
/// bytes) beside it, exactly one of the two set; every row copied as it is.
const WRAPPED_BLIND_KEY_SCHEMA: &str = r#"
CREATE TABLE audit_export_cursors_v21 (
    name              TEXT PRIMARY KEY,
    delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
    delivered_hash    TEXT NULL,
    last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
    inflight_through  INTEGER NULL,
    pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
    dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
    last_drop_from    INTEGER NULL,
    last_drop_through INTEGER NULL,
    last_drop_at      TEXT NULL,
    max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
    active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    delivered_at      TEXT NULL,
    created_at        TEXT NOT NULL,
    blind_key         BLOB NULL CHECK (length(blind_key) = 32),
    blind_key_wrapped BLOB NULL CHECK (length(blind_key_wrapped) BETWEEN 1 AND 1024),
    CHECK ((blind_key IS NULL) <> (blind_key_wrapped IS NULL))
);
INSERT INTO audit_export_cursors_v21 (name, delivered_seq, delivered_hash, last_sent_seq,
    inflight_through, pending_dropped, dropped_total, last_drop_from, last_drop_through,
    last_drop_at, max_lag_records, active, delivered_at, created_at, blind_key)
SELECT name, delivered_seq, delivered_hash, last_sent_seq, inflight_through, pending_dropped,
    dropped_total, last_drop_from, last_drop_through, last_drop_at, max_lag_records, active,
    delivered_at, created_at, blind_key
FROM audit_export_cursors ORDER BY rowid;
DROP TABLE audit_export_cursors;
ALTER TABLE audit_export_cursors_v21 RENAME TO audit_export_cursors;
CREATE TABLE tenant_export_cursors_v21 (
    tenant            TEXT    NOT NULL,
    name              TEXT    NOT NULL,
    delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
    delivered_hash    TEXT NULL,
    last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
    inflight_through  INTEGER NULL,
    pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
    dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
    last_drop_from    INTEGER NULL,
    last_drop_through INTEGER NULL,
    last_drop_at      TEXT NULL,
    max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
    active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    delivered_at      TEXT NULL,
    created_at        TEXT NOT NULL,
    blind_key         BLOB NULL CHECK (length(blind_key) = 32),
    blind_key_wrapped BLOB NULL CHECK (length(blind_key_wrapped) BETWEEN 1 AND 1024),
    PRIMARY KEY (tenant, name),
    CHECK ((blind_key IS NULL) <> (blind_key_wrapped IS NULL))
);
INSERT INTO tenant_export_cursors_v21 (tenant, name, delivered_seq, delivered_hash,
    last_sent_seq, inflight_through, pending_dropped, dropped_total, last_drop_from,
    last_drop_through, last_drop_at, max_lag_records, active, delivered_at, created_at,
    blind_key)
SELECT tenant, name, delivered_seq, delivered_hash, last_sent_seq, inflight_through,
    pending_dropped, dropped_total, last_drop_from, last_drop_through, last_drop_at,
    max_lag_records, active, delivered_at, created_at, blind_key
FROM tenant_export_cursors ORDER BY rowid;
DROP TABLE tenant_export_cursors;
ALTER TABLE tenant_export_cursors_v21 RENAME TO tenant_export_cursors;
"#;

/// Migration 21: customer-held encryption keys (ADR-0040 section 8), as Postgres's version 21.
/// Nothing writes the new forms yet.
///
/// - Record ids unique among a chain's rows: `audit_record_id_idx` and
///   `tenant_audit_record_id_idx` (expression indexes on the record's `id`) are made again
///   unique. A chain that holds a record id twice is refused first, naming it, and the file
///   stays at version 20. Each index reads its table once; no row is written. The rows a
///   prune deleted are not in the index: a copy of an archived record can be appended after
///   the prune, and only a verify of the archive with the live rows finds it.
/// - `audit_meta` gets `entry_hash_sealed`, the construction of a sealed entry
///   ([`ENTRY_HASH_SEALED_VERSION`](crate::seal::ENTRY_HASH_SEALED_VERSION)). As `entry_hash`,
///   it has no trigger on SQLite.
/// - The tables of [`ENCRYPTION_SCHEMA`], empty.
/// - The export cursor tables made again ([`WRAPPED_BLIND_KEY_SCHEMA`]), a few rows each.
///
/// SQLite has no hash function, so no trigger checks the v3 hash of a sealed entry, as none
/// checks v2. Every verify computes v3 for a sealed row; nothing writes one yet.
fn v21_customer_keys(conn: &Connection) -> Result<(), AuditError> {
    let twice: Option<(Option<String>, String)> = conn
        .query_row(
            &format!(
                "SELECT NULL, r FROM (SELECT {RECORD_ID_EXPR} AS r FROM audit) \
                 WHERE r IS NOT NULL GROUP BY r HAVING COUNT(*) > 1 \
                 UNION ALL \
                 SELECT * FROM (SELECT tenant, r FROM \
                     (SELECT tenant, {RECORD_ID_EXPR} AS r FROM tenant_audit) \
                     WHERE r IS NOT NULL GROUP BY tenant, r HAVING COUNT(*) > 1) \
                 LIMIT 1"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((tenant, id)) = twice {
        let chain = tenant.map_or_else(
            || "the default chain".to_owned(),
            |t| format!("the chain of tenant {t}"),
        );
        let id: String = id.chars().take(64).collect();
        return Err(AuditError::Storage(format!(
            "{chain} holds the record id {id:?} more than once, and schema 21 makes record ids \
             unique per chain: the file was changed outside attenuo. It stays at schema 20; \
             find out who changed it and restore it from a backup"
        )));
    }
    conn.execute_batch(&format!(
        "DROP INDEX audit_record_id_idx;
         CREATE UNIQUE INDEX audit_record_id_idx ON audit({RECORD_ID_EXPR});
         DROP INDEX tenant_audit_record_id_idx;
         CREATE UNIQUE INDEX tenant_audit_record_id_idx ON tenant_audit
             (tenant, {RECORD_ID_EXPR});"
    ))?;
    conn.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('entry_hash_sealed', ?1)",
        [crate::seal::ENTRY_HASH_SEALED_VERSION],
    )?;
    conn.execute_batch(ENCRYPTION_SCHEMA)?;
    conn.execute_batch(WRAPPED_BLIND_KEY_SCHEMA)?;
    Ok(())
}

/// Migration 22: the accounts and groups of console operators (see [`crate::console_accounts`]).
/// `console_scim_state` stays empty: no row reads as zeros and no settings.
fn v22_console_accounts(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(super::console_accounts::CONSOLE_ACCOUNTS_SCHEMA)?;
    Ok(())
}

/// The check of a column that holds an RFC 3339 time, as [`ENCRYPTION_SCHEMA`] writes it out for
/// each of its times.
macro_rules! rfc3339_check {
    ($c:literal) => {
        concat!(
            "(typeof(",
            $c,
            ") = 'text' AND length(",
            $c,
            ") BETWEEN 20 AND 35
        AND substr(",
            $c,
            ", 1, 19) GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'
        AND substr(",
            $c,
            ", 1, 4) <> '0000'
        AND strftime('%Y-%m-%d', substr(",
            $c,
            ", 1, 10)) IS substr(",
            $c,
            ", 1, 10)
        AND substr(",
            $c,
            ", 12, 2) <= '23'
        AND (substr(",
            $c,
            ", 20) = 'Z'
             OR (substr(",
            $c,
            ", 20) GLOB '[+-][01][0-9]:[0-5][0-9]' AND substr(",
            $c,
            ", 21, 2) <= '15')
             OR (substr(",
            $c,
            ", 20) GLOB '.[0-9]*Z' AND length(",
            $c,
            ") <= 30
                 AND substr(",
            $c,
            ", 21, length(",
            $c,
            ") - 21) NOT GLOB '*[^0-9]*')
             OR (substr(",
            $c,
            ", 20) GLOB '.[0-9]*[+-][01][0-9]:[0-5][0-9]'
                 AND substr(",
            $c,
            ", -5, 2) <= '15'
                 AND substr(",
            $c,
            ", 21, length(",
            $c,
            ") - 26) NOT GLOB '*[^0-9]*')))"
        )
    };
}

/// `delegated_keys` holds the certificate of each delegated token key, one row per
/// `(tenant, kid)`, for every tenant but the platform, which signs no tokens. The forms are
/// those of [`DelegatedKeyRow::check`](crate::delegated_keys::DelegatedKeyRow::check); that the
/// certificate says the same as the columns is checked there only. The three times are Unix
/// seconds from 1970 to the end of the year 9999.
///
/// A row is written once: only `withdrawn_at` changes, from null to a time and never again,
/// and no row is deleted. As for `encryption_state`, a second insert of a key is refused
/// before SQLite resolves the conflict, since a `REPLACE` runs no delete trigger. A row may be
/// inserted with `withdrawn_at` set, as a copy of a store does. On SQLite a writer of the file
/// can do all of that itself; the triggers stop mistakes. The table is `WITHOUT ROWID`.
const DELEGATED_KEYS_TABLE: &str = concat!(
    r#"
CREATE TABLE delegated_keys (
    tenant       TEXT    NOT NULL CHECK (typeof(tenant) = 'text'
                                         AND length(tenant) BETWEEN 1 AND 40
                                         AND tenant GLOB '[a-z]*'
                                         AND tenant NOT GLOB '*[^a-z0-9-]*'
                                         AND instr(tenant, char(0)) = 0
                                         AND tenant <> 'platform'),
    kid          TEXT    NOT NULL CHECK (typeof(kid) = 'text'
                                         AND length(kid) BETWEEN 1 AND 64
                                         AND instr(kid, char(0)) = 0
                                         AND kid NOT GLOB '*[^A-Za-z0-9_-]*'),
    node         TEXT    NOT NULL CHECK (typeof(node) = 'text'
                                         AND length(node) BETWEEN 1 AND 97
                                         AND instr(node, char(0)) = 0
                                         AND node NOT GLOB '*[^!-~]*'),
    epoch        INTEGER NULL CHECK (epoch IS NULL
                                     OR (typeof(epoch) = 'integer' AND epoch >= 0)),
    certified_by TEXT    NOT NULL CHECK (typeof(certified_by) = 'text'
                                         AND length(certified_by) BETWEEN 1 AND 64
                                         AND instr(certified_by, char(0)) = 0
                                         AND certified_by NOT GLOB '*[^A-Za-z0-9_-]*'),
    not_before   INTEGER NOT NULL CHECK (typeof(not_before) = 'integer' AND not_before >= 0),
    not_after    INTEGER NOT NULL CHECK (typeof(not_after) = 'integer'),
    verify_until INTEGER NOT NULL CHECK (typeof(verify_until) = 'integer'
                                         AND verify_until <= 253402300799),
    certificate  TEXT    NOT NULL CHECK (typeof(certificate) = 'text'
                                         AND length(CAST(certificate AS BLOB)) <= 4096
                                         AND instr(certificate, char(0)) = 0
                                         AND CASE WHEN json_valid(certificate)
                                             THEN json_type(certificate) = 'object' ELSE 0 END),
    created_at   TEXT    NOT NULL CHECK (instr(created_at, char(0)) = 0 AND "#,
    rfc3339_check!("created_at"),
    r#"),
    withdrawn_at TEXT    NULL CHECK (withdrawn_at IS NULL OR (instr(withdrawn_at, char(0)) = 0 AND "#,
    rfc3339_check!("withdrawn_at"),
    r#")),
    PRIMARY KEY (tenant, kid),
    CHECK (not_after > not_before),
    CHECK (verify_until >= not_after)
) WITHOUT ROWID;
CREATE INDEX delegated_keys_in_force_idx ON delegated_keys (tenant, verify_until);
CREATE TRIGGER delegated_keys_once BEFORE INSERT ON delegated_keys
WHEN EXISTS (SELECT 1 FROM delegated_keys d WHERE d.tenant = NEW.tenant AND d.kid = NEW.kid)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: the row of a delegated key is written once');
END;
CREATE TRIGGER delegated_keys_no_delete BEFORE DELETE ON delegated_keys BEGIN
    SELECT RAISE(ABORT, 'attenuo: delegated_keys rows are never deleted');
END;
CREATE TRIGGER delegated_keys_update BEFORE UPDATE ON delegated_keys BEGIN
    SELECT RAISE(ABORT, 'attenuo: only withdrawn_at of a delegated key changes')
        WHERE NEW.tenant IS NOT OLD.tenant OR NEW.kid IS NOT OLD.kid
           OR NEW.node IS NOT OLD.node OR NEW.epoch IS NOT OLD.epoch
           OR NEW.certified_by IS NOT OLD.certified_by
           OR NEW.not_before IS NOT OLD.not_before OR NEW.not_after IS NOT OLD.not_after
           OR NEW.verify_until IS NOT OLD.verify_until
           OR NEW.certificate IS NOT OLD.certificate OR NEW.created_at IS NOT OLD.created_at;
    SELECT RAISE(ABORT, 'attenuo: a delegated key is withdrawn; withdrawn_at never changes')
        WHERE OLD.withdrawn_at IS NOT NULL AND NEW.withdrawn_at IS NOT OLD.withdrawn_at;
END;
"#
);

/// The migration of the delegated token keys (ADR-0041 section 2), as Postgres's of the same
/// version: [`DELEGATED_KEYS_TABLE`], empty. No server writes it yet.
fn v23_delegated_keys(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(DELEGATED_KEYS_TABLE)?;
    Ok(())
}

/// Migration 24: `tenant_audit_admin_idx`, the allowed admin records of each tenant's chain by
/// tool, for the read of the last one that retired a tenant's name or served it again
/// ([`crate::names`]): most chains have none, and without the index a read finds that out only
/// at the end of the chain. The tool is that of the column, which in a sealed chain is a keyed
/// tag. An append of any other record does not touch the index. A statement
/// that shall use it names both conditions as they stand here, and the index.
fn v24_admin_index(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "CREATE INDEX tenant_audit_admin_idx ON tenant_audit(tenant, tool, seq)
             WHERE kind = 'admin' AND decision = 'allow';",
    )?;
    Ok(())
}

/// `key_history` holds one row per event of a key, `(tenant, n)`, for every tenant and the
/// platform, which has an audit chain of its own. The forms are those of
/// [`KeyHistoryRow::check`](crate::key_history::KeyHistoryRow::check); that `kid` is the digest of
/// `public_key` is checked there only, since SQLite has no SHA-256. `source` is held to its form
/// and not to a list, so that a new key service needs no schema step; a new event does.
///
/// A row is only added: every update and delete is refused, and an insert whose `n` is not one
/// more than the tenant's highest, so also a `REPLACE` of a row, for which SQLite runs no
/// delete trigger. On SQLite a writer of the file can do all of that itself; the triggers stop
/// mistakes. The table is `WITHOUT ROWID`.
const KEY_HISTORY_TABLE: &str = r#"
CREATE TABLE key_history (
    tenant      TEXT    NOT NULL CHECK (typeof(tenant) = 'text'
                                        AND length(tenant) BETWEEN 1 AND 40
                                        AND tenant GLOB '[a-z]*'
                                        AND tenant NOT GLOB '*[^a-z0-9-]*'
                                        AND instr(tenant, char(0)) = 0),
    n           INTEGER NOT NULL CHECK (typeof(n) = 'integer'
                                        AND n BETWEEN 1 AND 10000),
    event       TEXT    NOT NULL CHECK (event IN ('audit', 'audit_before', 'audit_dropped',
                                                  'tokens_direct', 'tokens_delegated')),
    kid         TEXT    NOT NULL CHECK (typeof(kid) = 'text'
                                        AND length(kid) BETWEEN 1 AND 64
                                        AND instr(kid, char(0)) = 0
                                        AND kid NOT GLOB '*[^A-Za-z0-9_-]*'),
    public_key  BLOB    NOT NULL CHECK (typeof(public_key) = 'blob'
                                        AND length(public_key) = 32),
    source      TEXT    NOT NULL CHECK (typeof(source) = 'text'
                                        AND length(source) BETWEEN 1 AND 32
                                        AND instr(source, char(0)) = 0
                                        AND source NOT GLOB '*[^a-z0-9_]*'),
    at          INTEGER NOT NULL CHECK (typeof(at) = 'integer'
                                        AND at BETWEEN 0 AND 253402300799),
    longest     INTEGER NULL CHECK (longest IS NULL
                                    OR (typeof(longest) = 'integer'
                                        AND longest BETWEEN 1 AND 253402300799)),
    first_known INTEGER NOT NULL CHECK (typeof(first_known) = 'integer'
                                        AND first_known IN (0, 1)),
    epoch       INTEGER NULL CHECK (epoch IS NULL
                                    OR (typeof(epoch) = 'integer' AND epoch >= 0)),
    PRIMARY KEY (tenant, n),
    CHECK ((longest IS NOT NULL) = (event IN ('tokens_direct', 'tokens_delegated'))),
    CHECK (source <> 'file' OR event NOT IN ('audit_before', 'audit_dropped'))
) WITHOUT ROWID;
CREATE TRIGGER key_history_next BEFORE INSERT ON key_history
WHEN NEW.n IS NOT (SELECT coalesce(max(h.n), 0) + 1 FROM key_history h WHERE h.tenant = NEW.tenant)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a row of the key history is not the next one');
END;
CREATE TRIGGER key_history_no_update BEFORE UPDATE ON key_history BEGIN
    SELECT RAISE(ABORT, 'attenuo: key_history rows are only added');
END;
CREATE TRIGGER key_history_no_delete BEFORE DELETE ON key_history BEGIN
    SELECT RAISE(ABORT, 'attenuo: key_history rows are only added');
END;
"#;

/// The migration of the key history, as Postgres's of the same version: [`KEY_HISTORY_TABLE`],
/// empty. No server writes it yet.
fn key_history_table(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(KEY_HISTORY_TABLE)?;
    Ok(())
}

/// `user_connections` holds the credential of each user's sign-in at a provider, for every tenant
/// but the platform ([`crate::user_connections`]). `user_tag`, `user_info` and `credential` are
/// sealed: a text there that has not the form of a tag, or does not start as an envelope does, is
/// not stored. Their limits are what the largest token, the largest data and the longest user
/// come to once sealed.
///
/// A row says for its whole life whose it is. An update may change the credential, the state and
/// the time of the change, counts the version up by one, and is refused once the user has to sign
/// in again: such a row is only deleted. As for `encryption_state`, an insert that would take the
/// place of a row is refused before SQLite resolves the conflict. `position` is the order of the
/// sign-ins and is never given twice. On SQLite a writer of the file can do all of that itself;
/// the triggers stop mistakes.
const USER_CONNECTIONS_TABLE: &str = concat!(
    r#"
CREATE TABLE user_connections (
    tenant     TEXT    NOT NULL CHECK (typeof(tenant) = 'text'
                                       AND length(tenant) BETWEEN 1 AND 40
                                       AND tenant GLOB '[a-z]*'
                                       AND tenant NOT GLOB '*[^a-z0-9-]*'
                                       AND instr(tenant, char(0)) = 0
                                       AND tenant <> 'platform'),
    id         TEXT    NOT NULL CHECK (typeof(id) = 'text' AND length(id) = 32
                                       AND instr(id, char(0)) = 0
                                       AND id NOT GLOB '*[^0-9a-f]*'),
    provider   TEXT    NOT NULL CHECK (typeof(provider) = 'text'
                                       AND length(provider) BETWEEN 1 AND 64
                                       AND instr(provider, char(0)) = 0
                                       AND provider NOT GLOB '*[^A-Za-z0-9_-]*'),
    user_tag   TEXT    NOT NULL CHECK (typeof(user_tag) = 'text' AND length(user_tag) = 35
                                       AND instr(user_tag, char(0)) = 0
                                       AND substr(user_tag, 1, 3) = 't1:'
                                       AND substr(user_tag, 4) NOT GLOB '*[^0-9a-f]*'),
    user_info  TEXT    NOT NULL CHECK (typeof(user_info) = 'text'
                                       AND length(CAST(user_info AS BLOB)) <= 8192
                                       AND instr(user_info, char(0)) = 0
                                       AND substr(user_info, 1, 7) = '{"ct":"'),
    credential TEXT    NULL CHECK (credential IS NULL
                                   OR (typeof(credential) = 'text'
                                       AND length(CAST(credential AS BLOB)) <= 65536
                                       AND instr(credential, char(0)) = 0
                                       AND substr(credential, 1, 7) = '{"ct":"')),
    state      TEXT    NOT NULL CHECK (state IN ('connected', 'sign_in_needed')),
    version    INTEGER NOT NULL CHECK (typeof(version) = 'integer' AND version >= 1),
    created_at TEXT    NOT NULL CHECK (instr(created_at, char(0)) = 0 AND "#,
    rfc3339_check!("created_at"),
    r#"),
    updated_at TEXT    NOT NULL CHECK (instr(updated_at, char(0)) = 0 AND "#,
    rfc3339_check!("updated_at"),
    r#"),
    position   INTEGER PRIMARY KEY AUTOINCREMENT CHECK (position > 0),
    UNIQUE (tenant, id),
    UNIQUE (tenant, user_tag, provider),
    CHECK ((state = 'connected') = (credential IS NOT NULL))
);
CREATE INDEX user_connections_provider_idx ON user_connections (tenant, provider, id);
CREATE TRIGGER user_connections_insert BEFORE INSERT ON user_connections BEGIN
    SELECT RAISE(ABORT, 'attenuo: a user connection is not written over')
        WHERE EXISTS (SELECT 1 FROM user_connections c WHERE c.position = NEW.position
                      OR (c.tenant = NEW.tenant AND c.id = NEW.id)
                      OR (c.tenant = NEW.tenant AND c.user_tag = NEW.user_tag
                          AND c.provider = NEW.provider));
    SELECT RAISE(ABORT, 'attenuo: a user connection begins connected and at version 1')
        WHERE NEW.version IS NOT 1 OR NEW.state IS NOT 'connected';
END;
CREATE TRIGGER user_connections_update BEFORE UPDATE ON user_connections BEGIN
    SELECT RAISE(ABORT, 'attenuo: whose a user connection is never changes')
        WHERE NEW.tenant IS NOT OLD.tenant OR NEW.id IS NOT OLD.id
           OR NEW.provider IS NOT OLD.provider OR NEW.user_tag IS NOT OLD.user_tag
           OR NEW.user_info IS NOT OLD.user_info OR NEW.created_at IS NOT OLD.created_at
           OR NEW.position IS NOT OLD.position;
    SELECT RAISE(ABORT, 'attenuo: the version of a user connection goes up by one')
        WHERE NEW.version IS NOT OLD.version + 1;
    SELECT RAISE(ABORT, 'attenuo: a user connection that needs a sign-in is only deleted')
        WHERE OLD.state IS NOT 'connected';
END;
"#
);

/// The migration of the connections of users (ADR-0046 section 8), as Postgres's of the same
/// version: [`USER_CONNECTIONS_TABLE`], empty. No server writes it yet.
fn user_connections(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(USER_CONNECTIONS_TABLE)?;
    Ok(())
}

/// The file's `min_reader_version` (`audit_meta`), read on `conn`: the record format gate of
/// an append.
///
/// # Errors
///
/// A database fault, or [`AuditError::Storage`] for a value that is missing or not a version
/// (migration 18 writes it, and its triggers keep it).
pub(super) fn min_reader_version(conn: &Connection) -> Result<u32, AuditError> {
    let value = read_reader_version(conn)?;
    value
        .as_deref()
        .and_then(crate::log::parse_reader_version)
        .ok_or_else(|| {
            AuditError::Storage(
                "audit_meta min_reader_version is missing or not a version: the file was \
                 changed outside attenuo"
                    .into(),
            )
        })
}

fn read_reader_version(conn: &Connection) -> Result<Option<String>, AuditError> {
    if !table_exists(conn, "audit_meta")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT CAST(value AS TEXT) FROM audit_meta WHERE key = 'min_reader_version'",
            [],
            |r| r.get(0),
        )
        .optional()?)
}

/// Refuse a file whose `min_reader_version` is above `reader` (the record format the opening
/// build reads: [`READER_VERSION`](crate::READER_VERSION)), or missing on a file at schema 18
/// or later. Every open of a file calls this next to [`check_entry_hash`]: the audit log, the
/// backup, the compaction and the import's source. Nothing is written.
///
/// # Errors
///
/// [`AuditError::Storage`], saying what was found.
pub(super) fn check_reader_version(conn: &Connection, reader: u32) -> Result<(), AuditError> {
    crate::log::check_reader_version(read_reader_version(conn)?.as_deref(), reader)
}

/// The SQL of [`undo_user_connections_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_user_connections {
    () => {
        "DROP TABLE user_connections; "
    };
}

/// The SQL of [`undo_key_history_sql`]; the table of the connections of users goes first.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_key_history {
    () => {
        concat!(undo_user_connections!(), "DROP TABLE key_history; ")
    };
}

/// The SQL of [`undo_left_out_sql`]; the key history, a later step, goes first.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_left_out {
    () => {
        concat!(
            undo_key_history!(),
            "ALTER TABLE approvals DROP COLUMN args_left_out; \
         ALTER TABLE approvals DROP COLUMN index_incomplete; \
         ALTER TABLE run_labels DROP COLUMN left_out; "
        )
    };
}

/// The SQL of [`undo_sign_ins_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_sign_ins {
    () => {
        concat!(
            undo_left_out!(),
            "DROP TABLE console_used_sign_ins; \
         ALTER TABLE console_scim_state DROP COLUMN cancel_counter; \
         CREATE TABLE console_logins ( \
             state_sha256   BLOB    PRIMARY KEY CHECK (length(state_sha256) = 32), \
             binding_sha256 BLOB    NOT NULL CHECK (length(binding_sha256) = 32), \
             client         TEXT    NOT NULL, \
             created_at     INTEGER NOT NULL, \
             expires_at     INTEGER NOT NULL \
         ) WITHOUT ROWID; \
         ALTER TABLE console_logins ADD COLUMN started_at_change INTEGER NOT NULL DEFAULT 0; \
         CREATE INDEX console_logins_client_idx ON console_logins(client, created_at); \
         CREATE INDEX console_logins_expiry_idx ON console_logins(expires_at); "
        )
    };
}

/// The SQL of [`undo_delegated_keys_sql`]; those of the notes of deliveries and the index
/// of migration 24 go first.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_delegated_keys {
    () => {
        concat!(
            undo_sign_ins!(),
            "DROP TABLE sink_notes; DROP INDEX tenant_audit_admin_idx; DROP TABLE delegated_keys; "
        )
    };
}

/// The SQL of [`undo_console_accounts_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_console_accounts {
    () => {
        concat!(
            undo_delegated_keys!(),
            "DROP TABLE console_scim_state; DROP TABLE console_group_members; \
             DROP TABLE console_groups; DROP TABLE console_accounts; \
             DROP INDEX console_sessions_account_idx; \
             ALTER TABLE console_sessions DROP COLUMN client_id; \
             ALTER TABLE console_sessions DROP COLUMN external_id; \
             ALTER TABLE console_logins DROP COLUMN started_at_change; "
        )
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to the version before the
/// migration of the connections of users: its table dropped, with its triggers. The other `undo_`
/// SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_user_connections_sql() -> &'static str {
    undo_user_connections!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to the version before the
/// key history: its table dropped, with its triggers, after what [`undo_user_connections_sql`]
/// drops. The other `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_key_history_sql() -> &'static str {
    undo_key_history!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to the version before the
/// step that says what a span index lacks: its three columns dropped. The other `undo_` SQL of
/// this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_left_out_sql() -> &'static str {
    undo_left_out!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to the tables of the
/// version before the step of console sign-ins without a row: `console_logins`, empty, is back.
/// The other `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_sign_ins_sql() -> &'static str {
    undo_sign_ins!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 22, before
/// the migration of the delegated token keys: its table dropped, with its index and triggers.
/// The other `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_delegated_keys_sql() -> &'static str {
    undo_delegated_keys!()
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 21, before
/// migration 22 (after [`undo_delegated_keys_sql`]): the account and group tables dropped with
/// their rows, and the columns it added to the console tables. The other `undo_` SQL of this
/// module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_console_accounts_sql() -> &'static str {
    undo_console_accounts!()
}

/// The SQL of [`undo_customer_keys_sql`] but for the export cursor tables: the encryption
/// tables dropped, `entry_hash_sealed` deleted, the record id indexes not unique.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_customer_keys_tables {
    () => {
        "DROP TRIGGER IF EXISTS audit_sealed_form; DROP TRIGGER IF EXISTS tenant_audit_sealed_form;
         DROP TABLE encryption_keys; DROP TABLE encryption_state; DROP TABLE encryption_forget;
         DELETE FROM audit_meta WHERE key = 'entry_hash_sealed';
         DROP INDEX audit_record_id_idx;
         CREATE INDEX audit_record_id_idx ON audit(CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END);
         DROP INDEX tenant_audit_record_id_idx;
         CREATE INDEX tenant_audit_record_id_idx ON tenant_audit
             (tenant, CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END);"
    };
}

/// The SQL of [`undo_customer_keys_sql`] for `audit_export_cursors`.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_audit_cursors_wrapped {
    () => {
        "CREATE TABLE audit_export_cursors_v20 (
             name              TEXT PRIMARY KEY,
             delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
             delivered_hash    TEXT NULL,
             last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
             inflight_through  INTEGER NULL,
             pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
             dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
             last_drop_from    INTEGER NULL,
             last_drop_through INTEGER NULL,
             last_drop_at      TEXT NULL,
             max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
             active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
             delivered_at      TEXT NULL,
             created_at        TEXT NOT NULL,
             blind_key         BLOB NOT NULL CHECK (length(blind_key) = 32)
         );
         INSERT INTO audit_export_cursors_v20 SELECT name, delivered_seq, delivered_hash,
             last_sent_seq, inflight_through, pending_dropped, dropped_total, last_drop_from,
             last_drop_through, last_drop_at, max_lag_records, active, delivered_at, created_at,
             blind_key FROM audit_export_cursors ORDER BY rowid;
         DROP TABLE audit_export_cursors;
         ALTER TABLE audit_export_cursors_v20 RENAME TO audit_export_cursors;"
    };
}

/// The SQL of [`undo_customer_keys_sql`] for `tenant_export_cursors`.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenant_cursors_wrapped {
    () => {
        "CREATE TABLE tenant_export_cursors_v20 (
             tenant            TEXT    NOT NULL,
             name              TEXT    NOT NULL,
             delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
             delivered_hash    TEXT NULL,
             last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
             inflight_through  INTEGER NULL,
             pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
             dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
             last_drop_from    INTEGER NULL,
             last_drop_through INTEGER NULL,
             last_drop_at      TEXT NULL,
             max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
             active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
             delivered_at      TEXT NULL,
             created_at        TEXT NOT NULL,
             blind_key         BLOB NOT NULL CHECK (length(blind_key) = 32),
             PRIMARY KEY (tenant, name)
         );
         INSERT INTO tenant_export_cursors_v20 SELECT tenant, name, delivered_seq,
             delivered_hash, last_sent_seq, inflight_through, pending_dropped, dropped_total,
             last_drop_from, last_drop_through, last_drop_at, max_lag_records, active,
             delivered_at, created_at, blind_key FROM tenant_export_cursors ORDER BY rowid;
         DROP TABLE tenant_export_cursors;
         ALTER TABLE tenant_export_cursors_v20 RENAME TO tenant_export_cursors;"
    };
}

/// The SQL of [`undo_customer_keys_sql`]: the file as migration 20 left it.
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_customer_keys {
    () => {
        concat!(
            undo_console_accounts!(),
            undo_customer_keys_tables!(),
            " ",
            undo_audit_cursors_wrapped!(),
            " ",
            undo_tenant_cursors_wrapped!()
        )
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 20, before
/// migration 21 (after [`undo_console_accounts_sql`]): the encryption tables dropped,
/// `entry_hash_sealed` deleted, the record id indexes made again not unique, and the export
/// cursor tables made again without `blind_key_wrapped`, their rows copied (it fails on a
/// cursor whose blind key is wrapped).
/// The other `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_customer_keys_sql() -> &'static str {
    undo_customer_keys!()
}

/// The SQL of [`undo_imported_chains_sql`]: `chain_meta` and its guards as migrations 14, 15
/// and 18 left them, after [`undo_customer_keys_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_imported_chains {
    () => {
        concat!(undo_customer_keys!(), "DROP TRIGGER tenant_audit_chain; DROP TRIGGER tenant_checkpoints_insert; \
         DROP TRIGGER tenant_audit_anchors_insert; DROP TRIGGER chain_meta_no_change; \
         DROP TRIGGER chain_meta_no_delete; DROP TRIGGER chain_meta_once; \
         DROP TRIGGER tenant_checkpoints_once; DROP TRIGGER tenant_audit_entry_hash_once; \
         DROP TRIGGER tenant_audit_anchors_prune_once; DROP TRIGGER tenant_audit_format_gate;
         CREATE TABLE chain_meta_v18 (
             tenant          TEXT    NOT NULL PRIMARY KEY
                             CHECK (length(tenant) BETWEEN 1 AND 40 AND tenant <> 'default'
                                    AND tenant NOT GLOB '*[^a-z0-9-]*'),
             genesis_version INTEGER NOT NULL CHECK (genesis_version = 2),
             v2_from_seq     INTEGER NOT NULL CHECK (v2_from_seq = 1),
             genesis_hash    TEXT    NOT NULL CHECK (length(genesis_hash) = 64)
         ) WITHOUT ROWID;
         INSERT INTO chain_meta_v18 SELECT tenant, genesis_version, v2_from_seq, genesis_hash
             FROM chain_meta;
         DROP TABLE chain_meta;
         ALTER TABLE chain_meta_v18 RENAME TO chain_meta;
         CREATE TRIGGER chain_meta_no_change BEFORE UPDATE ON chain_meta BEGIN
             SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never changed');
         END;
         CREATE TRIGGER chain_meta_no_delete BEFORE DELETE ON chain_meta BEGIN
             SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never deleted');
         END;
         CREATE TRIGGER chain_meta_once BEFORE INSERT ON chain_meta
         WHEN EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant)
         BEGIN
             SELECT RAISE(ABORT, 'attenuo: a tenant''s chain_meta row is written once and never replaced')
                 WHERE NOT EXISTS (SELECT 1 FROM chain_meta m
                                   WHERE m.tenant = NEW.tenant
                                     AND m.genesis_version IS NEW.genesis_version
                                     AND m.v2_from_seq IS NEW.v2_from_seq
                                     AND m.genesis_hash IS NEW.genesis_hash);
             SELECT RAISE(IGNORE);
         END;
         CREATE TRIGGER tenant_audit_chain BEFORE INSERT ON tenant_audit BEGIN
             SELECT RAISE(ABORT, 'attenuo: a tenant chain row needs its chain_meta row')
                 WHERE NOT EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant);
             SELECT RAISE(ABORT, 'attenuo: a tenant chain row is not the next seq of its tenant')
                 WHERE NEW.seq IS NOT (SELECT COALESCE(MAX(a.seq), 0) + 1 FROM tenant_audit a
                                       WHERE a.tenant = NEW.tenant);
             SELECT RAISE(ABORT, 'attenuo: a tenant chain row does not link to the row before it')
                 WHERE NEW.prev_hash IS NOT (CASE WHEN NEW.seq = 1
                     THEN (SELECT m.genesis_hash FROM chain_meta m WHERE m.tenant = NEW.tenant)
                     ELSE (SELECT a.entry_hash FROM tenant_audit a
                           WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1) END);
             SELECT RAISE(ABORT, 'attenuo: a tenant chain row names another tenant in its record')
                 WHERE NOT json_valid(NEW.record_json)
                    OR json_extract(NEW.record_json, '$.tenant') IS NOT NEW.tenant;
         END;
         CREATE TRIGGER tenant_checkpoints_insert BEFORE INSERT ON tenant_checkpoints BEGIN
             SELECT RAISE(ABORT, 'attenuo: a tenant checkpoint names another hash than the row there')
                 WHERE NEW.head_hash IS NOT (CASE
                     WHEN NEW.seq = 0 AND NOT EXISTS (SELECT 1 FROM tenant_audit a
                                                      WHERE a.tenant = NEW.tenant)
                     THEN (SELECT m.genesis_hash FROM chain_meta m WHERE m.tenant = NEW.tenant)
                     ELSE (SELECT a.entry_hash FROM tenant_audit a
                           WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq) END);
         END;
         CREATE TRIGGER tenant_checkpoints_once BEFORE INSERT ON tenant_checkpoints
         WHEN EXISTS (SELECT 1 FROM tenant_checkpoints c WHERE c.tenant = NEW.tenant AND c.seq = NEW.seq)
         BEGIN
             SELECT RAISE(IGNORE);
         END;
         CREATE TRIGGER tenant_audit_anchors_insert BEFORE INSERT ON tenant_audit_anchors BEGIN
             SELECT RAISE(ABORT, 'attenuo: an anchor is stored as deleting and not shipped')
                 WHERE NEW.state IS NOT 'deleting' OR NEW.shipped_at IS NOT NULL;
             SELECT RAISE(ABORT, 'attenuo: an anchor''s prune record is its tenant''s head')
                 WHERE NOT EXISTS (SELECT 1 FROM tenant_audit a
                                   WHERE a.tenant = NEW.tenant AND a.seq = NEW.prune_seq
                                     AND a.entry_hash = NEW.prune_entry_hash)
                    OR NEW.prune_seq IS NOT (SELECT MAX(a.seq) FROM tenant_audit a
                                             WHERE a.tenant = NEW.tenant);
             SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is past the newest anchor and below its prune record, and names the newest anchor as the previous one')
                 WHERE NEW.through_seq >= NEW.prune_seq
                    OR NEW.through_seq <= COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                                    WHERE n.tenant = NEW.tenant), 0)
                    OR NEW.previous_through_seq IS NOT (SELECT MAX(n.through_seq)
                                                        FROM tenant_audit_anchors n
                                                        WHERE n.tenant = NEW.tenant);
             SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash')
                 WHERE NEW.through_hash IS NOT (SELECT a.entry_hash FROM tenant_audit a
                                                WHERE a.tenant = NEW.tenant AND a.seq = NEW.through_seq)
                    OR NEW.through_hash IS NOT (SELECT c.head_hash FROM tenant_checkpoints c
                                                WHERE c.tenant = NEW.tenant AND c.seq = NEW.through_seq);
         END;
         CREATE TRIGGER tenant_audit_entry_hash_once BEFORE INSERT ON tenant_audit
         WHEN EXISTS (SELECT 1 FROM tenant_audit a
                      WHERE a.tenant = NEW.tenant AND a.entry_hash = NEW.entry_hash)
         BEGIN
             SELECT RAISE(ABORT, 'attenuo: a tenant chain row repeats an entry hash of its tenant');
         END;
         CREATE TRIGGER tenant_audit_anchors_prune_once BEFORE INSERT ON tenant_audit_anchors
         WHEN EXISTS (SELECT 1 FROM tenant_audit_anchors n
                      WHERE n.tenant = NEW.tenant AND n.prune_seq = NEW.prune_seq)
         BEGIN
             SELECT RAISE(ABORT, 'attenuo: an anchor repeats a prune record of its tenant');
         END;
         CREATE TRIGGER tenant_audit_format_gate BEFORE INSERT ON tenant_audit
         WHEN json_valid(NEW.record_json)
          AND (COALESCE(json_type(NEW.record_json, '$.tenancy'), 'null') IS NOT 'null'
               OR COALESCE(json_type(NEW.record_json, '$.access'), 'null') IS NOT 'null')
          AND COALESCE((SELECT CAST(m.value AS INTEGER) FROM audit_meta m
                        WHERE m.key = 'min_reader_version'), 1) < 2
         BEGIN
             SELECT RAISE(ABORT, 'attenuo: a record of format 2 needs min_reader_version 2');
         END; ")
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 18, before
/// migration 19 (`chain_meta` made again without `base_seq`, with the checks and guards of
/// migrations 14, 15 and 18), so that a test can make a file of version 18 from a new one. It
/// fails on a file that holds an imported chain. The guards of migration 18 on the tables
/// whose guards of migrations 14 and 15 it makes again are made again after them, so each
/// table's triggers are in the order of a file that never had migration 19: SQLite runs the
/// `BEFORE` triggers of a table newest first, and two guards of one table can depend on which
/// runs first. The other `undo_` SQL of this module, which go
/// back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_imported_chains_sql() -> &'static str {
    undo_imported_chains!()
}

/// The SQL of [`undo_tenancy_gate_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenancy_gate {
    () => {
        concat!(undo_imported_chains!(), "DROP TABLE tenant_names; DROP TRIGGER audit_meta_markers_insert; \
         DROP TRIGGER audit_meta_markers_update; DROP TRIGGER audit_meta_markers_delete; \
         DROP TRIGGER audit_meta_rowid_insert; DROP TRIGGER audit_meta_rowid_update; \
         DROP TRIGGER audit_meta_rowid_positive; DROP TRIGGER chain_meta_once; DROP TRIGGER tenant_audit_entry_hash_once; \
         DROP TRIGGER tenant_checkpoints_once; DROP TRIGGER tenant_audit_anchors_prune_once; \
         DROP TRIGGER audit_format_gate; DROP TRIGGER tenant_audit_format_gate; \
         DELETE FROM audit_meta WHERE key = 'min_reader_version'; ")
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 17, before
/// migration 18 (after [`undo_imported_chains_sql`]: `tenant_names` and the triggers of
/// `audit_meta` dropped, and its `min_reader_version` deleted), so that a test can make a file of version 17 from a new
/// one. The other `undo_` SQL of this module, which go back further, do this first.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_tenancy_gate_sql() -> &'static str {
    undo_tenancy_gate!()
}

/// The SQL of [`undo_tenant_notify_sql`].
#[cfg(any(test, feature = "testing"))]
macro_rules! undo_tenant_notify {
    () => {
        concat!(
            undo_tenancy_gate!(),
            "DROP TABLE tenant_export_cursors; ALTER TABLE notice_outbox DROP COLUMN tenant; "
        )
    };
}

/// Tests only (`testing` feature): SQL that takes a current file back to version 16, before
/// migration 17 (after [`undo_tenancy_gate_sql`]: `tenant_export_cursors` dropped, and the
/// `tenant` column of `notice_outbox`), so that a test can make a file of version 16 from a new one. The other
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
    let has_column = |table: &str, column: &str| -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
            [table, column],
            |r| r.get(0),
        )
    };
    let has = |table: &str| has_column(table, "tenant");
    // The columns of the step that says what a span index lacks, where the copy has them.
    for (table, column) in [
        ("run_labels", "left_out"),
        ("approvals", "index_incomplete"),
        ("approvals", "args_left_out"),
    ] {
        if has_column(table, column)? {
            conn.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column};"))?;
        }
    }
    // The tables of the connections of users, of the key history, of the notes of deliveries and
    // of the delegated token keys, where the copy has them.
    conn.execute_batch(
        "DROP TABLE IF EXISTS user_connections; DROP TABLE IF EXISTS key_history; \
         DROP TABLE IF EXISTS sink_notes; \
         DROP TABLE IF EXISTS delegated_keys;",
    )?;
    // Migration 21's tables, key, unique indexes and cursor columns, where the copy has them.
    if table_exists_rusqlite(conn, "encryption_keys")? {
        conn.execute_batch(undo_customer_keys_tables!())?;
        if table_exists_rusqlite(conn, "audit_export_cursors")? {
            conn.execute_batch(undo_audit_cursors_wrapped!())?;
        }
        if table_exists_rusqlite(conn, "tenant_export_cursors")? {
            conn.execute_batch(undo_tenant_cursors_wrapped!())?;
        }
    }
    // Migration 18's table, triggers and key, where the copy has them.
    conn.execute_batch(
        "DROP TABLE IF EXISTS tenant_names; \
         DROP TRIGGER IF EXISTS audit_meta_markers_insert; \
         DROP TRIGGER IF EXISTS audit_meta_markers_update; \
         DROP TRIGGER IF EXISTS audit_meta_markers_delete; \
         DROP TRIGGER IF EXISTS audit_meta_rowid_insert; \
         DROP TRIGGER IF EXISTS audit_meta_rowid_update; \
         DROP TRIGGER IF EXISTS audit_meta_rowid_positive; \
         DROP TRIGGER IF EXISTS chain_meta_once; \
         DROP TRIGGER IF EXISTS tenant_audit_entry_hash_once; \
         DROP TRIGGER IF EXISTS tenant_checkpoints_once; \
         DROP TRIGGER IF EXISTS tenant_audit_anchors_prune_once; \
         DROP TRIGGER IF EXISTS audit_format_gate; \
         DROP TRIGGER IF EXISTS tenant_audit_format_gate;",
    )?;
    if table_exists_rusqlite(conn, "audit_meta")? {
        conn.execute_batch("DELETE FROM audit_meta WHERE key = 'min_reader_version';")?;
    }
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
        "DROP TABLE IF EXISTS console_logins; DROP TABLE IF EXISTS console_sessions; \
         DROP TABLE IF EXISTS console_accounts; DROP TABLE IF EXISTS console_groups; \
         DROP TABLE IF EXISTS console_group_members; DROP TABLE IF EXISTS console_scim_state; \
         DROP TABLE IF EXISTS console_used_sign_ins;"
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

/// Whether `table` exists, as a `rusqlite` result (for the `undo_` helpers).
#[cfg(any(test, feature = "testing"))]
fn table_exists_rusqlite(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |r| r.get(0),
    )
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

    /// A build from before migration 18 (its list ends at 17) refuses a migrated file. So a
    /// build that does not check `min_reader_version` never opens a file that may hold
    /// records of a format it cannot read.
    #[test]
    fn a_build_before_migration_18_refuses_a_migrated_file() {
        a_build_ending_at_refuses_a_migrated_file(17);
    }

    fn migrated() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn).unwrap();
        conn
    }

    fn refused(conn: &Connection, sql: &str, says: &str) {
        let err = match conn.execute_batch(sql) {
            Ok(()) => panic!("{sql}: was not refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains(says), "{sql}: {err}");
    }

    fn meta(conn: &Connection, key: &str) -> Option<String> {
        conn.query_row(
            "SELECT CAST(value AS TEXT) FROM audit_meta WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    }

    /// Migration 18 writes `min_reader_version` = 1, and the file reads as version 1.
    #[test]
    fn migration_18_writes_reader_version_1() {
        let conn = migrated();
        assert_eq!(meta(&conn, "min_reader_version").as_deref(), Some("1"));
        assert_eq!(min_reader_version(&conn).unwrap(), 1);
        check_reader_version(&conn, 1).unwrap();
        assert!(object_exists(&conn, "tenant_names"));
    }

    /// The tenancy markers are written once and then never changed, renamed, replaced or
    /// deleted, `INSERT OR REPLACE` included (SQLite runs no delete trigger for the row a
    /// replace removes, so the insert trigger refuses it first).
    #[test]
    fn the_tenancy_marker_cannot_be_changed_or_deleted() {
        let conn = migrated();
        for key in ["tenancy", "tenant_import:acme"] {
            conn.execute(
                "INSERT INTO audit_meta (key, value) VALUES (?1, 'first')",
                [key],
            )
            .unwrap();
            let k = key;
            refused(
                &conn,
                &format!("INSERT INTO audit_meta (key, value) VALUES ('{k}', 'second')"),
                "written once",
            );
            refused(
                &conn,
                &format!("INSERT OR REPLACE INTO audit_meta (key, value) VALUES ('{k}', 'second')"),
                "written once",
            );
            refused(
                &conn,
                &format!("REPLACE INTO audit_meta (key, value) VALUES ('{k}', 'second')"),
                "written once",
            );
            refused(
                &conn,
                &format!("UPDATE audit_meta SET value = 'second' WHERE key = '{k}'"),
                "never changed",
            );
            refused(
                &conn,
                &format!("UPDATE audit_meta SET key = 'other' WHERE key = '{k}'"),
                "never changed",
            );
            refused(
                &conn,
                &format!("DELETE FROM audit_meta WHERE key = '{k}'"),
                "never deleted",
            );
            assert_eq!(meta(&conn, key).as_deref(), Some("first"), "{key}");
        }
        // No other key may be renamed into a marker either.
        conn.execute_batch("INSERT INTO audit_meta (key, value) VALUES ('scratch', 'x')")
            .unwrap();
        refused(
            &conn,
            "UPDATE audit_meta SET key = 'tenant_import:other' WHERE key = 'scratch'",
            "never changed",
        );
        // Nor onto a guarded key with `OR REPLACE`, which would remove the row there.
        refused(
            &conn,
            "UPDATE OR REPLACE audit_meta SET key = 'tenancy' WHERE key = 'scratch'",
            "never changed",
        );
        refused(
            &conn,
            "UPDATE OR REPLACE audit_meta SET key = 'min_reader_version' WHERE key = 'scratch'",
            "never renamed",
        );
        assert_eq!(meta(&conn, "tenancy").as_deref(), Some("first"));
        assert_eq!(meta(&conn, "min_reader_version").as_deref(), Some("1"));
    }

    /// `min_reader_version` only grows, stays a decimal integer from 1, and is never renamed,
    /// replaced or deleted.
    #[test]
    fn min_reader_version_only_grows() {
        let conn = migrated();
        for (sql, says) in [
            (
                "UPDATE audit_meta SET value = '0' WHERE key = 'min_reader_version'",
                "decimal integer",
            ),
            (
                "UPDATE audit_meta SET value = '01' WHERE key = 'min_reader_version'",
                "decimal integer",
            ),
            (
                "UPDATE audit_meta SET value = 'two' WHERE key = 'min_reader_version'",
                "decimal integer",
            ),
            (
                "UPDATE audit_meta SET value = x'32' WHERE key = 'min_reader_version'",
                "decimal integer",
            ),
            (
                "UPDATE audit_meta SET value = '1000000000' WHERE key = 'min_reader_version'",
                "decimal integer",
            ),
            (
                "UPDATE audit_meta SET key = 'min_reader' WHERE key = 'min_reader_version'",
                "never renamed",
            ),
            (
                "DELETE FROM audit_meta WHERE key = 'min_reader_version'",
                "never deleted",
            ),
            (
                "INSERT OR REPLACE INTO audit_meta (key, value) VALUES ('min_reader_version', '1')",
                "written once",
            ),
        ] {
            refused(&conn, sql, says);
        }
        conn.execute_batch("UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'")
            .unwrap();
        refused(
            &conn,
            "UPDATE audit_meta SET value = '1' WHERE key = 'min_reader_version'",
            "only grows",
        );
        assert_eq!(min_reader_version(&conn).unwrap(), 2);
        // Compared as numbers, not as text: 9 to 10 grows, 10 to 9 does not.
        conn.execute_batch(
            "UPDATE audit_meta SET value = '9' WHERE key = 'min_reader_version';
             UPDATE audit_meta SET value = '10' WHERE key = 'min_reader_version';",
        )
        .unwrap();
        refused(
            &conn,
            "UPDATE audit_meta SET value = '9' WHERE key = 'min_reader_version'",
            "only grows",
        );
        // The other keys are not guarded.
        conn.execute_batch("UPDATE audit_meta SET value = value WHERE key = 'entry_hash'")
            .unwrap();
    }

    /// A file whose `min_reader_version` is above the reader is refused, naming both, and
    /// one at schema 18 without the row is refused too.
    #[test]
    fn a_newer_min_reader_version_is_refused() {
        let conn = migrated();
        conn.execute_batch("UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'")
            .unwrap();
        let err = check_reader_version(&conn, 1).unwrap_err().to_string();
        assert!(err.contains('2') && err.contains('1'), "{err}");
        check_reader_version(&conn, 2).unwrap();

        let conn = migrated();
        conn.execute_batch(undo_tenancy_gate!()).unwrap();
        let err = check_reader_version(&conn, 1).unwrap_err().to_string();
        assert!(err.contains("min_reader_version"), "{err}");
    }

    /// `tenant_names` takes a valid name once, refuses the reserved ones, and its rows are
    /// never deleted, renamed or replaced; their state, time and record change.
    #[test]
    fn tenant_names_rows_are_kept() {
        let conn = migrated();
        conn.execute_batch(
            "INSERT INTO tenant_names VALUES ('acme', 'served', '2026-01-01T00:00:00Z', NULL)",
        )
        .unwrap();
        for bad in [
            "default",
            "platform",
            "attenuo-x",
            "Acme",
            "1acme",
            "ac_me",
            "",
        ] {
            let sql = format!(
                "INSERT INTO tenant_names VALUES ('{bad}', 'served', '2026-01-01T00:00:00Z', NULL)"
            );
            refused(&conn, &sql, "CHECK");
        }
        refused(
            &conn,
            &format!(
                "INSERT INTO tenant_names VALUES ('{}', 'served', 't', NULL)",
                "a".repeat(41)
            ),
            "CHECK",
        );
        refused(
            &conn,
            "INSERT INTO tenant_names VALUES ('beta', 'gone', 't', NULL)",
            "CHECK",
        );
        for sql in [
            "INSERT INTO tenant_names VALUES ('acme', 'retired', 't', NULL)",
            "INSERT OR REPLACE INTO tenant_names VALUES ('acme', 'retired', 't', NULL)",
        ] {
            refused(&conn, sql, "inserted once");
        }
        refused(
            &conn,
            "UPDATE tenant_names SET tenant = 'acme2' WHERE tenant = 'acme'",
            "never renamed",
        );
        refused(&conn, "DELETE FROM tenant_names", "never deleted");
        conn.execute_batch(
            "UPDATE tenant_names SET state = 'retired', changed_at = 't2', record_id = 'r' \
             WHERE tenant = 'acme'",
        )
        .unwrap();
        let state: String = conn
            .query_row("SELECT state FROM tenant_names", [], |r| r.get(0))
            .unwrap();
        assert_eq!(state, "retired");
    }

    /// A `REPLACE` through the rowid cannot remove a guarded row of `audit_meta` either: an
    /// insert that names a guarded row's rowid, or an update that moves another row onto it,
    /// is refused, and the upsert of an unguarded key (the DPoP marker) still works.
    #[test]
    fn a_guarded_row_cannot_be_replaced_through_its_rowid() {
        let conn = migrated();
        conn.execute_batch(
            "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version';
             INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'first');
             INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', 'first');
             INSERT INTO audit_meta (key, value) VALUES ('scratch', 'x');",
        )
        .unwrap();
        for key in ["min_reader_version", "tenancy", "tenant_import:acme"] {
            let at = format!("(SELECT rowid FROM audit_meta WHERE key = '{key}')");
            for sql in [
                format!("INSERT OR REPLACE INTO audit_meta (rowid, key, value) VALUES ({at}, 'zz', 'y')"),
                format!("REPLACE INTO audit_meta (rowid, key, value) VALUES ({at}, 'zz', 'y')"),
            ] {
                refused(&conn, &sql, "never replaced");
            }
            refused(
                &conn,
                &format!("UPDATE OR REPLACE audit_meta SET rowid = {at} WHERE key = 'scratch'"),
                "never change their rowid",
            );
        }
        // The attack in full: the minimum would go from 2 back to 1.
        refused(
            &conn,
            "INSERT OR REPLACE INTO audit_meta (rowid, key, value) VALUES \
             ((SELECT rowid FROM audit_meta WHERE key = 'min_reader_version'), 'zz', 'y'); \
             INSERT INTO audit_meta VALUES ('min_reader_version', '1');",
            "never replaced",
        );
        assert_eq!(meta(&conn, "min_reader_version").as_deref(), Some("2"));
        assert_eq!(meta(&conn, "tenancy").as_deref(), Some("first"));
        assert_eq!(meta(&conn, "tenant_import:acme").as_deref(), Some("first"));
        // No row moves to another rowid, guarded or not.
        refused(
            &conn,
            "UPDATE audit_meta SET rowid = rowid + 1000 WHERE key = 'scratch'",
            "never change their rowid",
        );
        for v in ["5", "6"] {
            conn.execute(
                "INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', ?1) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                [v],
            )
            .unwrap();
        }
        assert_eq!(meta(&conn, "dpop_max_iat").as_deref(), Some("6"));
    }

    /// A guarded row is never stored at a rowid below 1: before an insert that names no rowid
    /// SQLite gives `NEW.rowid` as -1, so a guarded row there would make every later insert
    /// look like a replace of it. Ordinary inserts, at any rowid, still work.
    #[test]
    fn a_guarded_row_is_never_stored_below_rowid_1() {
        let conn = migrated();
        for key in ["tenancy", "tenant_import:acme"] {
            for rowid in [-1, 0, -9] {
                refused(
                    &conn,
                    &format!(
                        "INSERT INTO audit_meta (rowid, key, value) VALUES ({rowid}, '{key}', 'x')"
                    ),
                    "stored at a rowid from 1",
                );
            }
        }
        // Unguarded rows below 1 are not the guards' business, and every later insert still
        // goes through, a marker's included.
        conn.execute_batch(
            "INSERT INTO audit_meta (rowid, key, value) VALUES (-1, 'scratch', 'x');
             INSERT INTO audit_meta (key, value) VALUES ('scratch2', 'y');
             INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'first');
             INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', '5')
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value;",
        )
        .unwrap();
        assert_eq!(meta(&conn, "tenancy").as_deref(), Some("first"));
        assert_eq!(meta(&conn, "scratch2").as_deref(), Some("y"));
        let at: i64 = conn
            .query_row(
                "SELECT rowid FROM audit_meta WHERE key = 'tenancy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(at >= 1, "{at}");
    }

    /// Keys are text: a blob spelling of a marker's key is refused, so it cannot make a second
    /// `tenancy` row next to the text one; so is a tenant name that is not text. (A number is
    /// stored as text by the column's affinity.)
    #[test]
    fn keys_and_tenant_names_are_text() {
        let conn = migrated();
        conn.execute_batch("INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'first')")
            .unwrap();
        for sql in [
            "INSERT INTO audit_meta (key, value) VALUES (CAST('tenancy' AS BLOB), 'second')",
            "INSERT INTO audit_meta (key, value) VALUES (x'00', 'second')",
        ] {
            refused(&conn, sql, "keys are text");
        }
        conn.execute_batch("INSERT INTO audit_meta (key, value) VALUES ('scratch', 'x')")
            .unwrap();
        refused(
            &conn,
            "UPDATE audit_meta SET key = CAST('tenancy' AS BLOB) WHERE key = 'scratch'",
            "keys are text",
        );
        let rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM audit_meta WHERE CAST(key AS TEXT) = 'tenancy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
        refused(
            &conn,
            "INSERT INTO tenant_names VALUES (CAST('acme' AS BLOB), 'served', 't', NULL)",
            "CHECK",
        );
    }

    /// The value check of the insert guard: where `min_reader_version` is missing (the row
    /// deleted with the guards dropped, and the guards made again), only a decimal integer
    /// from 1 can be written back.
    #[test]
    fn min_reader_version_is_inserted_only_as_a_version() {
        let conn = migrated();
        conn.execute_batch(
            "DROP TRIGGER audit_meta_markers_insert; DROP TRIGGER audit_meta_markers_update; \
             DROP TRIGGER audit_meta_markers_delete; DROP TRIGGER audit_meta_rowid_insert; \
             DROP TRIGGER audit_meta_rowid_update; DROP TRIGGER audit_meta_rowid_positive; \
             DELETE FROM audit_meta WHERE key = 'min_reader_version';",
        )
        .unwrap();
        conn.execute_batch(AUDIT_META_GUARDS).unwrap();
        for bad in ["'0'", "'01'", "'two'", "''", "'1000000000'", "x'31'"] {
            refused(
                &conn,
                &format!(
                    "INSERT INTO audit_meta (key, value) VALUES ('min_reader_version', {bad})"
                ),
                "decimal integer",
            );
        }
        conn.execute_batch(
            "INSERT INTO audit_meta (key, value) VALUES ('min_reader_version', '3')",
        )
        .unwrap();
        assert_eq!(min_reader_version(&conn).unwrap(), 3);
    }

    /// A row of a tenant's chain is not removed by a `REPLACE` on one of its keys: a second
    /// genesis is refused and the same one ignored, a second checkpoint at a seq is ignored, a
    /// repeated entry hash or prune record is refused, and every row stays as it was.
    #[test]
    fn the_tenant_chain_rows_cannot_be_replaced() {
        let conn = migrated();
        let g = "0".repeat(64);
        let h = |n: u8| format!("{n}").repeat(64);
        let row = |seq: u32, prev: &str, hash: &str| {
            format!(
                "INSERT OR REPLACE INTO tenant_audit (tenant, seq, prev_hash, entry_hash, at, \
                 decision, reason, originating_subject, agents, chain_depth, chain_digest, \
                 leases, server, tool, arguments_digest, session_id, policy_ids, record_json, \
                 kind, chain_id) VALUES ('acme', {seq}, '{prev}', '{hash}', 't', 'allow', 'r', \
                 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', \
                 '{{\"tenant\":\"acme\"}}', 'decision', NULL)"
            )
        };
        conn.execute_batch(&format!(
            "INSERT INTO chain_meta VALUES ('acme', 2, 1, '{g}', 0);
             {}; {}; {};
             INSERT INTO tenant_checkpoints VALUES ('acme', 1, '{}', 't', 'k', 'first');
             INSERT INTO tenant_checkpoints VALUES ('acme', 2, '{}', 't', 'k', 'first');
             INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
                 prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, \
                 state, shipped_at) \
                 VALUES ('acme', 1, '{}', 3, '{}', NULL, NULL, 't', 'k', 's', 'deleting', NULL);",
            row(1, &g, &h(1)),
            row(2, &h(1), &h(2)),
            row(3, &h(2), &h(3)),
            h(1),
            h(2),
            h(1),
            h(3),
        ))
        .unwrap();
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        // A second genesis is refused; the same row again is ignored, as the store's own
        // `INSERT OR IGNORE` writes it.
        refused(
            &conn,
            &format!(
                "INSERT OR REPLACE INTO chain_meta VALUES ('acme', 2, 1, '{}', 0)",
                h(9)
            ),
            "written once and never replaced",
        );
        for verb in ["INSERT OR REPLACE", "INSERT OR IGNORE"] {
            conn.execute_batch(&format!(
                "{verb} INTO chain_meta VALUES ('acme', 2, 1, '{g}', 0)"
            ))
            .unwrap();
        }
        assert_eq!(
            count(&format!(
                "SELECT count(*) FROM chain_meta WHERE tenant = 'acme' AND genesis_hash = '{g}'"
            )),
            1
        );
        // A row that repeats the first row's hash would have removed it.
        refused(&conn, &row(4, &h(3), &h(1)), "repeats an entry hash");
        assert_eq!(count("SELECT count(*) FROM tenant_audit"), 3);
        // A second checkpoint at a seq is ignored.
        conn.execute_batch(&format!(
            "INSERT OR REPLACE INTO tenant_checkpoints VALUES ('acme', 1, '{}', 't', 'k', 'second')",
            h(1)
        ))
        .unwrap();
        assert_eq!(
            count("SELECT count(*) FROM tenant_checkpoints WHERE signature = 'first'"),
            2
        );
        // An anchor that repeats the first one's prune record would have removed it.
        refused(
            &conn,
            &format!(
                "INSERT OR REPLACE INTO tenant_audit_anchors (tenant, through_seq, through_hash, \
                 prune_seq, prune_entry_hash, previous_through_seq, archive_sha256, at, kid, \
                 signature, state, shipped_at) \
                 VALUES ('acme', 2, '{}', 3, '{}', 1, NULL, 't', 'k', 's', 'deleting', NULL)",
                h(2),
                h(3)
            ),
            "repeats a prune record",
        );
        assert_eq!(
            count("SELECT count(*) FROM tenant_audit_anchors WHERE through_seq = 1"),
            1
        );
    }

    /// The record format gate in the file: a row of the default chain or of a tenant's chain
    /// whose record has `tenancy` or `access` is refused while `min_reader_version` is 1,
    /// whatever statement writes it, and taken once it is 2. A `null` member is not one.
    #[test]
    fn the_file_refuses_a_format_2_record_below_reader_version_2() {
        let conn = migrated();
        let audit = |seq: u32, json: &str| {
            format!(
                "INSERT INTO audit (seq, prev_hash, entry_hash, at, decision, reason, \
                 originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
                 arguments_digest, session_id, policy_ids, record_json, kind, chain_id) \
                 VALUES ({seq}, 'p', 'h{seq}', 't', 'allow', 'r', 's', '[]', 0, 'd', '[]', \
                 'srv', 'tool', 'ad', NULL, '[]', '{json}', 'decision', NULL)"
            )
        };
        let tenant = |seq: u32, prev: &str, json: &str| {
            format!(
                "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, at, decision, \
                 reason, originating_subject, agents, chain_depth, chain_digest, leases, \
                 server, tool, arguments_digest, session_id, policy_ids, record_json, kind, \
                 chain_id) VALUES ('acme', {seq}, '{prev}', 't{seq}', 't', 'allow', 'r', 's', \
                 '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', '{json}', 'decision', NULL)"
            )
        };
        let g = "0".repeat(64);
        conn.execute_batch(&format!(
            "INSERT INTO chain_meta VALUES ('acme', 2, 1, '{g}', 0)"
        ))
        .unwrap();
        for member in [r#""tenancy":{"step":"platform_start"}"#, r#""access":{}"#] {
            refused(
                &conn,
                &audit(1, &format!("{{{member}}}")),
                "needs min_reader_version 2",
            );
            refused(
                &conn,
                &tenant(1, &g, &format!(r#"{{"tenant":"acme",{member}}}"#)),
                "needs min_reader_version 2",
            );
        }
        // An escaped key is the same key.
        refused(
            &conn,
            &audit(1, r#"{"\u0061ccess":{}}"#),
            "needs min_reader_version 2",
        );
        // A null member, or none, is a record of format 1.
        conn.execute_batch(&audit(1, r#"{"tenancy":null}"#))
            .unwrap();
        conn.execute_batch(&tenant(1, &g, r#"{"tenant":"acme"}"#))
            .unwrap();
        conn.execute_batch("UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'")
            .unwrap();
        conn.execute_batch(&audit(2, r#"{"access":{}}"#)).unwrap();
        conn.execute_batch(&tenant(2, "t1", r#"{"tenant":"acme","access":{}}"#))
            .unwrap();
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

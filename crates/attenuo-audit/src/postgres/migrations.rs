//! Versioned schema migrations of the Postgres store, recorded in `schema_migrations`
//! (ADR-0037 section 9).
//!
//! **One list per backend, the same versions.** [`MIGRATIONS`] has one step per version of
//! the SQLite list (`sqlite/migrations.rs`), so a version names the same point in both
//! schemas; a test checks that the two lists have the same versions. A step that changes only
//! what the Postgres store does not keep yet (the audit tables, from PR 6) has nothing to do
//! here and says so. The Postgres-only tables (`schema_migrations`, the lease-prune sweep
//! state) are created by version 1.
//!
//! **Who migrates.** Only [`PostgresLeaseStore::migrate`](super::PostgresLeaseStore::migrate)
//! (for `attenuo store migrate`, PR 9, and the tests). The server never migrates Postgres:
//! [`check`] refuses a schema that is not current.
//!
//! **The gate.** Every step records `compatible_from`: the oldest build version that can still
//! run on the schema once the step ran. A build at version `s` runs on a schema at `d` when
//! `d == s`, or when `d > s` and the newest step's `compatible_from <= s`. Every step here is
//! `compatible_from` its own version (no older build runs on it): none has been shipped.

use std::time::Duration;

use super::pool::{Deadline, PgConn};
use super::{get, Tx};
use crate::error::AuditError;

/// The schema version this build writes and reads on Postgres: the last step of
/// `MIGRATIONS`, equal to [`SCHEMA_VERSION`](crate::SCHEMA_VERSION) of SQLite.
pub const POSTGRES_SCHEMA_VERSION: u32 = 10;

/// One step of the schema.
pub(crate) struct Migration {
    /// The version the schema is at once the step ran; the SQLite list's numbers.
    pub(crate) version: u32,
    /// What the step does on Postgres, one line.
    pub(crate) description: &'static str,
    /// The oldest build version that runs on the schema after this step.
    pub(crate) compatible_from: u32,
    /// The step's DDL (simple protocol), run in the migration's transaction.
    pub(crate) sql: &'static str,
}

/// What [`PostgresLeaseStore::migrate`](super::PostgresLeaseStore::migrate) found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaVersion {
    /// The schema's version now.
    pub version: u32,
    /// The version it had before this call migrated it; `None` when it was current.
    pub migrated_from: Option<u32>,
}

/// Version 1: the lease-store tables as SQLite's version 1 has them, plus what only Postgres
/// keeps in the database: the lease-prune sweep state. Every ordered walk (the retention
/// passes) uses a `pos` identity column where SQLite uses its `rowid`.
const V1: &str = r#"
CREATE TABLE leases (
    id            TEXT PRIMARY KEY,
    parent        TEXT NULL,
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT NULL,
    revoke_reason TEXT NULL,
    pos           BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE
);
CREATE INDEX leases_parent_idx ON leases (parent, pos);
CREATE TABLE lease_bindings (
    id      TEXT PRIMARY KEY,
    binding TEXT NOT NULL
);
CREATE TABLE lease_subjects (
    id      TEXT PRIMARY KEY,
    subject TEXT NOT NULL
);
CREATE INDEX lease_subjects_subject_idx ON lease_subjects (subject);
CREATE TABLE lease_sessions (
    session  TEXT NOT NULL,
    server   TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    bound_at TEXT NOT NULL,
    pos      BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    PRIMARY KEY (session, server)
);
CREATE INDEX lease_sessions_chain_idx ON lease_sessions (chain_id);
CREATE TABLE run_labels (
    chain_id    TEXT   NOT NULL,
    source      TEXT   NOT NULL,
    decision_id TEXT   NOT NULL,
    seq         BIGINT NOT NULL,
    at          TEXT   NOT NULL,
    PRIMARY KEY (chain_id, source)
);
CREATE TABLE approvals (
    id               TEXT PRIMARY KEY,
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
    untrusted_args   TEXT NULL
);
CREATE INDEX approvals_call_idx ON approvals (chain_id, call_hash, state);
CREATE TABLE budget_counters (
    lease TEXT   NOT NULL,
    cap   BIGINT NOT NULL,
    kind  TEXT   NOT NULL,
    arg   TEXT   NOT NULL,
    value TEXT   NOT NULL,
    used  BIGINT NOT NULL,
    pos   BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    PRIMARY KEY (lease, cap, kind, arg, value)
);
CREATE TABLE budget_charges (
    decision_id TEXT   NOT NULL,
    lease       TEXT   NOT NULL,
    cap         BIGINT NOT NULL,
    kind        TEXT   NOT NULL,
    arg         TEXT   NOT NULL,
    value       TEXT   NOT NULL,
    amount      BIGINT NOT NULL,
    at          TEXT   NOT NULL,
    refunded_at TEXT   NULL,
    pos         BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE
);
CREATE INDEX budget_charges_decision_idx ON budget_charges (decision_id);
CREATE INDEX budget_charges_counter_idx ON budget_charges (lease, cap, kind, arg, value);
CREATE TABLE budget_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE hop_limits (
    lease  TEXT PRIMARY KEY,
    limits TEXT NOT NULL
);
CREATE TABLE run_spans (
    chain_id TEXT   NOT NULL,
    hash     BYTEA  NOT NULL,
    seq      BIGINT NOT NULL,
    PRIMARY KEY (chain_id, hash, seq)
);
CREATE INDEX run_spans_seq_idx ON run_spans (chain_id, seq);
CREATE TABLE user_windows (
    "user"       TEXT   NOT NULL,
    window_kind  TEXT   NOT NULL,
    window_start BIGINT NOT NULL,
    tool         TEXT   NOT NULL,
    measure      TEXT   NOT NULL,
    used         BIGINT NOT NULL,
    PRIMARY KEY ("user", window_kind, window_start, tool, measure)
);
CREATE TABLE user_window_charges (
    decision_id  TEXT   NOT NULL,
    "user"       TEXT   NOT NULL,
    window_kind  TEXT   NOT NULL,
    window_start BIGINT NOT NULL,
    tool         TEXT   NOT NULL,
    measure      TEXT   NOT NULL,
    amount       BIGINT NOT NULL,
    at           TEXT   NOT NULL,
    refunded_at  TEXT   NULL,
    pos          BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE
);
CREATE INDEX user_window_charges_decision_idx ON user_window_charges (decision_id);
CREATE INDEX user_window_charges_window_idx
    ON user_window_charges ("user", window_kind, window_start, tool, measure);
CREATE TABLE notice_outbox (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id        TEXT   NOT NULL UNIQUE,
    kind            TEXT   NOT NULL,
    approval_id     TEXT   NOT NULL,
    body            BYTEA  NOT NULL,
    created_at      BIGINT NOT NULL,
    attempts        BIGINT NOT NULL DEFAULT 0,
    next_attempt_at BIGINT NULL,
    delivered_at    BIGINT NULL,
    given_up_at     BIGINT NULL
);
CREATE INDEX notice_outbox_open_idx ON notice_outbox (id)
    WHERE delivered_at IS NULL AND given_up_at IS NULL;
-- The lease-prune sweep (`StoreRetention::prune_leases`), which SQLite keeps in the memory
-- of its handle: where the window stands and the run being walked or deleted, written by the
-- passes only (one at a time, holding this row).
CREATE TABLE lease_prune_state (
    id     SMALLINT PRIMARY KEY CHECK (id = 1),
    cursor BIGINT NULL,
    sweep  TEXT   NULL
);
INSERT INTO lease_prune_state (id) VALUES (1);
-- The run a sweep carries from one pass to the next, by its top: read by `register`,
-- `register_issued`, `renew` and `revoke`, which refuse to revive a run being deleted and mark
-- a run being walked as touched.
CREATE TABLE lease_prune_runs (
    top        TEXT    PRIMARY KEY,
    top_parent TEXT    NULL,
    deleting   BOOLEAN NOT NULL,
    tainted    BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX lease_prune_runs_parent_idx ON lease_prune_runs (top_parent);
"#;

/// Every step, oldest first. Append only.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        description: "the lease store as first versioned: leases and their bindings, subjects \
                      and sessions, run labels, approvals, run-limit counters and charges, the \
                      keys (generated here), hop limits, span index, per-user windows, notice \
                      outbox; and the lease-prune sweep state, which SQLite keeps in memory",
        compatible_from: 1,
        sql: V1,
    },
    Migration {
        version: 2,
        description: "approvals get a `position` that is never reused (an identity column)",
        compatible_from: 2,
        sql:
            "ALTER TABLE approvals ADD COLUMN position BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE;",
    },
    Migration {
        version: 3,
        description: "single-use credential markers: `used_credentials` (SHA-256 of the replay \
                      key, expiry) and its expiry index",
        compatible_from: 3,
        sql: "CREATE TABLE used_credentials (key BYTEA PRIMARY KEY, expires_at BIGINT NOT NULL);
              CREATE INDEX used_credentials_expiry_idx ON used_credentials (expires_at);",
    },
    Migration {
        version: 4,
        description: "lease subjects get the originating user's `issuer` (nullable text)",
        compatible_from: 4,
        sql: "ALTER TABLE lease_subjects ADD COLUMN issuer TEXT NULL;",
    },
    Migration {
        version: 5,
        description: "audit retention anchors: nothing here, the Postgres audit tables come \
                      with its audit log (PR 6)",
        compatible_from: 5,
        sql: "",
    },
    Migration {
        version: 6,
        description: "approvals get `x5t_s256` (nullable text)",
        compatible_from: 6,
        sql: "ALTER TABLE approvals ADD COLUMN x5t_s256 TEXT NULL;",
    },
    Migration {
        version: 7,
        description: "`lease_resources`: the RFC 8707 resources of each lease whose token is \
                      bound to some (JSON list)",
        compatible_from: 7,
        sql: "CREATE TABLE lease_resources (id TEXT PRIMARY KEY, resources TEXT NOT NULL);",
    },
    Migration {
        version: 8,
        description: "`lease_cnf`: the proof-of-possession binding of the token each lease was \
                      issued for",
        compatible_from: 8,
        sql:
            "CREATE TABLE lease_cnf (id TEXT PRIMARY KEY, member TEXT NULL, thumbprint TEXT NULL);",
    },
    Migration {
        version: 9,
        description: "audit export cursors: nothing here, the Postgres audit tables come with \
                      its audit log (PR 6)",
        compatible_from: 9,
        sql: "",
    },
    Migration {
        version: 10,
        description: "`run_span_counts`: how many span-index rows each run holds, written with \
                      every write of `run_spans`, and the trigger that refuses an update of \
                      `run_spans`",
        compatible_from: 10,
        sql: "CREATE TABLE run_span_counts (
                  chain_id TEXT   PRIMARY KEY,
                  spans    BIGINT NOT NULL CHECK (spans > 0)
              );
              CREATE FUNCTION run_spans_no_update() RETURNS trigger LANGUAGE plpgsql
                  SET search_path = pg_catalog, {schema} AS $$
              BEGIN
                  RAISE EXCEPTION 'run_spans rows are never updated (run_span_counts counts them)';
              END $$;
              CREATE TRIGGER run_spans_no_update BEFORE UPDATE ON run_spans
                  FOR EACH ROW EXECUTE FUNCTION run_spans_no_update();",
    },
];

const _: () = assert!(
    MIGRATIONS[MIGRATIONS.len() - 1].version == POSTGRES_SCHEMA_VERSION,
    "POSTGRES_SCHEMA_VERSION must be the number of the last migration"
);

/// The lease-store tables the runtime role works on, granted to `attenuo_runtime` by
/// [`migrate`] when that role exists.
/// `run_spans` is granted apart, without `UPDATE`.
const RUNTIME_TABLES: &[&str] = &[
    "leases",
    "lease_bindings",
    "lease_subjects",
    "lease_sessions",
    "lease_resources",
    "lease_cnf",
    "run_labels",
    "run_span_counts",
    "approvals",
    "budget_counters",
    "budget_charges",
    "hop_limits",
    "user_windows",
    "user_window_charges",
    "used_credentials",
    "notice_outbox",
    "lease_prune_state",
    "lease_prune_runs",
];

fn key_hex() -> Result<String, AuditError> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuditError::Storage("could not generate a key".into()))?;
    Ok(hex::encode(b))
}

/// The schema's version and the newest step's `compatible_from`, or `None` when
/// `schema_migrations` is missing or empty.
fn current(tx: &mut Tx<'_>) -> Result<Option<(u32, u32)>, AuditError> {
    let exists: bool = get(
        &tx.query_one("SELECT to_regclass('schema_migrations') IS NOT NULL", &[])?,
        0,
    )?;
    if !exists {
        return Ok(None);
    }
    let row = tx.query_opt(
        "SELECT version, compatible_from FROM schema_migrations ORDER BY version DESC LIMIT 1",
        &[],
    )?;
    row.map(|r| {
        let v: i32 = get(&r, 0)?;
        let c: i32 = get(&r, 1)?;
        Ok((
            u32::try_from(v).unwrap_or(0),
            u32::try_from(c).unwrap_or(u32::MAX),
        ))
    })
    .transpose()
}

/// Whether a build at `build` runs on a schema at `found` whose newest step is
/// `compatible_from`.
pub(crate) fn runs_on(build: u32, found: u32, compatible_from: u32) -> bool {
    found == build || (found > build && compatible_from <= build)
}

/// Refuse a schema this build does not run on (see the module docs).
pub(crate) fn check(conn: &mut PgConn, deadline: Deadline) -> Result<(), AuditError> {
    let mut tx = Tx {
        conn,
        deadline,
        schema: "",
        open: false,
    };
    match current(&mut tx)? {
        None => Err(AuditError::Storage(
            "the Postgres schema is not migrated: run `attenuo store migrate` first".into(),
        )),
        Some((found, compatible_from)) => {
            if runs_on(POSTGRES_SCHEMA_VERSION, found, compatible_from) {
                Ok(())
            } else if found > POSTGRES_SCHEMA_VERSION {
                Err(AuditError::SchemaTooNew {
                    found,
                    supported: POSTGRES_SCHEMA_VERSION,
                })
            } else {
                Err(AuditError::Storage(format!(
                    "the Postgres schema is at version {found}, this build needs \
                     {POSTGRES_SCHEMA_VERSION}: run `attenuo store migrate` first"
                )))
            }
        }
    }
}

/// Bring `schema` to [`POSTGRES_SCHEMA_VERSION`] on `conn`, one transaction per step, under
/// an advisory lock so two migrations never run at once.
pub(crate) fn migrate(
    conn: &mut PgConn,
    schema: &str,
    budget: Duration,
) -> Result<SchemaVersion, AuditError> {
    debug_assert!(super::valid_schema(schema));
    let mut migrated_from = None;
    loop {
        let deadline = Deadline::after(budget);
        let mut tx = Tx {
            conn: &mut *conn,
            deadline,
            schema,
            open: true,
        };
        let step = (|| {
            tx.batch("BEGIN")?;
            tx.lock_keys([("migrate", Vec::new())])?;
            // Created only when missing: `CREATE SCHEMA IF NOT EXISTS` needs `CREATE` on the
            // database even when the schema is there, which the migration role need not have
            // (the role script creates the schema for it).
            let exists: bool = get(
                &tx.query_one("SELECT to_regnamespace($1) IS NOT NULL", &[&schema])?,
                0,
            )?;
            if !exists {
                tx.batch(&format!("CREATE SCHEMA {schema}"))?;
            }
            tx.batch(&format!("SET LOCAL search_path = {schema}"))?;
            tx.batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                     version         INTEGER PRIMARY KEY,
                     compatible_from INTEGER NOT NULL,
                     description     TEXT    NOT NULL,
                     applied_at      TIMESTAMPTZ NOT NULL DEFAULT now()
                 )",
            )?;
            let at = current(&mut tx)?.map_or(0, |(v, _)| v);
            if at > POSTGRES_SCHEMA_VERSION {
                return Err(AuditError::SchemaTooNew {
                    found: at,
                    supported: POSTGRES_SCHEMA_VERSION,
                });
            }
            let Some(m) = MIGRATIONS.iter().find(|m| m.version == at + 1) else {
                grant_runtime(&mut tx, schema)?;
                return Ok(None);
            };
            // `{schema}` in a step is the schema's name (checked: letters, digits, `_`).
            tx.batch(&m.sql.replace("{schema}", schema))?;
            if m.version == 1 {
                for name in ["value_key", "span_key", "user_key"] {
                    let value = key_hex()?;
                    tx.execute(
                        "INSERT INTO budget_meta (key, value) VALUES ($1, $2)",
                        &[&name, &value],
                    )?;
                }
            }
            let version = i32::try_from(m.version).unwrap_or(i32::MAX);
            let compatible = i32::try_from(m.compatible_from).unwrap_or(i32::MAX);
            tx.execute(
                "INSERT INTO schema_migrations (version, compatible_from, description) \
                 VALUES ($1, $2, $3)",
                &[&version, &compatible, &m.description],
            )?;
            Ok(Some(at))
        })();
        let commit = match &step {
            Ok(_) => tx.batch("COMMIT"),
            Err(_) => tx.batch("ROLLBACK"),
        };
        tx.open = false;
        let at = step?;
        commit?;
        match at {
            None => {
                return Ok(SchemaVersion {
                    version: POSTGRES_SCHEMA_VERSION,
                    migrated_from,
                })
            }
            Some(at) => {
                migrated_from.get_or_insert(at);
            }
        }
    }
}

/// Grant the lease-store tables to the group role `attenuo_runtime`, when it exists (the role
/// script made it); without it nothing is granted, and only the owner can use the tables.
fn grant_runtime(tx: &mut Tx<'_>, schema: &str) -> Result<(), AuditError> {
    let exists: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_runtime')",
            &[],
        )?,
        0,
    )?;
    if !exists {
        return Ok(());
    }
    let tables = RUNTIME_TABLES.join(", ");
    // `run_spans` rows are inserted and deleted, never updated (a trigger refuses it).
    tx.batch(&format!(
        "GRANT USAGE ON SCHEMA {schema} TO attenuo_runtime;
         GRANT SELECT, INSERT, UPDATE, DELETE ON {tables} TO attenuo_runtime;
         GRANT SELECT, INSERT, DELETE ON run_spans TO attenuo_runtime;
         REVOKE UPDATE ON run_spans FROM attenuo_runtime;
         GRANT SELECT ON budget_meta, schema_migrations TO attenuo_runtime;"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Postgres list has one step for every version of the SQLite list, and no other.
    #[test]
    fn both_lists_have_the_same_versions() {
        let sqlite: Vec<u32> = crate::sqlite::MIGRATIONS
            .iter()
            .map(|m| m.version)
            .collect();
        let postgres: Vec<u32> = MIGRATIONS.iter().map(|m| m.version).collect();
        assert_eq!(sqlite, postgres);
        assert_eq!(POSTGRES_SCHEMA_VERSION, crate::SCHEMA_VERSION);
        for m in MIGRATIONS {
            assert!(!m.description.is_empty());
            assert!(m.compatible_from <= m.version);
        }
    }

    #[test]
    fn the_gate() {
        assert!(runs_on(10, 10, 10));
        assert!(runs_on(10, 11, 10));
        assert!(!runs_on(10, 11, 11));
        assert!(!runs_on(10, 9, 9));
    }
}

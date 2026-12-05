//! Versioned schema migrations of the Postgres store, recorded in `schema_migrations`
//! (ADR-0037 section 9).
//!
//! **One list per backend, the same versions.** [`MIGRATIONS`] has one step per version of
//! the SQLite list (`sqlite/migrations.rs`), so a version names the same point in both
//! schemas; a test checks that the two lists have the same versions. The Postgres-only tables
//! (`schema_migrations`, the lease-prune sweep state, `audit_head`, `audit_pending`) are
//! created by version 1, and the triggers of the audit tables by version 5, with the anchors.
//!
//! A schema migrated by a build of PR 5 (no audit tables: its versions 5 and 9 were empty) is
//! not brought forward: no such schema was ever shipped. [`check`] refuses it, since its
//! `audit_head` is missing; drop the schema and migrate again.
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
pub const POSTGRES_SCHEMA_VERSION: u32 = 12;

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

/// Version 1: the lease-store and audit tables as SQLite's version 1 has them, plus what only
/// Postgres keeps in the database: the lease-prune sweep state, the audit head and the pending
/// records. Every ordered walk (the retention passes) uses a `pos` identity column where
/// SQLite uses its `rowid`.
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
-- The audit log (ADR-0037 section 5), as SQLite's version 1 has it, plus what only Postgres
-- keeps: `record_id` (the record's `id`, which SQLite reads with an expression index),
-- `epoch` (the leader epoch that wrote the row), and `audit_head`, the one row every append
-- locks, which names the newest seq and its hash.
CREATE TABLE audit (
    seq                 BIGINT PRIMARY KEY CHECK (seq > 0),
    prev_hash           TEXT   NOT NULL,
    entry_hash          TEXT   NOT NULL UNIQUE,
    record_id           TEXT   NOT NULL,
    at                  TEXT   NOT NULL,
    decision            TEXT   NOT NULL,
    reason              TEXT   NOT NULL,
    originating_subject TEXT   NOT NULL,
    agents              TEXT   NOT NULL,
    chain_depth         BIGINT NOT NULL,
    chain_digest        TEXT   NOT NULL,
    leases              TEXT   NOT NULL,
    server              TEXT   NOT NULL,
    tool                TEXT   NOT NULL,
    arguments_digest    TEXT   NOT NULL,
    session_id          TEXT   NULL,
    policy_ids          TEXT   NOT NULL,
    record_json         TEXT   NOT NULL,
    kind                TEXT   NOT NULL,
    chain_id            TEXT   NULL,
    epoch               BIGINT NOT NULL
);
CREATE INDEX audit_record_id_idx ON audit (record_id);
CREATE INDEX audit_subject_idx ON audit (originating_subject, seq);
CREATE INDEX audit_chain_idx ON audit (chain_digest, seq);
CREATE INDEX audit_kind_idx ON audit (kind, seq);
CREATE INDEX audit_chain_id_idx ON audit (chain_id, seq);
CREATE TABLE checkpoints (
    seq       BIGINT PRIMARY KEY CHECK (seq >= 0),
    head_hash TEXT   NOT NULL,
    at        TEXT   NOT NULL,
    kid       TEXT   NOT NULL,
    signature TEXT   NOT NULL
);
CREATE TABLE audit_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO audit_meta (key, value) VALUES
    ('entry_hash', 'attenuo-audit-entry-v2'),
    ('min_reader_version', '1');
-- The head row's `epoch` is the leader epoch of the transaction that last moved it: always
-- the epoch `cluster_epoch` had then (the head trigger of version 5 checks it). `seq_xid` is
-- the id of that transaction, set by the same trigger only; no takeover runs in it.
CREATE TABLE audit_head (
    id         SMALLINT PRIMARY KEY CHECK (id = 1),
    seq        BIGINT   NOT NULL CHECK (seq >= 0),
    entry_hash TEXT     NOT NULL,
    epoch      BIGINT   NOT NULL CHECK (epoch >= 0),
    seq_xid    XID8     NULL
);
INSERT INTO audit_head (id, seq, entry_hash, epoch)
    VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000', 0);
-- The leader fence (ADR-0037 section 2): two rows, so that a renewal never waits for a
-- writer. `cluster_epoch` names the epoch of the node that leads: only a takeover changes it,
-- every write takes it `FOR SHARE` and checks it, every fenced read checks it.
-- `cluster_lease` is the leader's lease, renewed on its own connection; `lease_until` is the
-- database's time. Both rows always name the same node and epoch when a transaction commits
-- (the triggers of version 5). Epoch 0 is nobody's: the first takeover makes epoch 1.
CREATE TABLE cluster_epoch (
    id      SMALLINT PRIMARY KEY CHECK (id = 1),
    epoch   BIGINT   NOT NULL CHECK (epoch >= 0),
    node_id TEXT     NULL
);
INSERT INTO cluster_epoch (id, epoch, node_id) VALUES (1, 0, NULL);
CREATE TABLE cluster_lease (
    id          SMALLINT    PRIMARY KEY CHECK (id = 1),
    node_id     TEXT        NULL,
    epoch       BIGINT      NOT NULL CHECK (epoch >= 0),
    lease_until TIMESTAMPTZ NOT NULL
);
INSERT INTO cluster_lease (id, node_id, epoch, lease_until) VALUES (1, NULL, 0, '-infinity');
-- What each node says of itself (plan PR 7b-2a): its role, the epoch it last saw, and the
-- digests of its files (`report`, JSON), as `cluster_node_report` writes it. A row is bound to
-- the process that made it: only a caller that knows the nonce whose SHA-256 is
-- `nonce_sha256` may change it. `last_seen` is the database's clock. Advisory: nothing
-- decides on these rows.
CREATE TABLE cluster_nodes (
    node_id      TEXT        PRIMARY KEY,
    nonce_sha256 BYTEA       NOT NULL CHECK (length(nonce_sha256) = 32),
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ NOT NULL,
    role         TEXT        NOT NULL CHECK (role IN ('leader', 'standby', 'unknown')),
    epoch        BIGINT      NOT NULL CHECK (epoch >= 0),
    report       TEXT        NOT NULL
);
-- The digests of the file sets the leader enforces (plan PR 7b-2a), one row per record:
-- written by the leader of `epoch` when it serves a new term and after each reload, signed
-- with its issuer key. Rows are only inserted, at the leader epoch now. A node that takes
-- over compares its own digests with the newest row (the highest epoch, then seq).
CREATE TABLE cluster_in_force (
    epoch       BIGINT      NOT NULL CHECK (epoch > 0),
    seq         BIGINT      NOT NULL CHECK (seq > 0),
    node_id     TEXT        NOT NULL,
    digests     TEXT        NOT NULL,
    kid         TEXT        NOT NULL,
    signature   TEXT        NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (epoch, seq)
);
-- The ceiling of each checkpoint key a keys reload dropped (plan PR 7b-2a): the highest seq
-- of a row that key signed, as the leader that dropped it found it, signed by the leader's
-- signing key (`signer_kid`). Rows are only inserted, one per key and signer, with the ceiling
-- capped at the audit head.
CREATE TABLE audit_key_ceilings (
    kid         TEXT        NOT NULL,
    signer_kid  TEXT        NOT NULL,
    public_key  BYTEA       NOT NULL CHECK (length(public_key) = 32),
    ceiling     BIGINT      NOT NULL CHECK (ceiling >= 0),
    signature   TEXT        NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (kid, signer_kid)
);
-- Pending records (ADR-0037 section 5): a revocation, refund or grant writes its record here in
-- its own transaction; the next append moves it into the chain, in id order.
CREATE TABLE audit_pending (
    id          BIGINT  GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    record_id   TEXT    NOT NULL UNIQUE,
    record_json TEXT    NOT NULL,
    slack       BOOLEAN NOT NULL,
    created_at  TEXT    NOT NULL
);
"#;

/// Version 9: the cursors of `[[audit.export]]` (ADR-0036), as SQLite's version 9 has them.
const V9: &str = r#"
CREATE TABLE audit_export_cursors (
    name              TEXT    PRIMARY KEY,
    delivered_seq     BIGINT  NOT NULL CHECK (delivered_seq >= 0),
    delivered_hash    TEXT    NULL,
    last_sent_seq     BIGINT  NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
    inflight_through  BIGINT  NULL,
    pending_dropped   BIGINT  NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
    dropped_total     BIGINT  NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
    last_drop_from    BIGINT  NULL,
    last_drop_through BIGINT  NULL,
    last_drop_at      TEXT    NULL,
    max_lag_records   BIGINT  NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
    active            BOOLEAN NOT NULL DEFAULT true,
    delivered_at      TEXT    NULL,
    created_at        TEXT    NOT NULL,
    blind_key         BYTEA   NOT NULL CHECK (length(blind_key) = 32)
);
-- A cursor moves forward only, never past the head, and keeps its name, its creation time and
-- its blind key. What the runtime role can still do to a cursor (move it forward, mark it
-- inactive) is in ADR-0037's update of PR 6.
CREATE FUNCTION audit_export_cursor_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.delivered_seq > h.head_seq THEN
        RAISE EXCEPTION 'attenuo: an export cursor is not moved past the head';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.delivered_seq < OLD.delivered_seq
        OR NEW.name IS DISTINCT FROM OLD.name OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.blind_key IS DISTINCT FROM OLD.blind_key) THEN
        RAISE EXCEPTION 'attenuo: an export cursor only moves forward';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER audit_export_cursors_guard BEFORE INSERT OR UPDATE ON audit_export_cursors
    FOR EACH ROW EXECUTE FUNCTION audit_export_cursor_guard();
"#;

/// Version 11: the tenant of every lease-store row (ADR-0039 section 7, "Columns"), as SQLite's
/// migration 11 has it.
///
/// Each table of SQLite's `TENANT_TABLES` (`sqlite/migrations.rs`), and `lease_sessions`,
/// gets `tenant TEXT NOT NULL DEFAULT 'default'`. A column
/// with a constant default is added to the catalog only (Postgres 11 and later): a row
/// written before reads as the default tenant's without being written again, so the step does
/// not rewrite these tables (`tests/postgres/migrate_tenant.rs` checks each table's file node).
/// The keys stay as they are, as on SQLite: the tables keyed by an id the server made keep
/// that key (an id is unique in the whole store) and `user_windows` keeps its digest key.
///
/// `lease_sessions` is keyed by what the agent's MCP session and the upstream are called,
/// which two tenants may share: its key becomes `(tenant, session, server)`. SQLite rebuilds
/// the table for that; Postgres swaps the key in place, which builds the new key's index (one
/// read of the table) and does not rewrite it.
///
/// `run_spans_seq_idx` is made again with `tenant` as its last column, as on SQLite, so that
/// the reads and deletes of one run's results, which now filter on the tenant, stay on the
/// index. This reads the table once to build the index; it does not rewrite the table.
///
/// The lease-prune sweep's state is kept per tenant, as SQLite keeps it per tenant in its
/// handle: `lease_prune_state` loses its single-row `id` (dropping a column does not rewrite
/// the table either) and is keyed by `tenant`; the row there becomes the default tenant's,
/// and a pass of another tenant adds that tenant's row. `lease_prune_runs` gets the column and
/// keeps its key (the run's top, a lease id).
const V11: &str = "ALTER TABLE leases ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_bindings ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_subjects ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_resources ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_cnf ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE hop_limits ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE run_labels ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE run_spans ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE run_span_counts ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE approvals ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE budget_counters ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE budget_charges ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE user_windows ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE user_window_charges ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_sessions ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_sessions DROP CONSTRAINT lease_sessions_pkey;
ALTER TABLE lease_sessions ADD PRIMARY KEY (tenant, session, server);
DROP INDEX run_spans_seq_idx;
CREATE INDEX run_spans_seq_idx ON run_spans (chain_id, seq, tenant);
ALTER TABLE lease_prune_state ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
ALTER TABLE lease_prune_state DROP COLUMN id;
ALTER TABLE lease_prune_state ADD PRIMARY KEY (tenant);
ALTER TABLE lease_prune_runs ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';";

/// Version 12: the console's sign-ins in progress and sessions (`crate::console`), as
/// SQLite's migration 12 has them, with `bytea` for the digests and `bigint` for the times.
/// New tables only. The runtime role gets `SELECT, INSERT, UPDATE, DELETE` on both
/// ([`RUNTIME_TABLES`]); the prune role nothing.
const V12: &str = "CREATE TABLE console_logins (
    state_sha256   BYTEA  PRIMARY KEY CHECK (length(state_sha256) = 32),
    binding_sha256 BYTEA  NOT NULL CHECK (length(binding_sha256) = 32),
    client         TEXT   NOT NULL,
    created_at     BIGINT NOT NULL,
    expires_at     BIGINT NOT NULL
);
CREATE INDEX console_logins_client_idx ON console_logins (client, created_at);
CREATE INDEX console_logins_expiry_idx ON console_logins (expires_at);
CREATE TABLE console_sessions (
    id_sha256   BYTEA  PRIMARY KEY CHECK (length(id_sha256) = 32),
    issuer      TEXT   NOT NULL,
    subject     TEXT   NOT NULL,
    display     TEXT   NOT NULL,
    claims      TEXT   NOT NULL,
    role        TEXT   NOT NULL,
    csrf_sha256 BYTEA  NOT NULL CHECK (length(csrf_sha256) = 32),
    auth_time   BIGINT NULL,
    acr         TEXT   NULL,
    created_at  BIGINT NOT NULL,
    last_seen   BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL
);
CREATE INDEX console_sessions_subject_idx ON console_sessions (issuer, subject, last_seen);
CREATE INDEX console_sessions_seen_idx ON console_sessions (last_seen);
CREATE INDEX console_sessions_expiry_idx ON console_sessions (expires_at);";

/// Every step, oldest first. Append only.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        description: "the store as first versioned: leases and their bindings, subjects and \
                      sessions, run labels, approvals, run-limit counters and charges, the keys \
                      (generated here), hop limits, span index, per-user windows, notice outbox, \
                      the audit log, checkpoints and audit_meta; and what only Postgres keeps: \
                      the lease-prune sweep state, the audit head, the pending records and the \
                      leader's epoch and lease",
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
        description: "audit retention anchors, and the triggers that keep the audit tables \
                      append-only (ADR-0037 section 8)",
        compatible_from: 5,
        sql: include_str!("triggers.sql"),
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
        description: "audit export cursors (`audit_export_cursors`)",
        compatible_from: 9,
        sql: V9,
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
                  SET search_path = pg_catalog, {schema}, pg_temp AS $$
              BEGIN
                  RAISE EXCEPTION 'run_spans rows are never updated (run_span_counts counts them)';
              END $$;
              CREATE TRIGGER run_spans_no_update BEFORE UPDATE ON run_spans
                  FOR EACH ROW EXECUTE FUNCTION run_spans_no_update();",
    },
    Migration {
        version: 11,
        description: "a `tenant` column (text, not null, default 'default') on every lease-store \
                      table: leases and their bindings, subjects, resources and cnf, hop limits, \
                      run labels, span index and counts, approvals, run-limit counters and \
                      charges, per-user windows and their charges, and `lease_sessions`, whose \
                      key becomes `(tenant, session, server)`; the lease-prune sweep state per \
                      tenant (ADR-0039); every existing row is the default tenant's",
        compatible_from: 11,
        sql: V11,
    },
    Migration {
        version: 12,
        description: "console sign-in (ADR-0039 section 9): `console_logins` and \
                      `console_sessions`, platform tables with no `tenant` column, holding only \
                      SHA-256 values of the session id, the CSRF token, the `state` and the \
                      login cookie; both empty",
        compatible_from: 12,
        sql: V12,
    },
];

const _: () = assert!(
    MIGRATIONS[MIGRATIONS.len() - 1].version == POSTGRES_SCHEMA_VERSION,
    "POSTGRES_SCHEMA_VERSION must be the number of the last migration"
);

/// The lease-store tables the runtime role works on, granted to `attenuo_runtime` by
/// [`migrate`] when that role exists.
/// `run_spans` is granted apart, without `UPDATE`. The start-up privilege check refuses a login
/// with more than these grants (`privileges::granted`, which must change with them).
pub(super) const RUNTIME_TABLES: &[&str] = &[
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
    "console_logins",
    "console_sessions",
];

pub(super) fn key_hex() -> Result<String, AuditError> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuditError::Storage("could not generate a key".into()))?;
    Ok(hex::encode(b))
}

/// The schema's version and the newest step's `compatible_from`, or `None` when
/// `schema_migrations` is missing or empty.
pub(crate) fn current(tx: &mut Tx<'_>) -> Result<Option<(u32, u32)>, AuditError> {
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
        epoch: None,
    };
    match current(&mut tx)? {
        None => Err(AuditError::Storage(
            "the Postgres schema is not migrated: run `attenuo store migrate` first".into(),
        )),
        Some((found, compatible_from)) => {
            if runs_on(POSTGRES_SCHEMA_VERSION, found, compatible_from) {
                audit_ready(&mut tx)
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

/// What `attenuo store activate-format` did: `min_reader_version` before and after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct FormatActivation {
    /// `min_reader_version` before.
    pub before: u32,
    /// `min_reader_version` now.
    pub after: u32,
}

/// Raise `min_reader_version` of the schema on `conn` to `version` (ADR-0037 section 9), in
/// one transaction under the migration's lock: the schema must be one this build runs on,
/// with its format gates passing ([`super::log`]'s `format_verdict`), and `version` at most
/// [`super::READER_VERSION`], so a build never activates a format it cannot read. A version
/// below the stored one is refused (it only grows); the same one changes nothing. Only the
/// schema's owner may write it (the `audit_meta` trigger refuses anyone else).
pub(crate) fn activate_format(
    conn: &mut PgConn,
    schema: &str,
    budget: Duration,
    version: u32,
) -> Result<FormatActivation, AuditError> {
    let reader = super::READER_VERSION;
    if version == 0 || version > reader {
        return Err(AuditError::Storage(format!(
            "this build reads records of version {reader}: it activates a format from 1 to \
             {reader}, not {version}"
        )));
    }
    check(conn, Deadline::after(budget))?;
    let mut tx = Tx {
        conn: &mut *conn,
        deadline: Deadline::after(budget),
        schema,
        open: true,
        epoch: None,
    };
    let out = (|| {
        tx.batch("BEGIN")?;
        tx.lock_keys([("migrate", Vec::new())])?;
        let meta = super::log::format_meta(&mut tx)?;
        super::log::format_verdict(&meta)?;
        let before: u32 = meta
            .get("min_reader_version")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| {
                AuditError::Storage("audit_meta min_reader_version is not set".into())
            })?;
        if version < before {
            return Err(AuditError::Storage(format!(
                "audit_meta min_reader_version is {before}: it only grows, and {version} is \
                 lower"
            )));
        }
        if version > before {
            let value = version.to_string();
            tx.execute(
                "UPDATE audit_meta SET value = $1 WHERE key = 'min_reader_version'",
                &[&value],
            )?;
        }
        Ok(FormatActivation {
            before,
            after: version,
        })
    })();
    let end = if out.is_ok() { "COMMIT" } else { "ROLLBACK" };
    let ended = tx.batch(end);
    tx.open = false;
    if ended.is_err() {
        tx.conn.poison();
    }
    let out = out?;
    ended?;
    Ok(out)
}

/// Bring `schema` to [`POSTGRES_SCHEMA_VERSION`] on `conn`, one transaction per step, under
/// an advisory lock so two migrations never run at once.
pub(crate) fn migrate(
    conn: &mut PgConn,
    schema: &str,
    budget: Duration,
) -> Result<SchemaVersion, AuditError> {
    migrate_to(conn, schema, budget, POSTGRES_SCHEMA_VERSION)
}

/// [`migrate`], stopping at `target` (at most [`POSTGRES_SCHEMA_VERSION`]): tests bring a
/// schema to an older version to check a later step on it.
pub(crate) fn migrate_to(
    conn: &mut PgConn,
    schema: &str,
    budget: Duration,
    target: u32,
) -> Result<SchemaVersion, AuditError> {
    debug_assert!(super::valid_schema(schema));
    debug_assert!(target <= POSTGRES_SCHEMA_VERSION);
    let mut migrated_from = None;
    loop {
        let deadline = Deadline::after(budget);
        let mut tx = Tx {
            conn: &mut *conn,
            deadline,
            schema,
            open: true,
            epoch: None,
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
            let Some(m) = MIGRATIONS
                .iter()
                .find(|m| m.version == at + 1 && m.version <= target)
            else {
                audit_ready(&mut tx)?;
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
                    version: target,
                    migrated_from,
                })
            }
            Some(at) => {
                migrated_from.get_or_insert(at);
            }
        }
    }
}

/// The triggers of the audit tables and of the span index: name, table and function, each
/// name used once in the schema (ADR-0037 section 8). Every one must be there, enabled, on its
/// table and calling its function in the schema, and no other trigger may be on a table the
/// server uses, for a store to open.
#[rustfmt::skip]
const AUDIT_TRIGGERS: &[(&str, &str, &str)] = &[
    ("audit_no_update", "audit", "audit_refuse"),
    ("audit_no_truncate", "audit", "audit_refuse"),
    ("audit_delete", "audit", "audit_delete_guard"),
    ("audit_chain", "audit", "audit_chain_check"),
    ("audit_head_covers", "audit", "audit_head_check"),
    ("checkpoints_no_update", "checkpoints", "audit_refuse"),
    ("checkpoints_no_truncate", "checkpoints", "audit_refuse"),
    ("checkpoints_delete", "checkpoints", "checkpoint_delete_guard"),
    ("checkpoints_insert", "checkpoints", "checkpoint_insert_guard"),
    ("audit_head_no_insert_delete", "audit_head", "audit_refuse"),
    ("audit_head_no_truncate", "audit_head", "audit_refuse"),
    ("audit_head_forward", "audit_head", "audit_head_grows"),
    ("audit_head_names_the_top", "audit_head", "audit_head_check"),
    ("audit_pending_insert", "audit_pending", "audit_pending_check"),
    ("audit_pending_no_update", "audit_pending", "audit_refuse"),
    ("audit_pending_no_truncate", "audit_pending", "audit_refuse"),
    ("audit_pending_delete", "audit_pending", "audit_pending_delete_guard"),
    ("audit_anchors_insert", "audit_anchors", "audit_anchor_insert_guard"),
    ("audit_anchors_no_delete", "audit_anchors", "audit_refuse"),
    ("audit_anchors_no_truncate", "audit_anchors", "audit_refuse"),
    ("audit_anchors_update", "audit_anchors", "audit_anchor_update_guard"),
    ("audit_meta_changes", "audit_meta", "audit_meta_guard"),
    ("audit_meta_no_truncate", "audit_meta", "audit_refuse"),
    ("audit_export_cursors_guard", "audit_export_cursors", "audit_export_cursor_guard"),
    ("run_spans_no_update", "run_spans", "run_spans_no_update"),
    ("cluster_epoch_no_insert_delete", "cluster_epoch", "cluster_refuse"),
    ("cluster_epoch_no_truncate", "cluster_epoch", "cluster_refuse"),
    ("cluster_epoch_takeover", "cluster_epoch", "cluster_epoch_guard"),
    ("cluster_epoch_agrees", "cluster_epoch", "cluster_agrees"),
    ("cluster_lease_no_insert_delete", "cluster_lease", "cluster_refuse"),
    ("cluster_lease_no_truncate", "cluster_lease", "cluster_refuse"),
    ("cluster_lease_renew_or_take", "cluster_lease", "cluster_lease_guard"),
    ("cluster_lease_agrees", "cluster_lease", "cluster_agrees"),
    ("cluster_in_force_insert", "cluster_in_force", "cluster_in_force_guard"),
    ("cluster_in_force_no_change", "cluster_in_force", "audit_refuse"),
    ("cluster_in_force_no_truncate", "cluster_in_force", "audit_refuse"),
    ("audit_key_ceilings_insert", "audit_key_ceilings", "audit_key_ceiling_guard"),
    ("audit_key_ceilings_no_change", "audit_key_ceilings", "audit_refuse"),
    ("audit_key_ceilings_no_truncate", "audit_key_ceilings", "audit_refuse"),
    ("cluster_nodes_changes", "cluster_nodes", "cluster_nodes_guard"),
    ("cluster_nodes_no_truncate", "cluster_nodes", "cluster_refuse"),
    ("checkpoint_deliveries_insert", "checkpoint_deliveries", "checkpoint_delivery_guard"),
    ("checkpoint_deliveries_no_change", "checkpoint_deliveries", "audit_refuse"),
    ("checkpoint_deliveries_no_truncate", "checkpoint_deliveries", "audit_refuse"),
];

/// Refuse a schema at the current version that is not one this build made: one a build of
/// PR 5 migrated (every version, no audit tables), one a build of PR 6 migrated (no leader
/// fence tables), or one whose audit or fence triggers are missing or disabled (a schema
/// restored without them, or a trigger an owner turned off).
pub(super) fn audit_ready(tx: &mut Tx<'_>) -> Result<(), AuditError> {
    let (head, fence): (bool, bool) = {
        let row = tx.query_one(
            "SELECT to_regclass('audit_head') IS NOT NULL, \
             to_regclass('cluster_epoch') IS NOT NULL AND to_regclass('cluster_lease') IS NOT NULL \
             AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a \
                 WHERE a.attrelid = to_regclass('audit_head') AND a.attname = 'seq_xid' \
                 AND NOT a.attisdropped)",
            &[],
        )?;
        (get(&row, 0)?, get(&row, 1)?)
    };
    if head && !fence {
        return Err(AuditError::Storage(
            "the Postgres schema has no leader fence tables (it was migrated by a build from \
             before the leader fence): drop it and run `attenuo store migrate` again"
                .into(),
        ));
    }
    if !head {
        return Err(AuditError::Storage(
            "the Postgres schema has no audit tables (it was migrated by a build from before \
             the Postgres audit log): drop it and run `attenuo store migrate` again"
                .into(),
        ));
    }
    // The functions that run as the schema's owner: there, `SECURITY DEFINER` with their
    // `search_path` fixed, and not callable by every role (a write's share lock goes through
    // the fence's; a node's row is written only through the report's).
    for (name, signature) in [
        ("cluster_fence", "cluster_fence(bigint)"),
        (
            "cluster_node_report",
            "cluster_node_report(text, bytea, text, bigint, text)",
        ),
    ] {
        let definer: Option<bool> = tx
            .query_opt(
                "SELECT p.prosecdef \
                 AND p.proconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, ' \
                     || pg_catalog.current_schema() || ', pg_temp'] \
                 AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE') \
                 FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure($1)",
                &[&signature],
            )?
            .map(|r| get(&r, 0))
            .transpose()?;
        if definer != Some(true) {
            return Err(AuditError::Storage(format!(
                "the Postgres schema's function {name} is missing or changed (it must be \
                 SECURITY DEFINER, with its search_path fixed, and not executable by PUBLIC): \
                 restore the schema from a migration and run `attenuo store migrate`"
            )));
        }
    }
    // Every trigger on a table of the schema but the ones Postgres makes for its own
    // constraints, with its table, its function and whether it fires.
    let rows = tx.query(
        "SELECT t.tgname::text, c.relname::text, p.proname::text, \
         p.pronamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()), \
         t.tgenabled IN ('O', 'A') \
         FROM pg_catalog.pg_trigger t \
         JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid \
         JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid \
         WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
           AND NOT t.tgisinternal",
        &[],
    )?;
    let mut found = Vec::with_capacity(rows.len());
    for r in &rows {
        let row: (String, String, String, bool, bool) =
            (get(r, 0)?, get(r, 1)?, get(r, 2)?, get(r, 3)?, get(r, 4)?);
        found.push(row);
    }
    triggers_verdict(&found)
}

/// The verdict on the triggers found on the schema's tables: `(name, table, function,
/// function in the schema, enabled)` each.
fn triggers_verdict(found: &[(String, String, String, bool, bool)]) -> Result<(), AuditError> {
    let expected = |name: &str, table: &str, function: &str, own: bool| {
        own && AUDIT_TRIGGERS
            .iter()
            .any(|(n, t, f)| *n == name && *t == table && *f == function)
    };
    // The tables the server uses: those of the expected triggers and those the migration
    // grants its logins. A table of the schema that is none of these is not read or written
    // by the server, so a trigger on it changes nothing the server relies on.
    let grants = super::privileges::granted(true, true);
    let store_table = |table: &str| {
        AUDIT_TRIGGERS.iter().any(|(_, t, _)| *t == table)
            || grants.iter().any(|g| {
                g.split_once(' ')
                    .is_some_and(|(_, on)| on.split('(').next() == Some(table))
            })
    };
    let unexpected: Vec<String> = found
        .iter()
        .filter(|(n, t, f, own, _)| store_table(t) && !expected(n, t, f, *own))
        .map(|(n, t, f, _, _)| format!("{n} on {t} calling {f}"))
        .collect();
    if !unexpected.is_empty() {
        return Err(AuditError::Storage(format!(
            "the Postgres schema has triggers this build did not make, or made on another \
             table or with another function ({}): a trigger can change or hide what is \
             written to the audit tables; drop them (or restore the schema from a migration) \
             and run `attenuo store migrate`",
            unexpected.join(", ")
        )));
    }
    let missing: Vec<&str> = AUDIT_TRIGGERS
        .iter()
        .filter(|(n, t, f)| {
            !found
                .iter()
                .any(|(fn_, ft, ff, own, on)| fn_ == n && ft == t && ff == f && *own && *on)
        })
        .map(|(n, _, _)| *n)
        .collect();
    if !missing.is_empty() {
        return Err(AuditError::Storage(format!(
            "the Postgres schema's audit triggers are missing or disabled ({}): the audit \
             tables are not protected; restore the schema from a migration and run `attenuo \
             store migrate`",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// Whether the cluster has the role `name`.
fn role_exists(tx: &mut Tx<'_>, name: &str) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
            &[&name],
        )?,
        0,
    )
}

/// Grant the tables to the group roles `attenuo_runtime` and `attenuo_prune`, each when it
/// exists (the role script made it); without them nothing is granted, and only the owner can
/// use the tables.
///
/// The audit tables as ADR-0037 section 8 lists them: the runtime role inserts into `audit`,
/// `checkpoints` and `audit_anchors` and never updates or deletes them (the triggers refuse
/// it too), moves `audit_head`, and inserts and deletes pending records. Only `attenuo_prune`
/// marks an anchor done or shipped and deletes audit rows and checkpoints, and only those a
/// prune anchor covers (the delete triggers).
fn grant_runtime(tx: &mut Tx<'_>, schema: &str) -> Result<(), AuditError> {
    if role_exists(tx, "attenuo_runtime")? {
        // The tables of the version the schema is at: a schema stopped short of the last
        // step (the tests' `migrate_to_for_tests`) lacks the later ones.
        let mut present = Vec::with_capacity(RUNTIME_TABLES.len());
        for t in RUNTIME_TABLES {
            let found: bool = get(
                &tx.query_one(
                    "SELECT to_regclass(quote_ident($1) || '.' || quote_ident($2)) IS NOT NULL",
                    &[&schema, t],
                )?,
                0,
            )?;
            if found {
                present.push(*t);
            }
        }
        let tables = present.join(", ");
        // `run_spans` rows are inserted and deleted, never updated (a trigger refuses it).
        tx.batch(&format!(
            "GRANT USAGE ON SCHEMA {schema} TO attenuo_runtime;
             GRANT SELECT, INSERT, UPDATE, DELETE ON {tables} TO attenuo_runtime;
             GRANT SELECT, INSERT, DELETE ON run_spans TO attenuo_runtime;
             REVOKE UPDATE ON run_spans FROM attenuo_runtime;
             GRANT SELECT ON budget_meta, schema_migrations TO attenuo_runtime;
             GRANT SELECT, INSERT ON audit, checkpoints, audit_anchors TO attenuo_runtime;
             GRANT SELECT, UPDATE ON audit_head TO attenuo_runtime;
             GRANT SELECT, INSERT, DELETE ON audit_pending TO attenuo_runtime;
             GRANT SELECT, INSERT, UPDATE ON audit_meta, audit_export_cursors \
                 TO attenuo_runtime;
             GRANT SELECT, UPDATE ON cluster_epoch, cluster_lease TO attenuo_runtime;
             GRANT EXECUTE ON FUNCTION cluster_fence(BIGINT) TO attenuo_runtime;
             GRANT SELECT ON cluster_nodes TO attenuo_runtime;
             REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON cluster_nodes FROM attenuo_runtime;
             GRANT EXECUTE ON FUNCTION cluster_node_report(TEXT, BYTEA, TEXT, BIGINT, TEXT) \
                 TO attenuo_runtime;
             GRANT SELECT, INSERT ON cluster_in_force, audit_key_ceilings TO attenuo_runtime;
             REVOKE UPDATE, DELETE, TRUNCATE ON cluster_in_force, audit_key_ceilings \
                 FROM attenuo_runtime;
             GRANT SELECT, INSERT ON checkpoint_deliveries TO attenuo_runtime;
             REVOKE UPDATE, DELETE, TRUNCATE ON checkpoint_deliveries FROM attenuo_runtime;"
        ))?;
    }
    if role_exists(tx, "attenuo_prune")? {
        tx.batch(&format!(
            "GRANT USAGE ON SCHEMA {schema} TO attenuo_prune;
             GRANT SELECT ON schema_migrations TO attenuo_prune;
             GRANT SELECT ON audit_head TO attenuo_prune;
             GRANT SELECT, DELETE ON audit, checkpoints TO attenuo_prune;
             GRANT SELECT ON audit_anchors TO attenuo_prune;
             GRANT UPDATE (state, shipped_at) ON audit_anchors TO attenuo_prune;
             GRANT SELECT ON cluster_epoch TO attenuo_prune;
             REVOKE UPDATE ON cluster_epoch FROM attenuo_prune;
             GRANT EXECUTE ON FUNCTION cluster_fence(BIGINT) TO attenuo_prune;"
        ))?;
    }
    Ok(())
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

    /// Version 11 adds the column to the tables SQLite's migration 11 adds it to, and to
    /// `lease_sessions`, whose key both rebuild with it; each with a constant default, which
    /// Postgres adds without rewriting the table (ADR-0039 fact 2).
    #[test]
    fn version_11_covers_every_tenant_table_of_sqlite() {
        let mut tables: Vec<&str> = crate::sqlite::TENANT_TABLES.to_vec();
        tables.push("lease_sessions");
        assert_eq!(tables.len(), 15);
        for t in tables {
            let add = format!("ALTER TABLE {t} ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';");
            assert_eq!(V11.matches(&add).count(), 1, "{t}");
        }
        assert!(V11.contains("ADD PRIMARY KEY (tenant, session, server)"));
        assert!(V11.contains("ON run_spans (chain_id, seq, tenant)"));
    }

    #[test]
    fn the_gate() {
        assert!(runs_on(10, 10, 10));
        assert!(runs_on(10, 11, 10));
        assert!(!runs_on(10, 11, 11));
        assert!(!runs_on(10, 9, 9));
    }
}

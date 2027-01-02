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
use crate::console::SIGN_INS_SCHEMA;
use crate::error::AuditError;
use crate::key_rows::REPLACED_KEYS_SCHEMA;
use crate::spans::LEFT_OUT_SCHEMA;

/// The schema version this build writes and reads on Postgres: the last step of
/// `MIGRATIONS`, equal to [`SCHEMA_VERSION`](crate::SCHEMA_VERSION) of SQLite.
pub const POSTGRES_SCHEMA_VERSION: u32 = crate::user_connections::USER_CONNECTIONS_SCHEMA;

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

/// The statements of version 13 for each table named: row-level security enabled and forced,
/// and the two policies of [`ROW_POLICIES`](super::ROW_POLICIES), as created.
macro_rules! row_security {
    ($($table:literal),* $(,)?) => {
        concat!($(
            "ALTER TABLE ", $table, " ENABLE ROW LEVEL SECURITY;\n",
            "ALTER TABLE ", $table, " FORCE ROW LEVEL SECURITY;\n",
            "CREATE POLICY tenant_rows ON ", $table, " AS PERMISSIVE FOR ALL TO PUBLIC ",
            "USING (tenant = NULLIF(current_setting('attenuo.tenant', true), '')) ",
            "WITH CHECK (tenant = NULLIF(current_setting('attenuo.tenant', true), ''));\n",
            "CREATE POLICY platform_read ON ", $table, " AS PERMISSIVE FOR SELECT TO PUBLIC ",
            "USING (current_setting('attenuo.scope', true) = 'platform');\n",
        )*)
    };
}

/// Version 13: row-level security on every table with a `tenant` column (ADR-0039 section 7,
/// R2), as the second line behind the `tenant = $n` of every statement. Enabled and forced,
/// so the tables' owner (the migration login, and `attenuo store import`) is held to the
/// policies too; a superuser and a role with `BYPASSRLS` are not, and the start-up check
/// refuses both for the server's logins. Two permissive policies for every role:
///
/// * `tenant_rows`, for every command: a row is read, changed or written only when its
///   `tenant` is the transaction's `attenuo.tenant` setting. A missing or empty setting
///   matches nothing.
/// * `platform_read`, for `SELECT` only: every row is read when `attenuo.scope` is
///   `platform`. No policy lets such a transaction change a row (an `UPDATE` or `DELETE`
///   also needs `tenant_rows`, and an `INSERT` checks only it).
///
/// The store sets both settings, transaction-local, in every transaction it begins
/// (`Scope`). Catalogue changes only: no table is read or rewritten.
const V13: &str = tenant_tables!(row_security);

/// Version 14: one audit chain per tenant (ADR-0039 section 6; plan PR 5, part 5a). The tables
/// of the tenants' chains and their triggers (`tenant_chains.sql`, one template of version 5's
/// audit triggers for the tenant tables), `cluster_epoch_guard` made again to read every
/// tenant's head too, and row-level security on the new tables, as version 13 made it on the
/// lease-store tables. New tables only: no row of the default chain is read or written.
const V14: &str = concat!(
    include_str!("tenant_chains.sql"),
    "\n",
    chain_tenant_tables!(row_security)
);

/// Version 15: keeping and shipping a tenant's chain (ADR-0039 section 6; plan PR 5, part 5c).
/// `audit_pending` gets its `tenant` and row-level security, its guards follow a record to its
/// own tenant's chain; the delete and anchor guards of the tenants' chains become the twins of
/// version 5's (`tenant_prune.sql`), so a tenant's chain is pruned as the default chain is;
/// `tenant_audit_chain_id_idx`; and `checkpoint_deliveries` gets the `chain` of a delivery.
/// Catalogue changes and one index: no row is rewritten, and the default chain's rows, triggers
/// and deliveries are as they were.
const V15: &str = concat!(
    include_str!("tenant_prune.sql"),
    "\n",
    pending_tenant_tables!(row_security)
);

/// Version 16: each tenant's quotas (ADR-0039 section 8), as SQLite's version 16 has them.
///
/// Four partial indexes count what a tenant holds against its quotas (`crate::quota`):
/// `leases_tenant_expiry_idx` on `leases (tenant, expires_at COLLATE "C")` of the leases not
/// revoked counts its live leases, and `approvals_tenant_pending_idx` on `approvals (tenant,
/// expires_at COLLATE "C")` of the approvals still pending its pending approvals (an approval
/// stays `pending` once it has expired, until its lease is pruned). A count reads the range
/// from the second of `now` on, so it reads no revoked lease, no expired lease and no expired
/// approval; a pending approval whose lease was revoked is read (and not counted) until it
/// expires. The expiry is RFC 3339 text: the indexes order it byte by byte (`COLLATE "C"`),
/// whatever the database's collation, so that a range of it is a range of times
/// (`quota::second_bounds`). Text sorts as time only between times written in UTC (`Z`):
/// `leases_tenant_offset_idx` and `approvals_tenant_pending_offset_idx` hold, for each
/// tenant, those whose expiry was written with another offset, which the count reads and
/// compares one by one (none, for a lease or an approval the server wrote). Each index reads
/// its table once; no row is rewritten.
///
/// `used_credentials` gets `tenant TEXT NOT NULL DEFAULT 'default'`, the tenant whose request
/// recorded each marker, and `used_credentials_tenant_idx` on `(tenant, expires_at)`, so that
/// a tenant's live markers can be counted again after a restart or a takeover. A constant
/// default does not rewrite the table; every marker there is the default tenant's (no server
/// so far starts with `[tenancy] enabled = true`). The key stays global: a
/// credential is used once anywhere (ADR-0039 section 7). So the table gets no row-level
/// security: every tenant's request must meet every other tenant's live marker of the same
/// key, overwrite an expired one, prune expired ones and count the whole table against the
/// store's capacity. The column is a label for the count, never a filter of the decision.
///
/// Catalogue changes and indexes only: no statement reads or writes a tenant's rows, so the
/// step needs no `attenuo.tenant` setting (row-level security does not hold an index build).
const V16: &str =
    "CREATE INDEX leases_tenant_expiry_idx ON leases (tenant, expires_at COLLATE \"C\")
    WHERE revoked_at IS NULL;
CREATE INDEX leases_tenant_offset_idx ON leases (tenant)
    WHERE right(expires_at, 1) <> 'Z' AND revoked_at IS NULL;
CREATE INDEX approvals_tenant_pending_idx ON approvals (tenant, expires_at COLLATE \"C\")
    WHERE state = 'pending';
CREATE INDEX approvals_tenant_pending_offset_idx ON approvals (tenant)
    WHERE state = 'pending' AND right(expires_at, 1) <> 'Z';
ALTER TABLE used_credentials ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
CREATE INDEX used_credentials_tenant_idx ON used_credentials (tenant, expires_at);";

/// Version 17: each tenant's notifiers and export sinks (ADR-0039 sections 6 and 7; plan PR 12),
/// as SQLite's version 17 has them.
///
/// `notice_outbox` gets `tenant TEXT NOT NULL DEFAULT 'default'`, the tenant whose notifier
/// stored each notice, and row-level security as the other tenant tables: a tenant's notifier
/// reads, settles and prunes its own notices only, also after a restart or a takeover. A
/// constant default does not rewrite the table, and every notice there reads as the default
/// tenant's, which it is (no server so far starts with `[tenancy] enabled = true`). `event_id`
/// stays unique in the whole table.
///
/// `tenant_export_cursors` holds the cursors of the `[[audit.export]]` sinks of the tenants'
/// chains, keyed by `(tenant, name)`, with the columns of `audit_export_cursors`, row-level
/// security, and the twin of that table's guard (`tenant_export_cursor_guard`): a cursor moves
/// forward only, never past its own tenant's head, and keeps its tenant, name, creation time
/// and blind key. It starts empty; the default chain's cursors stay in `audit_export_cursors`.
///
/// The platform scope is set first (the rule of version 13); no statement reads or writes a
/// row.
const V17: &str = concat!(
    "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
ALTER TABLE notice_outbox ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';
CREATE TABLE tenant_export_cursors (
    tenant            TEXT    NOT NULL,
    name              TEXT    NOT NULL,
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
    blind_key         BYTEA   NOT NULL CHECK (length(blind_key) = 32),
    PRIMARY KEY (tenant, name)
);
CREATE FUNCTION tenant_export_cursor_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h BIGINT;
BEGIN
    SELECT seq INTO h FROM {schema}.tenant_audit_heads WHERE tenant = NEW.tenant;
    IF NEW.delivered_seq > coalesce(h, 0) THEN
        RAISE EXCEPTION 'attenuo: an export cursor is not moved past the head';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.delivered_seq < OLD.delivered_seq
        OR NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.name IS DISTINCT FROM OLD.name OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.blind_key IS DISTINCT FROM OLD.blind_key) THEN
        RAISE EXCEPTION 'attenuo: an export cursor only moves forward';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tenant_export_cursors_guard BEFORE INSERT OR UPDATE ON tenant_export_cursors
    FOR EACH ROW EXECUTE FUNCTION tenant_export_cursor_guard();
",
    notify_tenant_tables!(row_security)
);

/// Version 18: the tenancy markers made owner-only and immutable, `tenant_names`, and the
/// record format gate in the database (ADR-0039 sections 7 and 10), as SQLite's version 18
/// has them.
///
/// `audit_meta_guard` is made again: on top of what version 5 made it check, an insert of the
/// key `tenancy` (the marker that tenancy was turned on for the store) or of a key that starts
/// with `tenant_import:` (the marker of a tenant's import) needs a member of the owner's role,
/// as `min_reader_version` does, and an update of such a key is refused to every role, the
/// owner too. A delete of any key was refused already. The runtime role keeps its grant on
/// `audit_meta` (it writes the DPoP liveness marker), so the guard is what keeps the markers
/// from it. `min_reader_version` stays as version 1 made it (1), and stays the owner's; it is
/// now a decimal integer of at most 9 digits from 1, as the readers parse it.
///
/// `audit_format_guard`, on the inserts of `audit` and `tenant_audit`: a row whose record has
/// a member of record format 2 (`tenancy` or `access`, not `null`) is refused while
/// `min_reader_version` is below 2, whatever statement inserts it. A record that names
/// neither key, and has no escape that could spell one, is passed without being parsed.
/// The escape is looked for as `chr(92) || 'u'`, not as a quoted backslash, so the text does
/// not depend on `standard_conforming_strings`; the cost is one concatenation for each row,
/// small beside the parse it saves.
///
/// `tenant_names` keeps every name a tenant was served under, and whether it is retired, so
/// that a name is not given to another party by mistake. A platform table: row-level security
/// lets only a transaction in the platform scope (`attenuo.scope` = `platform`) read or write
/// it, so a tenant's transaction sees no name and changes none. A row is never deleted
/// (`audit_refuse`, and no truncate) and never renamed. A role that is not a member of the
/// owner inserts a name as `served` and may only move it from `served` to `retired`, with its
/// time and record: it never serves a retired name again or changes a retired row. Serving a
/// retired name again, or repairing a row, needs the owner, and since the row-level security
/// is forced the owner's transaction sets `attenuo.scope` to `platform` too, or its update
/// changes 0 rows. It starts empty.
///
/// Three functions made or made again, one table, its policy, five triggers: no row is read
/// or written.
const V18: &str = r#"
CREATE OR REPLACE FUNCTION audit_meta_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    owner BOOLEAN := pg_catalog.pg_has_role(current_user,
        (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER');
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF NEW.key = 'min_reader_version' AND NEW.value !~ '^[1-9][0-9]{0,8}$' THEN
        RAISE EXCEPTION 'attenuo: audit_meta min_reader_version is a decimal integer from 1, of at most 9 digits';
    END IF;
    IF NEW.key = 'dpop_max_iat' AND NEW.value !~ '^(0|[1-9][0-9]{0,17})$' THEN
        RAISE EXCEPTION 'attenuo: audit_meta % is a decimal integer, not negative', NEW.key;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.key IN ('entry_hash', 'min_reader_version', 'import_from_sqlite')
           AND NOT owner THEN
            RAISE EXCEPTION 'attenuo: audit_meta % is written by a migration', NEW.key;
        END IF;
        IF (NEW.key = 'tenancy' OR pg_catalog.left(NEW.key, 14) = 'tenant_import:')
           AND NOT owner THEN
            RAISE EXCEPTION 'attenuo: audit_meta % is written only by the schema''s owner',
                NEW.key;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.key IS DISTINCT FROM OLD.key THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF OLD.key = 'tenancy' OR pg_catalog.left(OLD.key, 14) = 'tenant_import:' THEN
        RAISE EXCEPTION 'attenuo: audit_meta % is written once and never changed', OLD.key;
    END IF;
    IF OLD.key = 'entry_hash' AND NEW.value IS DISTINCT FROM OLD.value THEN
        RAISE EXCEPTION 'attenuo: the entry hash construction never changes';
    END IF;
    IF OLD.key = 'min_reader_version' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT owner THEN
        RAISE EXCEPTION 'attenuo: audit_meta min_reader_version is changed by a migration';
    END IF;
    IF OLD.key = 'import_from_sqlite' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT owner THEN
        RAISE EXCEPTION 'attenuo: audit_meta import_from_sqlite is written by an import';
    END IF;
    IF OLD.key IN ('min_reader_version', 'dpop_max_iat')
       AND NEW.value::bigint < OLD.value::bigint THEN
        RAISE EXCEPTION 'attenuo: audit_meta % only grows', OLD.key;
    END IF;
    RETURN NEW;
END $$;
CREATE FUNCTION audit_format_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    r jsonb;
BEGIN
    IF pg_catalog.strpos(NEW.record_json, 'tenancy') = 0
       AND pg_catalog.strpos(NEW.record_json, 'access') = 0
       AND pg_catalog.strpos(NEW.record_json, pg_catalog.chr(92) || 'u') = 0 THEN
        RETURN NEW;
    END IF;
    r := NEW.record_json::jsonb;
    IF COALESCE(pg_catalog.jsonb_typeof(r -> 'tenancy'), 'null') = 'null'
       AND COALESCE(pg_catalog.jsonb_typeof(r -> 'access'), 'null') = 'null' THEN
        RETURN NEW;
    END IF;
    IF COALESCE((SELECT m.value::bigint FROM {schema}.audit_meta m
                 WHERE m.key = 'min_reader_version'), 1) < 2 THEN
        RAISE EXCEPTION 'attenuo: a record of format 2 needs min_reader_version 2 (% seq %)',
            TG_TABLE_NAME, NEW.seq;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER audit_format_gate BEFORE INSERT ON audit
    FOR EACH ROW EXECUTE FUNCTION audit_format_guard();
CREATE TRIGGER tenant_audit_format_gate BEFORE INSERT ON tenant_audit
    FOR EACH ROW EXECUTE FUNCTION audit_format_guard();
CREATE TABLE tenant_names (
    tenant     TEXT        PRIMARY KEY
               CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'
                      AND tenant NOT IN ('default', 'platform')
                      AND pg_catalog.left(tenant, 7) <> 'attenuo'),
    state      TEXT        NOT NULL CHECK (state IN ('served', 'retired')),
    changed_at TIMESTAMPTZ NOT NULL,
    record_id  TEXT        NULL
);
ALTER TABLE tenant_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_names FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_rows ON tenant_names AS PERMISSIVE FOR ALL TO PUBLIC
    USING (current_setting('attenuo.scope', true) = 'platform')
    WITH CHECK (current_setting('attenuo.scope', true) = 'platform');
CREATE FUNCTION tenant_names_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    owner BOOLEAN := pg_catalog.pg_has_role(current_user,
        (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER');
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.tenant IS DISTINCT FROM OLD.tenant THEN
        RAISE EXCEPTION 'attenuo: tenant_names rows are never renamed';
    END IF;
    IF owner THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state IS DISTINCT FROM 'served' THEN
            RAISE EXCEPTION 'attenuo: a tenant name is inserted as served; only the schema''s owner writes another state';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.state IS DISTINCT FROM 'served' OR NEW.state IS DISTINCT FROM 'retired' THEN
        RAISE EXCEPTION 'attenuo: a tenant name only moves from served to retired; only the schema''s owner serves a retired name again';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tenant_names_guard BEFORE INSERT OR UPDATE ON tenant_names
    FOR EACH ROW EXECUTE FUNCTION tenant_names_guard();
CREATE TRIGGER tenant_names_no_delete BEFORE DELETE ON tenant_names
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER tenant_names_no_truncate BEFORE TRUNCATE ON tenant_names
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
"#;

/// Version 19: imported chains in the tenant tables (ADR-0039 section 6, point 15; the tenancy
/// design, section 4.1), as SQLite's version 19 has them.
///
/// `chain_meta` gets `base_seq` (bigint, not null, default 0: catalogue only, every row a
/// chain started here) and looser checks: a chain started here is version 2 from seq 1 with no
/// base, as before; an imported chain is version 1, its first row `base_seq + 1`, its first
/// record of its own tenant `v2_from_seq`, past `base_seq + 1` (at least one imported row) and
/// at most one past [`IMPORTED_HEAD_MAX`](crate::chain::IMPORTED_HEAD_MAX); the platform
/// chain is never imported. The checks are added as constraints, which read every row once
/// and write none.
///
/// The functions of the tenants' chains that name the chain's form are made again:
///
/// - `chain_meta_insert_guard` (new, on the insert of `chain_meta`): a row of version 1 needs
///   a member of the schema owner's role. The runtime role keeps its grant (it makes the row
///   of a chain started here), so the guard is what keeps imports from it.
/// - `tenant_audit_head_start`: a head starts at `(0, tenant_genesis)` for version 2, and at
///   `(base_seq, the global genesis or the boundary hash of the anchor at base_seq)` for
///   version 1, which needs the owner too. `tenant_genesis` stays as version 14 made it: an
///   immutable function of the name, which reads no table.
/// - `tenant_audit_chain_check`: a row at or past `v2_from_seq` names its tenant; a row below
///   it names none, and needs the owner. The row at `v2_from_seq` of a version 1 chain needs a
///   checkpoint of the imported head, as SQLite's guard does.
/// - `tenant_checkpoint_insert_guard`: at `base_seq` of a version 1 chain a checkpoint names
///   the genesis or the boundary anchor's hash; one below `v2_from_seq` of a version 1 chain
///   needs the owner.
/// - `tenant_audit_anchor_insert_guard`: an anchor below `v2_from_seq` is an imported one: the
///   owner's, of a version 1 chain, at or below `base_seq`, before the chain has a row, `done`,
///   past the newest anchor and naming it, its prune record past its boundary. An anchor at or
///   past `v2_from_seq` is a prune's, checked as version 15 checks it.
///
/// The global genesis is written as `repeat('0', 64)`, and no literal holds a backslash, so
/// the text does not depend on `standard_conforming_strings`. The platform scope is set first
/// (the rule of version 13); no row is read under it but by the checks.
const V19: &str = r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
ALTER TABLE chain_meta ADD COLUMN base_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE chain_meta DROP CONSTRAINT chain_meta_genesis_version_check;
ALTER TABLE chain_meta DROP CONSTRAINT chain_meta_v2_from_seq_check;
ALTER TABLE chain_meta ADD CONSTRAINT chain_meta_genesis_version_check
    CHECK (genesis_version IN (1, 2));
ALTER TABLE chain_meta ADD CONSTRAINT chain_meta_v2_from_seq_check CHECK (v2_from_seq >= 1);
ALTER TABLE chain_meta ADD CONSTRAINT chain_meta_base_seq_check CHECK (base_seq >= 0);
ALTER TABLE chain_meta ADD CONSTRAINT chain_meta_form_check
    CHECK ((genesis_version = 2 AND v2_from_seq = 1 AND base_seq = 0)
           OR (genesis_version = 1 AND v2_from_seq > base_seq + 1
               AND v2_from_seq <= 281474976710657));
ALTER TABLE chain_meta ADD CONSTRAINT chain_meta_platform_native_check
    CHECK (genesis_version = 2 OR tenant <> 'platform');
CREATE FUNCTION chain_meta_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NEW.genesis_version IS DISTINCT FROM 2
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the chain_meta row of the imported chain of tenant % is written only by the schema''s owner',
            NEW.tenant;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER chain_meta_insert BEFORE INSERT ON chain_meta
    FOR EACH ROW EXECUTE FUNCTION chain_meta_insert_guard();
CREATE OR REPLACE FUNCTION tenant_audit_head_start() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    m RECORD;
    start_hash TEXT;
    leader BIGINT;
BEGIN
    SELECT c.genesis_version, c.base_seq INTO m FROM {schema}.chain_meta c
        WHERE c.tenant = NEW.tenant;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % needs its chain_meta row',
            NEW.tenant;
    END IF;
    IF m.genesis_version = 2 THEN
        IF NEW.seq IS DISTINCT FROM 0 OR NEW.seq_xid IS NOT NULL
           OR NEW.entry_hash IS DISTINCT FROM {schema}.tenant_genesis(NEW.tenant) THEN
            RAISE EXCEPTION 'attenuo: the audit head of tenant % starts at seq 0, at its genesis',
                NEW.tenant;
        END IF;
    ELSE
        IF NOT pg_catalog.pg_has_role(current_user,
               (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID),
               'MEMBER') THEN
            RAISE EXCEPTION 'attenuo: the audit head of the imported chain of tenant % is started only by the schema''s owner',
                NEW.tenant;
        END IF;
        IF m.base_seq = 0 THEN
            start_hash := pg_catalog.repeat('0', 64);
        ELSE
            SELECT a.through_hash INTO start_hash FROM {schema}.tenant_audit_anchors a
                WHERE a.tenant = NEW.tenant AND a.through_seq = m.base_seq;
        END IF;
        IF NEW.seq IS DISTINCT FROM m.base_seq OR NEW.seq_xid IS NOT NULL
           OR start_hash IS NULL OR NEW.entry_hash IS DISTINCT FROM start_hash THEN
            RAISE EXCEPTION 'attenuo: the audit head of the imported chain of tenant % starts at its base_seq %, at the genesis or its boundary anchor',
                NEW.tenant, m.base_seq;
        END IF;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % starts at the leader epoch %, '
            'not at %', NEW.tenant, leader, NEW.epoch;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tenant_audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
    leader BIGINT;
    v2_from BIGINT;
    form_version INTEGER;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % has a malformed hash',
            NEW.tenant, NEW.seq;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is of epoch %, the leader '
            'epoch is %', NEW.tenant, NEW.seq, NEW.epoch, leader;
    END IF;
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.seq <= h.head_seq THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is not past the head at '
            'seq %', NEW.tenant, NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq - 1 = h.head_seq THEN
        before := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO before FROM {schema}.tenant_audit a
            WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not link to the row '
            'before it', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.entry_hash IS DISTINCT FROM
       {schema}.audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not hash to its '
            'entry_hash', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another record id',
            NEW.tenant, NEW.seq;
    END IF;
    SELECT c.v2_from_seq, c.genesis_version INTO v2_from, form_version FROM {schema}.chain_meta c
        WHERE c.tenant = NEW.tenant;
    IF v2_from IS NULL THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % needs its chain_meta row',
            NEW.tenant, NEW.seq;
    END IF;
    IF NEW.seq >= v2_from THEN
        IF NEW.tenant IS DISTINCT FROM (NEW.record_json::json ->> 'tenant') THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another tenant in '
                'its record', NEW.tenant, NEW.seq;
        END IF;
        IF form_version = 1 AND NEW.seq = v2_from
           AND NOT EXISTS (SELECT 1 FROM {schema}.tenant_checkpoints k
                           WHERE k.tenant = NEW.tenant AND k.seq = v2_from - 1) THEN
            RAISE EXCEPTION 'attenuo: the first row of tenant % after its imported section needs the checkpoint of its head',
                NEW.tenant;
        END IF;
    ELSE
        IF (NEW.record_json::json -> 'tenant') IS NOT NULL THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is in the imported '
                'section and names a tenant in its record', NEW.tenant, NEW.seq;
        END IF;
        IF NOT pg_catalog.pg_has_role(current_user,
               (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID),
               'MEMBER') THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is in the imported '
                'section, written only by the schema''s owner', NEW.tenant, NEW.seq;
        END IF;
    END IF;
    IF NEW.at IS NULL OR NEW.at IS DISTINCT FROM (NEW.record_json::json ->> 'at')
       OR NEW.at !~ ('^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     '([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another time than '
            'its record', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.at::timestamptz > pg_catalog.clock_timestamp() + interval '1 day'
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is dated more than a day '
            'ahead of the clock', NEW.tenant, NEW.seq;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tenant_checkpoint_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    m RECORD;
    expected TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    SELECT c.genesis_version, c.base_seq, c.v2_from_seq INTO m FROM {schema}.chain_meta c
        WHERE c.tenant = NEW.tenant;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the checkpoint of tenant % at seq % needs its chain_meta row',
            NEW.tenant, NEW.seq;
    END IF;
    IF NEW.seq > h.head_seq THEN
        RAISE EXCEPTION 'attenuo: a checkpoint of tenant % at seq % is past the head at seq %',
            NEW.tenant, NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq = h.head_seq THEN
        expected := h.head_hash;
    ELSIF m.genesis_version = 1 AND NEW.seq = m.base_seq AND m.base_seq = 0 THEN
        expected := pg_catalog.repeat('0', 64);
    ELSIF m.genesis_version = 1 AND NEW.seq = m.base_seq THEN
        SELECT a.through_hash INTO expected FROM {schema}.tenant_audit_anchors a
            WHERE a.tenant = NEW.tenant AND a.through_seq = m.base_seq;
    ELSE
        SELECT a.entry_hash INTO expected FROM {schema}.tenant_audit a
            WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq;
    END IF;
    IF expected IS NULL OR expected IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'attenuo: the checkpoint of tenant % at seq % names another hash than '
            'the row there', NEW.tenant, NEW.seq;
    END IF;
    IF m.genesis_version = 1 AND NEW.seq < m.v2_from_seq
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the checkpoint of tenant % at seq % is in the imported '
            'section, written only by the schema''s owner', NEW.tenant, NEW.seq;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tenant_audit_anchor_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    m RECORD;
    newest BIGINT;
    written_by TEXT;
    row_hash TEXT;
    cp_hash TEXT;
BEGIN
    SELECT c.genesis_version, c.base_seq, c.v2_from_seq INTO m FROM {schema}.chain_meta c
        WHERE c.tenant = NEW.tenant;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the anchor of tenant % through seq % needs its chain_meta row',
            NEW.tenant, NEW.through_seq;
    END IF;
    SELECT max(a.through_seq) INTO newest FROM {schema}.tenant_audit_anchors a
        WHERE a.tenant = NEW.tenant;
    IF NEW.through_seq < m.v2_from_seq THEN
        IF NOT pg_catalog.pg_has_role(current_user,
               (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID),
               'MEMBER') THEN
            RAISE EXCEPTION 'attenuo: an anchor of the imported section of tenant % is written only by the schema''s owner',
                NEW.tenant;
        END IF;
        IF m.genesis_version IS DISTINCT FROM 1 OR NEW.through_seq > m.base_seq
           OR EXISTS (SELECT 1 FROM {schema}.tenant_audit a WHERE a.tenant = NEW.tenant) THEN
            RAISE EXCEPTION 'attenuo: an anchor below v2_from_seq is an imported one: of a version 1 chain, at or below its base_seq, before any row';
        END IF;
        IF NEW.state IS DISTINCT FROM 'done' OR NEW.prune_seq <= NEW.through_seq
           OR NEW.through_seq <= COALESCE(newest, 0)
           OR NEW.previous_through_seq IS DISTINCT FROM newest THEN
            RAISE EXCEPTION 'attenuo: an imported anchor is done, past the newest anchor and naming it as the previous one, with its prune record past its boundary';
        END IF;
        RETURN NEW;
    END IF;
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.state IS DISTINCT FROM 'deleting' OR NEW.shipped_at IS NOT NULL THEN
        RAISE EXCEPTION 'attenuo: an anchor is stored as deleting and not shipped';
    END IF;
    IF NEW.prune_seq IS DISTINCT FROM h.head_seq
       OR NEW.prune_entry_hash IS DISTINCT FROM h.head_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is the head of its tenant''s chain';
    END IF;
    SELECT a.xmin::text INTO written_by FROM {schema}.tenant_audit a
        WHERE a.tenant = NEW.tenant AND a.seq = NEW.prune_seq;
    IF written_by IS DISTINCT FROM
       ((pg_catalog.pg_current_xact_id()::text::numeric % 4294967296)::bigint)::text THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is written in its transaction';
    END IF;
    IF NEW.through_seq >= NEW.prune_seq OR NEW.through_seq <= COALESCE(newest, 0)
       OR NEW.previous_through_seq IS DISTINCT FROM newest THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is past the newest anchor and below '
            'its prune record, and names the newest anchor as the previous one';
    END IF;
    SELECT a.entry_hash INTO row_hash FROM {schema}.tenant_audit a
        WHERE a.tenant = NEW.tenant AND a.seq = NEW.through_seq;
    SELECT c.head_hash INTO cp_hash FROM {schema}.tenant_checkpoints c
        WHERE c.tenant = NEW.tenant AND c.seq = NEW.through_seq;
    IF row_hash IS NULL OR row_hash IS DISTINCT FROM NEW.through_hash
       OR cp_hash IS DISTINCT FROM NEW.through_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash';
    END IF;
    RETURN NEW;
END $$;
"#;

/// Version 20: key ceilings per chain (the tenancy design, section 4.8).
///
/// `audit_key_ceilings` gets `chain` (text, null: NULL is the default chain, every row there),
/// and its key becomes the unique index `audit_key_ceilings_key` on
/// `(COALESCE(chain, ''), kid, signer_kid)`, in place of the primary key `(kid, signer_kid)`.
/// The column is added with no default, so no row is written; the index is built from the
/// rows, which the table bounds (one per dropped key and signer).
///
/// `audit_key_ceiling_guard` is made again: a row of the default chain is capped at the audit
/// head, as before; a row of another chain names a chain other than `default` and is capped at
/// that chain's head, which the inserting transaction must see (its tenant set, as a change of
/// that chain is, or the platform scope), or the row is refused. The runtime role keeps its
/// grant to insert; no role may change or delete a row (`audit_refuse`, as before). The
/// signature, which names the chain for a row of another chain, is checked by every reader.
///
/// The guard and the `chain` column catch mistakes only; they are not where the security
/// lies. `audit_key_ceilings` has no row-level security, and the runtime role sets its own
/// scope, so a holder of the runtime credential can store a row for any chain whose head it
/// can make itself see. What keeps a ceiling from counting where it should not is its
/// signature (a key of that chain, over bytes that name the chain) and the readers' rules.
///
/// The platform scope is set first (the rule of version 13); no tenant row is read or
/// written.
const V20: &str = r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
ALTER TABLE audit_key_ceilings ADD COLUMN chain TEXT NULL;
ALTER TABLE audit_key_ceilings DROP CONSTRAINT audit_key_ceilings_pkey;
CREATE UNIQUE INDEX audit_key_ceilings_key ON audit_key_ceilings
    ((COALESCE(chain, '')), kid, signer_kid);
CREATE OR REPLACE FUNCTION audit_key_ceiling_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    top BIGINT;
BEGIN
    IF length(NEW.kid) > 64 OR length(NEW.signer_kid) > 64 OR length(NEW.signature) > 256
       OR length(NEW.chain) > 64 THEN
        RAISE EXCEPTION 'attenuo: a key ceiling row is too long';
    END IF;
    IF NEW.chain IS NULL THEN
        SELECT * INTO h FROM {schema}.audit_head_row();
        top := h.head_seq;
    ELSE
        IF NEW.chain = '' OR NEW.chain = 'default' THEN
            RAISE EXCEPTION 'attenuo: a key ceiling of the default chain has no chain name';
        END IF;
        SELECT t.seq INTO top FROM {schema}.tenant_audit_heads t WHERE t.tenant = NEW.chain;
        IF top IS NULL THEN
            RAISE EXCEPTION 'attenuo: a key ceiling of chain % needs the head of that chain, seen in the scope of its tenant',
                NEW.chain;
        END IF;
    END IF;
    IF NEW.ceiling > top THEN
        NEW.ceiling := top;
    END IF;
    NEW.recorded_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;
"#;

/// Version 26 (tenancy design section 4.18): a second ceiling for a key of the default chain and
/// the key that signed the first, when the first is 0.
///
/// A ceiling of 0 of the default chain says when its key was dropped and bounds nothing
/// ([`super::nodes::verified_ceilings`]). A key that is listed again, signs that chain and is
/// dropped again under the same signer has a ceiling above 0 then, and the unique index of
/// version 20 had room for the 0 alone. It gets a fourth column, whether the row is a 0 of the
/// default chain, so the two are kept side by side. Of the ceilings above 0 there is still one
/// for a key and its signer, the first, and on the chain of a tenant and on the platform chain
/// there is one, whatever it is: a 0 bounds the key there.
///
/// The new index is built before the old one goes, so a unique index is in force at every
/// moment. It is built from the rows as they are: rows that the index of version 20 let in
/// fit this one too. No row is written, and none can be changed: `audit_key_ceilings_no_change` stays.
const V26: &str = r#"
CREATE UNIQUE INDEX audit_key_ceilings_key_26 ON audit_key_ceilings
    ((COALESCE(chain, '')), kid, signer_kid, (chain IS NULL AND ceiling = 0));
DROP INDEX audit_key_ceilings_key;
ALTER INDEX audit_key_ceilings_key_26 RENAME TO audit_key_ceilings_key;
"#;

/// Tests only (`testing` feature): SQL that takes a schema at version 20 back to version 19 as
/// a migration to 19 makes it: the guard of `audit_key_ceilings` as version 5 made it, the
/// unique index dropped, the primary key `(kid, signer_kid)` made again and the `chain`
/// column dropped, and the version row of 20 deleted. It refuses, and changes nothing, when a
/// key ceiling of another chain than the default is stored: such a row has no form at
/// version 19. Run with the schema first on the `search_path`. A dropped column stays in the
/// catalogue as a dropped attribute, which no read of the table sees.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn undo_key_ceilings_per_chain_sql(schema: &str) -> String {
    let triggers = include_str!("triggers.sql");
    let start = triggers
        .find("CREATE FUNCTION audit_key_ceiling_guard()")
        .expect("version 5 makes the guard");
    let end = start
        + triggers[start..]
            .find("END $$;")
            .expect("the guard has an end")
        + "END $$;".len();
    let guard = triggers[start..end]
        .replacen("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
        .replace("{schema}", schema);
    format!(
        "DO $undo$ BEGIN
             IF EXISTS (SELECT 1 FROM audit_key_ceilings WHERE chain IS NOT NULL) THEN
                 RAISE EXCEPTION 'attenuo: a key ceiling of a chain other than the default is stored: schema 20 is not undone';
             END IF;
         END $undo$;
         DROP INDEX audit_key_ceilings_key;
         ALTER TABLE audit_key_ceilings DROP COLUMN chain;
         ALTER TABLE audit_key_ceilings ADD CONSTRAINT audit_key_ceilings_pkey
             PRIMARY KEY (kid, signer_kid);
         {guard}
         DELETE FROM schema_migrations WHERE version = 20;"
    )
}

/// Version 21: the schema of customer-held encryption keys (ADR-0040 section 8), as SQLite's
/// version 21 has it. Nothing writes the new forms yet: with `[encryption]` absent (the only
/// setting a server starts with) every row is written as before.
///
/// - **Record ids unique among a chain's rows.**`audit_record_id_idx` on `audit (record_id)` and
///   `tenant_audit_record_id_idx` on `tenant_audit (tenant, record_id)` are made again as
///   unique indexes, so a copy of a retained row's record (clear or sealed) cannot be
///   appended under another seq. The rows a prune deleted are no longer in the index: a copy
///   of an archived record can be appended after the prune, and only a verify of the archive
///   with the live rows finds it. Each index reads its table once, under a lock that holds
///   off writes to the table while it is built, and writes no row; a chain that holds a record
///   id twice stops the step, naming the index.
/// - **Entry hash v3.** `audit_entry_hash_sealed` is the hash of a sealed entry: SHA-256, hex,
///   of the canonical JSON `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`
///   (`seal::entry_hash_sealed`).
///   `audit_chain_check` and `tenant_audit_chain_check` are made again with one change each: a
///   row whose record has a `sealed` member is an envelope, hashed with v3, and only
///   `attenuo-sealed-record-v1` is one; every other row is hashed with v2, as before. The
///   envelope carries `id`, `at` and `tenant` under the record's names, so the other checks
///   read it as they read a record. Its `dek` must be a JSON string. A sealed row is taken
///   only once `audit_meta.min_reader_version` is at least 3, the record format of sealed
///   records, which only the schema's owner raises (`attenuo store enable-encryption`, as
///   ADR-0040 section 8 says): before that the runtime role cannot write one, whatever key
///   rows it writes. It is taken only when its envelope's `dek` also names a `dek` key row of
///   its tenant (`default` for the default chain), read when the row is inserted and locked
///   `FOR KEY SHARE` until the row commits, so a shred of that key waits for the insert, and
///   an insert waits for a shred of its key and is then refused. A row written before a shred
///   stays as it is. A key row the runtime role writes itself passes this second check: it
///   says only that the store holds a key of that id, and the signer checks that the key
///   opens the row. The lookup reads under the writer's row-level security: the store appends
///   to the default chain in the default tenant's scope, and a writer in another scope sees
///   (or locks) no key row of `default`, so its sealed row is refused. `audit_pending_check`
///   refuses a pending envelope of another form, before the format is raised, or under a key
///   the store does not hold, the same way; the delete guard
///   of the pending records is unchanged (the same text moves into the chain). Every
///   verify computes v3 for a sealed row; nothing in attenuo writes one yet.
/// - **`entry_hash_sealed`.** `audit_meta` gets `entry_hash_sealed` =
///   `attenuo-audit-entry-v3`, the construction of sealed entries the schema accepts.
///   `audit_meta_guard` is made again so that it is inserted only by the schema's owner and,
///   as `entry_hash`, never changed or deleted by anyone.
/// - **Key rows.** `encryption_keys` holds the wrapped DEKs and index keys of each tenant
///   (`default` and `platform` included), one per `(tenant, dek_id)`, with their commitment,
///   state and claim; `encryption_state` the time each tenant's lease-store values were all
///   sealed; `encryption_forget` the generation of each tenant's forget marker. All three
///   have row-level security as the other tenant tables. The runtime role inserts key rows
///   and changes only their `state`, `claimed_by`, `claimed_epoch` and `retired_at`; it
///   deletes none. `encryption_shred(tenant)`, `SECURITY DEFINER`, not executable by
///   `PUBLIC`, is the one way a key row is deleted: it deletes every key row of one tenant
///   (never `default` or `platform`), in a transaction scoped to that tenant, and advances the
///   tenant's forget marker in the same call. `values_sealed_at`, once set, never
///   changes, and no `encryption_state` row is deleted (`encryption_state_guard`); a forget
///   marker starts at 1, moves up by exactly one, and is never deleted
///   (`encryption_forget_guard`). The times are RFC 3339 as `audit.at` is: a check of their
///   form, and a cast to `timestamptz` in `encryption_keys_guard` and
///   `encryption_state_guard` that refuses a time of that form that is no time (a month 99,
///   an offset past 15:59). `claimed_by`
///   is a node id (`<name>/<32 hex digits>`). The key rows of `default` and `platform` are
///   never shredded, so a key row the runtime role writes for them stays: a wrong one fails
///   its unwrap or its commitment check when read, which refuses the tenant's use of it (it
///   fails closed), and only the schema's owner removes it.
/// - **Wrapped blind keys.** `audit_export_cursors` and `tenant_export_cursors` get
///   `blind_key_wrapped` (bytea, null); `blind_key` may be null, and a check holds each row to
///   exactly one of the two. Their guards are made again to keep both columns as they were
///   written.
///
/// The platform scope is set first (the rule of version 13); no row is rewritten: every
/// change to a table is to the catalogue, a new index or a check that reads the rows once.
const V21: &str = concat!(
    r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
DROP INDEX audit_record_id_idx;
CREATE UNIQUE INDEX audit_record_id_idx ON audit (record_id);
DROP INDEX tenant_audit_record_id_idx;
CREATE UNIQUE INDEX tenant_audit_record_id_idx ON tenant_audit (tenant, record_id);
CREATE FUNCTION audit_entry_hash_sealed(seq BIGINT, prev_hash TEXT, envelope TEXT) RETURNS TEXT
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
    SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        '["attenuo-audit-entry-v3",' || seq::text || ',"' || prev_hash || '",'
        || envelope || ']', 'UTF8')), 'hex')
$$;
CREATE OR REPLACE FUNCTION audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
    leader BIGINT;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % has a malformed hash', NEW.seq;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, the leader epoch is %',
            NEW.seq, NEW.epoch, leader;
    END IF;
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.seq <= h.head_seq THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is not past the head at seq %',
            NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq - 1 = h.head_seq THEN
        before := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO before FROM {schema}.audit a WHERE a.seq = NEW.seq - 1;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not link to the row before it',
            NEW.seq;
    END IF;
    IF (NEW.record_json::json -> 'sealed') IS NULL THEN
        IF NEW.entry_hash IS DISTINCT FROM
           {schema}.audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
            RAISE EXCEPTION 'attenuo: the audit row at seq % does not hash to its entry_hash',
                NEW.seq;
        END IF;
    ELSIF (NEW.record_json::json ->> 'sealed') IS DISTINCT FROM 'attenuo-sealed-record-v1'
          OR pg_catalog.json_typeof(NEW.record_json::json -> 'dek') IS DISTINCT FROM 'string' THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is sealed in a form this schema does not know',
            NEW.seq;
    ELSIF NEW.entry_hash IS DISTINCT FROM
          {schema}.audit_entry_hash_sealed(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not hash to its entry_hash',
            NEW.seq;
    ELSIF COALESCE((SELECT m.value::bigint FROM {schema}.audit_meta m
                    WHERE m.key = 'min_reader_version'), 1) < 3 THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is sealed, and a sealed record needs '
            'min_reader_version 3', NEW.seq;
    ELSIF NOT EXISTS (SELECT 1 FROM {schema}.encryption_keys k WHERE k.tenant = 'default'
                      AND k.purpose = 'dek' AND k.dek_id = (NEW.record_json::json ->> 'dek')
                      FOR KEY SHARE) THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is sealed under a key the store does not hold',
            NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % names another record id', NEW.seq;
    END IF;
    IF NEW.at IS NULL OR NEW.at IS DISTINCT FROM (NEW.record_json::json ->> 'at')
       OR NEW.at !~ ('^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     '([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % names another time than its record',
            NEW.seq;
    END IF;
    -- A date that does not exist (February 30) fails in the cast. A time more than a day
    -- ahead of the clock is refused: every row a prune deletes must be old enough, so a row
    -- dated far ahead would stop the prunes for good. The schema's owner (an import) is not
    -- held to it.
    IF NEW.at::timestamptz > pg_catalog.clock_timestamp() + interval '1 day'
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is dated more than a day ahead of the '
            'clock', NEW.seq;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tenant_audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
    leader BIGINT;
    v2_from BIGINT;
    form_version INTEGER;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % has a malformed hash',
            NEW.tenant, NEW.seq;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is of epoch %, the leader '
            'epoch is %', NEW.tenant, NEW.seq, NEW.epoch, leader;
    END IF;
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.seq <= h.head_seq THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is not past the head at '
            'seq %', NEW.tenant, NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq - 1 = h.head_seq THEN
        before := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO before FROM {schema}.tenant_audit a
            WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not link to the row '
            'before it', NEW.tenant, NEW.seq;
    END IF;
    IF (NEW.record_json::json -> 'sealed') IS NULL THEN
        IF NEW.entry_hash IS DISTINCT FROM
           {schema}.audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not hash to its '
                'entry_hash', NEW.tenant, NEW.seq;
        END IF;
    ELSIF (NEW.record_json::json ->> 'sealed') IS DISTINCT FROM 'attenuo-sealed-record-v1'
          OR pg_catalog.json_typeof(NEW.record_json::json -> 'dek') IS DISTINCT FROM 'string' THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is sealed in a form this '
            'schema does not know', NEW.tenant, NEW.seq;
    ELSIF NEW.entry_hash IS DISTINCT FROM
          {schema}.audit_entry_hash_sealed(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not hash to its '
            'entry_hash', NEW.tenant, NEW.seq;
    ELSIF COALESCE((SELECT m.value::bigint FROM {schema}.audit_meta m
                    WHERE m.key = 'min_reader_version'), 1) < 3 THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is sealed, and a sealed '
            'record needs min_reader_version 3', NEW.tenant, NEW.seq;
    ELSIF NOT EXISTS (SELECT 1 FROM {schema}.encryption_keys k WHERE k.tenant = NEW.tenant
                      AND k.purpose = 'dek' AND k.dek_id = (NEW.record_json::json ->> 'dek')
                      FOR KEY SHARE) THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is sealed under a key the '
            'store does not hold', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another record id',
            NEW.tenant, NEW.seq;
    END IF;
    SELECT c.v2_from_seq, c.genesis_version INTO v2_from, form_version FROM {schema}.chain_meta c
        WHERE c.tenant = NEW.tenant;
    IF v2_from IS NULL THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % needs its chain_meta row',
            NEW.tenant, NEW.seq;
    END IF;
    IF NEW.seq >= v2_from THEN
        IF NEW.tenant IS DISTINCT FROM (NEW.record_json::json ->> 'tenant') THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another tenant in '
                'its record', NEW.tenant, NEW.seq;
        END IF;
        IF form_version = 1 AND NEW.seq = v2_from
           AND NOT EXISTS (SELECT 1 FROM {schema}.tenant_checkpoints k
                           WHERE k.tenant = NEW.tenant AND k.seq = v2_from - 1) THEN
            RAISE EXCEPTION 'attenuo: the first row of tenant % after its imported section needs the checkpoint of its head',
                NEW.tenant;
        END IF;
    ELSE
        IF (NEW.record_json::json -> 'tenant') IS NOT NULL THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is in the imported '
                'section and names a tenant in its record', NEW.tenant, NEW.seq;
        END IF;
        IF NOT pg_catalog.pg_has_role(current_user,
               (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID),
               'MEMBER') THEN
            RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is in the imported '
                'section, written only by the schema''s owner', NEW.tenant, NEW.seq;
        END IF;
    END IF;
    IF NEW.at IS NULL OR NEW.at IS DISTINCT FROM (NEW.record_json::json ->> 'at')
       OR NEW.at !~ ('^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     '([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another time than '
            'its record', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.at::timestamptz > pg_catalog.clock_timestamp() + interval '1 day'
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is dated more than a day '
            'ahead of the clock', NEW.tenant, NEW.seq;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION audit_pending_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: a pending record names another record id';
    END IF;
    IF (NEW.record_json::json -> 'sealed') IS NOT NULL
       AND ((NEW.record_json::json ->> 'sealed') IS DISTINCT FROM 'attenuo-sealed-record-v1'
            OR pg_catalog.json_typeof(NEW.record_json::json -> 'dek') IS DISTINCT FROM 'string') THEN
        RAISE EXCEPTION 'attenuo: a pending record is sealed in a form this schema does not know';
    END IF;
    IF (NEW.tenant = 'default' AND (NEW.record_json::json ->> 'tenant') IS NOT NULL)
       OR (NEW.tenant <> 'default'
           AND NEW.tenant IS DISTINCT FROM (NEW.record_json::json ->> 'tenant')) THEN
        RAISE EXCEPTION 'attenuo: a pending record of tenant % names another tenant',
            NEW.tenant;
    END IF;
    IF (NEW.record_json::json -> 'sealed') IS NOT NULL
       AND COALESCE((SELECT m.value::bigint FROM {schema}.audit_meta m
                    WHERE m.key = 'min_reader_version'), 1) < 3 THEN
        RAISE EXCEPTION 'attenuo: a pending record is sealed, and a sealed record needs '
            'min_reader_version 3';
    END IF;
    IF (NEW.record_json::json -> 'sealed') IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM {schema}.encryption_keys k WHERE k.tenant = NEW.tenant
                       AND k.purpose = 'dek' AND k.dek_id = (NEW.record_json::json ->> 'dek')
                       FOR KEY SHARE) THEN
        RAISE EXCEPTION 'attenuo: a pending record is sealed under a key the store does not hold';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION audit_meta_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    owner BOOLEAN := pg_catalog.pg_has_role(current_user,
        (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER');
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF NEW.key = 'min_reader_version' AND NEW.value !~ '^[1-9][0-9]{0,8}$' THEN
        RAISE EXCEPTION 'attenuo: audit_meta min_reader_version is a decimal integer from 1, of at most 9 digits';
    END IF;
    IF NEW.key = 'dpop_max_iat' AND NEW.value !~ '^(0|[1-9][0-9]{0,17})$' THEN
        RAISE EXCEPTION 'attenuo: audit_meta % is a decimal integer, not negative', NEW.key;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.key IN ('entry_hash', 'entry_hash_sealed', 'min_reader_version',
                       'import_from_sqlite')
           AND NOT owner THEN
            RAISE EXCEPTION 'attenuo: audit_meta % is written by a migration', NEW.key;
        END IF;
        IF (NEW.key = 'tenancy' OR pg_catalog.left(NEW.key, 14) = 'tenant_import:')
           AND NOT owner THEN
            RAISE EXCEPTION 'attenuo: audit_meta % is written only by the schema''s owner',
                NEW.key;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.key IS DISTINCT FROM OLD.key THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF OLD.key = 'tenancy' OR pg_catalog.left(OLD.key, 14) = 'tenant_import:' THEN
        RAISE EXCEPTION 'attenuo: audit_meta % is written once and never changed', OLD.key;
    END IF;
    IF OLD.key IN ('entry_hash', 'entry_hash_sealed') AND NEW.value IS DISTINCT FROM OLD.value THEN
        RAISE EXCEPTION 'attenuo: the entry hash construction never changes';
    END IF;
    IF OLD.key = 'min_reader_version' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT owner THEN
        RAISE EXCEPTION 'attenuo: audit_meta min_reader_version is changed by a migration';
    END IF;
    IF OLD.key = 'import_from_sqlite' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT owner THEN
        RAISE EXCEPTION 'attenuo: audit_meta import_from_sqlite is written by an import';
    END IF;
    IF OLD.key IN ('min_reader_version', 'dpop_max_iat')
       AND NEW.value::bigint < OLD.value::bigint THEN
        RAISE EXCEPTION 'attenuo: audit_meta % only grows', OLD.key;
    END IF;
    RETURN NEW;
END $$;
INSERT INTO audit_meta (key, value) VALUES ('entry_hash_sealed', 'attenuo-audit-entry-v3');
ALTER TABLE audit_export_cursors ALTER COLUMN blind_key DROP NOT NULL;
ALTER TABLE audit_export_cursors ADD COLUMN blind_key_wrapped BYTEA NULL
    CHECK (length(blind_key_wrapped) BETWEEN 1 AND 1024);
ALTER TABLE audit_export_cursors ADD CONSTRAINT audit_export_cursors_one_blind_key
    CHECK ((blind_key IS NULL) <> (blind_key_wrapped IS NULL));
ALTER TABLE tenant_export_cursors ALTER COLUMN blind_key DROP NOT NULL;
ALTER TABLE tenant_export_cursors ADD COLUMN blind_key_wrapped BYTEA NULL
    CHECK (length(blind_key_wrapped) BETWEEN 1 AND 1024);
ALTER TABLE tenant_export_cursors ADD CONSTRAINT tenant_export_cursors_one_blind_key
    CHECK ((blind_key IS NULL) <> (blind_key_wrapped IS NULL));
CREATE OR REPLACE FUNCTION audit_export_cursor_guard() RETURNS trigger LANGUAGE plpgsql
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
        OR NEW.blind_key IS DISTINCT FROM OLD.blind_key
        OR NEW.blind_key_wrapped IS DISTINCT FROM OLD.blind_key_wrapped) THEN
        RAISE EXCEPTION 'attenuo: an export cursor only moves forward';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tenant_export_cursor_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h BIGINT;
BEGIN
    SELECT seq INTO h FROM {schema}.tenant_audit_heads WHERE tenant = NEW.tenant;
    IF NEW.delivered_seq > coalesce(h, 0) THEN
        RAISE EXCEPTION 'attenuo: an export cursor is not moved past the head';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.delivered_seq < OLD.delivered_seq
        OR NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.name IS DISTINCT FROM OLD.name OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.blind_key IS DISTINCT FROM OLD.blind_key
        OR NEW.blind_key_wrapped IS DISTINCT FROM OLD.blind_key_wrapped) THEN
        RAISE EXCEPTION 'attenuo: an export cursor only moves forward';
    END IF;
    RETURN NEW;
END $$;
CREATE TABLE encryption_keys (
    tenant        TEXT   NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'),
    dek_id        TEXT   NOT NULL CHECK (dek_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    purpose       TEXT   NOT NULL CHECK (purpose IN ('dek', 'index')),
    kek_backend   TEXT   NOT NULL CHECK (kek_backend ~ '^[a-z0-9-]{1,32}$'),
    kek_ref       TEXT   NOT NULL CHECK (length(kek_ref) BETWEEN 1 AND 512),
    kek_version   BIGINT NOT NULL CHECK (kek_version >= 1),
    wrapped       BYTEA  NOT NULL CHECK (length(wrapped) BETWEEN 1 AND 8192),
    commitment    TEXT   NOT NULL CHECK (commitment ~ '^[0-9a-f]{64}$'),
    state         TEXT   NOT NULL CHECK (state IN ('spare', 'active', 'retired')),
    claimed_by    TEXT   NULL CHECK (claimed_by ~ '^[!-~]{1,64}/[0-9a-f]{32}$'),
    claimed_epoch BIGINT NULL CHECK (claimed_epoch >= 0),
    created_at    TEXT   NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    retired_at    TEXT   NULL CHECK (retired_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    PRIMARY KEY (tenant, dek_id),
    CONSTRAINT encryption_keys_spare_claimed
        CHECK (state <> 'spare' OR (claimed_by IS NOT NULL AND claimed_epoch IS NOT NULL)),
    CONSTRAINT encryption_keys_retired_at CHECK ((state = 'retired') = (retired_at IS NOT NULL))
);
CREATE TABLE encryption_state (
    tenant           TEXT PRIMARY KEY CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'),
    values_sealed_at TEXT NULL CHECK (values_sealed_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$')
);
CREATE TABLE encryption_forget (
    tenant     TEXT   PRIMARY KEY CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'),
    generation BIGINT NOT NULL CHECK (generation >= 1)
);
CREATE FUNCTION encryption_state_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: encryption_state rows are never deleted';
    END IF;
    BEGIN
        PERFORM NEW.values_sealed_at::timestamptz;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'attenuo: values_sealed_at of tenant % is not a time', NEW.tenant;
    END;
    IF TG_OP = 'INSERT' THEN
        RETURN NEW;
    END IF;
    IF NEW.tenant IS DISTINCT FROM OLD.tenant THEN
        RAISE EXCEPTION 'attenuo: encryption_state rows are never renamed';
    END IF;
    IF OLD.values_sealed_at IS NOT NULL
       AND NEW.values_sealed_at IS DISTINCT FROM OLD.values_sealed_at THEN
        RAISE EXCEPTION 'attenuo: the values of tenant % are sealed; values_sealed_at never changes',
            OLD.tenant;
    END IF;
    RETURN NEW;
END $$;
CREATE FUNCTION encryption_forget_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: encryption_forget rows are never deleted';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.generation IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'attenuo: the forget marker of tenant % starts at 1', NEW.tenant;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant IS DISTINCT FROM OLD.tenant THEN
        RAISE EXCEPTION 'attenuo: encryption_forget rows are never renamed';
    END IF;
    IF NEW.generation IS DISTINCT FROM OLD.generation + 1 THEN
        RAISE EXCEPTION 'attenuo: the forget marker of tenant % moves up by one', OLD.tenant;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER encryption_state_changes BEFORE INSERT OR UPDATE OR DELETE ON encryption_state
    FOR EACH ROW EXECUTE FUNCTION encryption_state_guard();
CREATE FUNCTION encryption_keys_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    BEGIN
        PERFORM NEW.created_at::timestamptz, NEW.retired_at::timestamptz;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'attenuo: a key row of tenant % holds a time that is not a time',
            NEW.tenant;
    END;
    RETURN NEW;
END $$;
CREATE TRIGGER encryption_keys_times BEFORE INSERT OR UPDATE ON encryption_keys
    FOR EACH ROW EXECUTE FUNCTION encryption_keys_guard();
CREATE TRIGGER encryption_state_no_truncate BEFORE TRUNCATE ON encryption_state
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER encryption_forget_changes BEFORE INSERT OR UPDATE OR DELETE ON encryption_forget
    FOR EACH ROW EXECUTE FUNCTION encryption_forget_guard();
CREATE TRIGGER encryption_forget_no_truncate BEFORE TRUNCATE ON encryption_forget
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE FUNCTION encryption_shred(p_tenant TEXT) RETURNS BIGINT LANGUAGE plpgsql VOLATILE
    SECURITY DEFINER SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    deleted BIGINT;
BEGIN
    IF p_tenant IS NULL OR p_tenant !~ '^[a-z][a-z0-9-]{0,39}$'
       OR p_tenant IN ('default', 'platform') THEN
        RAISE EXCEPTION 'attenuo: only the keys of a tenant other than the default and the platform are shredded';
    END IF;
    IF NULLIF(pg_catalog.current_setting('attenuo.tenant', true), '') IS DISTINCT FROM p_tenant
    THEN
        RAISE EXCEPTION 'attenuo: the keys of tenant % are shredded in a transaction of that tenant',
            p_tenant;
    END IF;
    DELETE FROM {schema}.encryption_keys k WHERE k.tenant = p_tenant;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    INSERT INTO {schema}.encryption_forget AS f (tenant, generation) VALUES (p_tenant, 1)
        ON CONFLICT (tenant) DO UPDATE SET generation = f.generation + 1;
    RETURN deleted;
END $$;
REVOKE ALL ON FUNCTION encryption_shred(TEXT) FROM PUBLIC;
"#,
    encryption_tenant_tables!(row_security)
);

/// The step of [`REPLACED_KEYS_SCHEMA`]: what a rewrap needs (ADR-0040 section 3, plan PR 10).
///
/// The runtime role may not write the columns of a wrapped key, nor `budget_meta`. Two functions
/// do, and only these two things: `encryption_replace_wrapped` puts another wrapped key in the
/// place of the one of a key row, with the name and version of its KEK, and
/// `encryption_replace_run_limit_keys` puts three envelopes in the place of the three sealed
/// run-limit keys. Each compares what stands there with what the caller read, under a row lock,
/// and answers `false` for anything else. The first never goes to an older version of the same
/// KEK; the second takes and replaces only the form of a sealed value, never a clear key. The
/// tenant is the transaction's own (`attenuo.tenant`), as for row-level security.
///
/// Neither can tell whether the new bytes hold the same key: only the KEK can. The server looks
/// before it calls them. So what is replaced is kept, by the same statement's transaction, in
/// `encryption_replaced`: the table's owner can put it back. No role is granted anything on it,
/// so the runtime role neither reads nor changes what it holds. `encryption_shred` deletes the
/// rows of its tenant there too.
const V_REPLACED: &str = concat!(
    r#"CREATE TABLE encryption_replaced (
    n           BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      TEXT        NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'),
    kind        TEXT        NOT NULL CHECK (kind IN ('key', 'run_limit_key')),
    id          TEXT        NOT NULL CHECK (id ~ '^[A-Za-z0-9_-]{1,64}$'),
    kek_backend TEXT        NULL,
    kek_ref     TEXT        NULL,
    kek_version BIGINT      NULL,
    wrapped     BYTEA       NULL,
    sealed      TEXT        NULL,
    replaced_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CONSTRAINT encryption_replaced_form CHECK (CASE kind
        WHEN 'key' THEN sealed IS NULL AND wrapped IS NOT NULL AND kek_backend IS NOT NULL
            AND kek_ref IS NOT NULL AND kek_version IS NOT NULL
        ELSE sealed IS NOT NULL AND wrapped IS NULL AND kek_backend IS NULL
            AND kek_ref IS NULL AND kek_version IS NULL AND tenant = 'default' END)
);
CREATE INDEX encryption_replaced_row_idx ON encryption_replaced (tenant, kind, id, n);
CREATE FUNCTION encryption_replace_wrapped(p_dek_id TEXT, p_before BYTEA, p_kek_backend TEXT,
    p_kek_ref TEXT, p_kek_version BIGINT, p_wrapped BYTEA) RETURNS BOOLEAN
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    of_tenant TEXT := NULLIF(pg_catalog.current_setting('attenuo.tenant', true), '');
    held {schema}.encryption_keys%ROWTYPE;
BEGIN
    IF of_tenant IS NULL THEN
        RAISE EXCEPTION 'attenuo: a wrapped key is replaced in a transaction of its tenant';
    END IF;
    SELECT k.* INTO held FROM {schema}.encryption_keys k
        WHERE k.tenant = of_tenant AND k.dek_id = p_dek_id FOR NO KEY UPDATE;
    IF NOT FOUND OR held.wrapped IS DISTINCT FROM p_before THEN
        RETURN false;
    END IF;
    IF held.kek_backend IS NOT DISTINCT FROM p_kek_backend
       AND held.kek_ref IS NOT DISTINCT FROM p_kek_ref
       AND (p_kek_version >= held.kek_version) IS NOT TRUE THEN
        RETURN false;
    END IF;
    INSERT INTO {schema}.encryption_replaced
        (tenant, kind, id, kek_backend, kek_ref, kek_version, wrapped)
        VALUES (held.tenant, 'key', held.dek_id, held.kek_backend, held.kek_ref,
                held.kek_version, held.wrapped);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the wrapped key was not kept';
    END IF;
    UPDATE {schema}.encryption_keys k
        SET kek_backend = p_kek_backend, kek_ref = p_kek_ref, kek_version = p_kek_version,
            wrapped = p_wrapped
        WHERE k.tenant = held.tenant AND k.dek_id = held.dek_id;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION encryption_replace_wrapped(TEXT, BYTEA, TEXT, TEXT, BIGINT, BYTEA)
    FROM PUBLIC;
CREATE FUNCTION encryption_replace_run_limit_keys(p_before TEXT[], p_now TEXT[]) RETURNS BOOLEAN
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    names CONSTANT TEXT[] := ARRAY['value_key', 'span_key', 'user_key'];
    held TEXT;
BEGIN
    IF NULLIF(pg_catalog.current_setting('attenuo.tenant', true), '') IS DISTINCT FROM 'default'
    THEN
        RAISE EXCEPTION 'attenuo: the run-limit keys are replaced in a transaction of the default tenant';
    END IF;
    IF pg_catalog.array_ndims(p_now) IS DISTINCT FROM 1
       OR pg_catalog.array_lower(p_now, 1) IS DISTINCT FROM 1
       OR pg_catalog.array_upper(p_now, 1) IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'attenuo: the three run-limit keys are replaced together';
    END IF;
    FOR i IN 1..3 LOOP
        BEGIN
            IF pg_catalog.left(p_now[i], 1) IS DISTINCT FROM '{'
               OR (p_now[i]::pg_catalog.jsonb ->> 'sealed')
                  IS DISTINCT FROM 'attenuo-sealed-value-v1' THEN
                RAISE EXCEPTION 'attenuo: a run-limit key is replaced only by a sealed one';
            END IF;
        EXCEPTION WHEN data_exception THEN
            RAISE EXCEPTION 'attenuo: a run-limit key is replaced only by a sealed one';
        END;
    END LOOP;
    FOR i IN 1..3 LOOP
        SELECT m.value INTO held FROM {schema}.budget_meta m WHERE m.key = names[i] FOR UPDATE;
        IF held IS NULL OR held IS DISTINCT FROM p_before[i]
           OR pg_catalog.left(held, 1) IS DISTINCT FROM '{' THEN
            RETURN false;
        END IF;
    END LOOP;
    FOR i IN 1..3 LOOP
        INSERT INTO {schema}.encryption_replaced (tenant, kind, id, sealed)
            SELECT 'default', 'run_limit_key', m.key, m.value
            FROM {schema}.budget_meta m WHERE m.key = names[i];
        IF NOT FOUND THEN
            RAISE EXCEPTION 'attenuo: the run-limit key was not kept';
        END IF;
        UPDATE {schema}.budget_meta m SET value = p_now[i] WHERE m.key = names[i];
    END LOOP;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION encryption_replace_run_limit_keys(TEXT[], TEXT[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION encryption_shred(p_tenant TEXT) RETURNS BIGINT LANGUAGE plpgsql VOLATILE
    SECURITY DEFINER SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    deleted BIGINT;
BEGIN
    IF p_tenant IS NULL OR p_tenant !~ '^[a-z][a-z0-9-]{0,39}$'
       OR p_tenant IN ('default', 'platform') THEN
        RAISE EXCEPTION 'attenuo: only the keys of a tenant other than the default and the platform are shredded';
    END IF;
    IF NULLIF(pg_catalog.current_setting('attenuo.tenant', true), '') IS DISTINCT FROM p_tenant
    THEN
        RAISE EXCEPTION 'attenuo: the keys of tenant % are shredded in a transaction of that tenant',
            p_tenant;
    END IF;
    DELETE FROM {schema}.encryption_keys k WHERE k.tenant = p_tenant;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    DELETE FROM {schema}.encryption_replaced r WHERE r.tenant = p_tenant;
    INSERT INTO {schema}.encryption_forget AS f (tenant, generation) VALUES (p_tenant, 1)
        ON CONFLICT (tenant) DO UPDATE SET generation = f.generation + 1;
    RETURN deleted;
END $$;
"#,
    replaced_tenant_tables!(row_security)
);

/// Version 22: the accounts and groups of console operators (`crate::console_accounts`), as
/// SQLite's migration 22 has them, with `boolean` for the marks and `bigint` for the numbers.
/// The runtime role gets `SELECT, INSERT, UPDATE, DELETE` on the four tables
/// ([`RUNTIME_TABLES`]); the prune role nothing. The columns are added without rewriting a row.
const V22: &str = "ALTER TABLE console_logins
    ADD COLUMN started_at_change BIGINT NOT NULL DEFAULT 0;
ALTER TABLE console_sessions ADD COLUMN external_id TEXT NULL;
ALTER TABLE console_sessions ADD COLUMN client_id TEXT NULL;
CREATE INDEX console_sessions_account_idx ON console_sessions (issuer, external_id);
CREATE TABLE console_accounts (
    id            TEXT    PRIMARY KEY,
    issuer        TEXT    NOT NULL,
    external_id   TEXT    NOT NULL,
    user_name     TEXT    NOT NULL,
    user_name_key TEXT    NOT NULL,
    state         TEXT    NOT NULL CHECK (state IN ('active', 'inactive', 'deleted')),
    held          BOOLEAN NOT NULL DEFAULT false,
    last_change   BIGINT  NOT NULL DEFAULT 0 CHECK (last_change >= 0),
    created_at    BIGINT  NOT NULL,
    updated_at    BIGINT  NOT NULL
);
CREATE UNIQUE INDEX console_accounts_external_idx ON console_accounts (issuer, external_id);
CREATE UNIQUE INDEX console_accounts_name_idx ON console_accounts (issuer, user_name_key)
    WHERE state <> 'deleted';
CREATE TABLE console_groups (
    id               TEXT    PRIMARY KEY,
    issuer           TEXT    NOT NULL,
    display_name     TEXT    NOT NULL,
    display_name_key TEXT    NOT NULL,
    external_id      TEXT    NULL,
    incomplete       BOOLEAN NOT NULL DEFAULT false,
    created_at       BIGINT  NOT NULL,
    updated_at       BIGINT  NOT NULL
);
CREATE UNIQUE INDEX console_groups_external_idx ON console_groups (issuer, external_id)
    WHERE external_id IS NOT NULL;
CREATE UNIQUE INDEX console_groups_name_idx ON console_groups (issuer, display_name_key)
    WHERE external_id IS NULL;
CREATE TABLE console_group_members (
    group_id   TEXT NOT NULL,
    account_id TEXT NOT NULL,
    PRIMARY KEY (group_id, account_id)
);
CREATE INDEX console_group_members_account_idx ON console_group_members (account_id);
CREATE TABLE console_scim_state (
    id               BIGINT PRIMARY KEY CHECK (id = 1),
    change_counter   BIGINT NOT NULL DEFAULT 0 CHECK (change_counter >= 0),
    unknown_change   BIGINT NOT NULL DEFAULT 0 CHECK (unknown_change >= 0),
    issuer           TEXT   NULL,
    client_id        TEXT   NULL,
    join_claim       TEXT   NULL,
    unknown_accounts TEXT   NULL CHECK (unknown_accounts IN ('refuse', 'allow')),
    CHECK ((issuer IS NULL) = (client_id IS NULL)
        AND (issuer IS NULL) = (join_claim IS NULL)
        AND (issuer IS NULL) = (unknown_accounts IS NULL))
);";

/// The step of [`SIGN_INS_SCHEMA`] (ADR-0050), as SQLite's: the rows of console sign-ins in
/// progress go, and with them the sign-ins; the marks of used ones and the cancel counter come.
/// The runtime role gets `SELECT, INSERT, UPDATE, DELETE` on the marks ([`RUNTIME_TABLES`]); the
/// prune role nothing.
const V_SIGN_INS: &str = "DROP TABLE console_logins;
CREATE TABLE console_used_sign_ins (
    state_sha256 BYTEA  PRIMARY KEY CHECK (length(state_sha256) = 32),
    keep_until   BIGINT NOT NULL
);
CREATE INDEX console_used_sign_ins_until_idx ON console_used_sign_ins (keep_until);
ALTER TABLE console_scim_state
    ADD COLUMN cancel_counter BIGINT NOT NULL DEFAULT 0 CHECK (cancel_counter >= 0);";

/// The step of [`LEFT_OUT_SCHEMA`], as SQLite's: whether the span index of a run may lack some of
/// what its results held, true on every row there is, and what an approval shows of it. A
/// constant default, so no row is rewritten.
const V_LEFT_OUT: &str = "ALTER TABLE run_labels
    ADD COLUMN left_out BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE approvals
    ADD COLUMN index_incomplete BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN args_left_out BIGINT NOT NULL DEFAULT 0 CHECK (args_left_out >= 0);";

/// Version 23: the delegated token keys (ADR-0041 section 2), as SQLite's version 23. One new
/// table, empty, which no server writes yet.
///
/// `delegated_keys` holds the certificate of each delegated token key, one row per
/// `(tenant, kid)`, for every tenant but the platform, which signs no tokens. It has row-level
/// security as the other tenant tables. The forms are those of `DelegatedKeyRow::check`
/// (`crate::delegated_keys`); that the certificate says the same as the columns is checked
/// there only. `delegated_keys_guard` casts the times to `timestamptz` and reads the
/// certificate as a JSON object, on an insert and an update alike.
///
/// A row is written once. The guard refuses every change but `withdrawn_at` from null to a
/// time, and every delete, for the schema's owner too; a truncate is refused as for the audit
/// tables. The runtime role may insert a row and change `withdrawn_at`, and has no `DELETE`.
/// A row may be inserted with `withdrawn_at` set, as the import of a SQLite store does.
///
/// The platform scope is set first (the rule of version 13); no other table is read or
/// changed.
const V23: &str = concat!(
    r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
CREATE TABLE delegated_keys (
    tenant       TEXT   NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'
                                        AND tenant <> 'platform'),
    kid          TEXT   NOT NULL CHECK (kid ~ '^[A-Za-z0-9_-]{1,64}$'),
    node         TEXT   NOT NULL CHECK (node ~ '^[!-~]{1,97}$'),
    epoch        BIGINT NULL CHECK (epoch >= 0),
    certified_by TEXT   NOT NULL CHECK (certified_by ~ '^[A-Za-z0-9_-]{1,64}$'),
    not_before   BIGINT NOT NULL CHECK (not_before >= 0),
    not_after    BIGINT NOT NULL,
    verify_until BIGINT NOT NULL CHECK (verify_until <= 253402300799),
    certificate  TEXT   NOT NULL CHECK (octet_length(certificate) <= 4096),
    created_at   TEXT   NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    withdrawn_at TEXT   NULL CHECK (withdrawn_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    PRIMARY KEY (tenant, kid),
    CONSTRAINT delegated_keys_signs CHECK (not_after > not_before),
    CONSTRAINT delegated_keys_verifies CHECK (verify_until >= not_after)
);
CREATE INDEX delegated_keys_in_force_idx ON delegated_keys (tenant, verify_until);
CREATE FUNCTION delegated_keys_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: delegated_keys rows are never deleted';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.tenant, NEW.kid, NEW.node, NEW.epoch, NEW.certified_by, NEW.not_before,
            NEW.not_after, NEW.verify_until, NEW.certificate, NEW.created_at)
           IS DISTINCT FROM
           (OLD.tenant, OLD.kid, OLD.node, OLD.epoch, OLD.certified_by, OLD.not_before,
            OLD.not_after, OLD.verify_until, OLD.certificate, OLD.created_at) THEN
            RAISE EXCEPTION 'attenuo: only withdrawn_at of a delegated key changes';
        END IF;
        IF OLD.withdrawn_at IS NOT NULL
           AND NEW.withdrawn_at IS DISTINCT FROM OLD.withdrawn_at THEN
            RAISE EXCEPTION 'attenuo: a delegated key is withdrawn; withdrawn_at never changes';
        END IF;
    END IF;
    BEGIN
        PERFORM NEW.created_at::timestamptz, NEW.withdrawn_at::timestamptz;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'attenuo: a delegated key of tenant % holds a time that is not a time',
            NEW.tenant;
    END;
    BEGIN
        IF pg_catalog.json_typeof(NEW.certificate::json) = 'object' THEN
            RETURN NEW;
        END IF;
    EXCEPTION WHEN data_exception THEN
        NULL;
    END;
    RAISE EXCEPTION 'attenuo: the certificate of a delegated key of tenant % is not a JSON object',
        NEW.tenant;
END $$;
CREATE TRIGGER delegated_keys_changes BEFORE INSERT OR UPDATE OR DELETE ON delegated_keys
    FOR EACH ROW EXECUTE FUNCTION delegated_keys_guard();
CREATE TRIGGER delegated_keys_no_truncate BEFORE TRUNCATE ON delegated_keys
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
"#,
    delegation_tenant_tables!(row_security)
);

/// Version 24: indexes for a cluster with many tenants. Nothing else changes and no row is
/// written.
///
/// - `checkpoint_deliveries_newest_idx` (sink, kind, seq) named no chain, so a read of one
///   chain's newest deliveries went through every chain's rows. Two partial indexes take its
///   place, and each row is in one of them: the default chain's rows, which name no chain (an
///   index that begins with `chain` gives no order under `chain IS NULL`), and the tenants',
///   by chain.
/// - `tenant_audit_admin_idx`: the allowed admin records of each tenant's chain by tool, for the
///   read of the last one that retired a tenant's name or served it again ([`crate::names`]):
///   most chains have none, and without the index a read finds that out only at the end of the
///   chain. The tool is that of the column, which in a sealed chain is a keyed tag. An append of
///   any other record does not touch it. A statement that shall use it names both conditions
///   as they stand here (not as parameters), or a general plan passes it by.
///
/// The index of `tenant_audit` is made first: it reads that table once, which on a large log
/// is most of the step's time, and the other table is not locked for it. The old index goes
/// last, since dropping it also holds up reads of the deliveries until the step commits.
pub(super) const V24: &str =
    "CREATE INDEX tenant_audit_admin_idx ON tenant_audit (tenant, tool, seq)
    WHERE kind = 'admin' AND decision = 'allow';
CREATE INDEX checkpoint_deliveries_default_idx ON checkpoint_deliveries (sink, kind, seq, id)
    WHERE chain IS NULL;
CREATE INDEX checkpoint_deliveries_chain_idx ON checkpoint_deliveries (chain, sink, kind, seq, id)
    WHERE chain IS NOT NULL;
DROP INDEX checkpoint_deliveries_newest_idx;";

/// Version 25: the entries of the newest record of the digests in force
/// (`cluster_in_force_entries`), one row per name, for a cluster with thousands of tenants. The
/// record signs one digest over all of them (`tenants`), so its text stays short.
///
/// The rows are of the newest record only, so they are changed and deleted. A trigger takes the
/// share lock of the leader epoch once for each statement that changes them, and refuses a
/// statement that leaves a row with another epoch.
/// It cannot tell the leader's rows from others: the digest in the signed record does.
const V25: &str = "CREATE TABLE cluster_in_force_entries (
    name   TEXT   PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    digest TEXT   NOT NULL CHECK (length(digest) BETWEEN 1 AND 64),
    epoch  BIGINT NOT NULL CHECK (epoch > 0),
    seq    BIGINT NOT NULL CHECK (seq > 0)
);
CREATE FUNCTION cluster_in_force_entries_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
BEGIN
    leader := {schema}.cluster_epoch_locked();
    IF TG_OP <> 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM changed c WHERE c.epoch IS DISTINCT FROM leader) THEN
            RAISE EXCEPTION 'attenuo: an entry of the digests in force is written only at the '
                'leader epoch now';
        END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER cluster_in_force_entries_inserts AFTER INSERT ON cluster_in_force_entries
    REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_in_force_entries_guard();
CREATE TRIGGER cluster_in_force_entries_updates AFTER UPDATE ON cluster_in_force_entries
    REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_in_force_entries_guard();
CREATE TRIGGER cluster_in_force_entries_deletes AFTER DELETE ON cluster_in_force_entries
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_in_force_entries_guard();
CREATE TRIGGER cluster_in_force_entries_no_truncate BEFORE TRUNCATE ON cluster_in_force_entries
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();";

/// The version [`KEY_HISTORY_SCHEMA`](crate::key_history::KEY_HISTORY_SCHEMA): the key history
/// ([`crate::key_history`]), as SQLite's step of the same version. One new table, empty, which
/// no server writes yet.
///
/// `key_history` holds one row per event of a key, `(tenant, n)`, for every tenant and the
/// platform, which has an audit chain of its own. It has row-level security as the other tenant
/// tables. The forms are those of `KeyHistoryRow::check`, all of them: the table takes no row
/// that a read refuses. `source` is held to its form and not to a list, so that a new key
/// service needs no schema step; a new event does. `n` ends at `KEY_HISTORY_MAX`.
///
/// `kid` is the digest of `public_key` as `Issuer::public_key_id` makes it: the first 16 bytes
/// of the SHA-256 over the key in its DER form (the 12 bytes `302a..2100` that begin every
/// Ed25519 public key, then the key), in base64url without padding. `sha256(bytea)` is in
/// Postgres 11 and later, and attenuo needs 15.
///
/// A row is only added. `key_history_guard` refuses every update and every delete, for the
/// schema's owner too, an insert whose `n` is not one more than the tenant's highest, and one
/// whose `kid` is not that of its key; a truncate is refused as for the audit tables. Of two
/// transactions that add the same `n`, which do not see each other's rows, the primary key refuses
/// the second. The runtime role may read and insert, and has no right to change or delete.
///
/// The platform scope is set first (the rule of version 13); no other table is read or
/// changed.
const V_KEY_HISTORY: &str = concat!(
    r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
CREATE TABLE key_history (
    tenant      TEXT    NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'),
    n           BIGINT  NOT NULL CHECK (n BETWEEN 1 AND 10000),
    event       TEXT    NOT NULL CHECK (event IN ('audit', 'audit_before', 'audit_dropped',
                                                  'tokens_direct', 'tokens_delegated')),
    kid         TEXT    NOT NULL CHECK (kid ~ '^[A-Za-z0-9_-]{1,64}$'),
    public_key  BYTEA   NOT NULL CHECK (octet_length(public_key) = 32),
    source      TEXT    NOT NULL CHECK (source ~ '^[a-z0-9_]{1,32}$'),
    at          BIGINT  NOT NULL CHECK (at BETWEEN 0 AND 253402300799),
    longest     BIGINT  NULL CHECK (longest BETWEEN 1 AND 253402300799),
    first_known BOOLEAN NOT NULL,
    epoch       BIGINT  NULL CHECK (epoch >= 0),
    PRIMARY KEY (tenant, n),
    CONSTRAINT key_history_longest
        CHECK ((longest IS NOT NULL) = (event IN ('tokens_direct', 'tokens_delegated'))),
    CONSTRAINT key_history_external
        CHECK (source <> 'file' OR event NOT IN ('audit_before', 'audit_dropped'))
);
CREATE FUNCTION key_history_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'attenuo: key_history rows are only added';
    END IF;
    IF NEW.n IS DISTINCT FROM
       (SELECT coalesce(max(h.n), 0) + 1 FROM key_history h WHERE h.tenant = NEW.tenant) THEN
        RAISE EXCEPTION 'attenuo: row % of the key history of tenant % is not the next one',
            NEW.n, NEW.tenant;
    END IF;
    IF NEW.kid <> rtrim(translate(encode(substr(sha256(
        decode('302a300506032b6570032100', 'hex') || NEW.public_key), 1, 16), 'base64'),
        '+/', '-_'), '=') THEN
        RAISE EXCEPTION 'attenuo: row % of the key history of tenant % does not name its own key',
            NEW.n, NEW.tenant;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER key_history_changes BEFORE INSERT OR UPDATE OR DELETE ON key_history
    FOR EACH ROW EXECUTE FUNCTION key_history_guard();
CREATE TRIGGER key_history_no_truncate BEFORE TRUNCATE ON key_history
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
"#,
    history_tenant_tables!(row_security)
);

/// The connections of users (ADR-0046 section 8), as SQLite's step of the same version. One new
/// table, empty, which no server writes yet.
///
/// `user_connections` holds the credential of each user's sign-in at a provider, for every tenant
/// but the platform ([`crate::user_connections`]). It has row-level security as the other tenant
/// tables. `user_tag`, `user_info` and `credential` are sealed: a text there that has not the form
/// of a tag, or does not start as an envelope does, is not stored. Their limits are what the
/// largest token, the largest data and the longest user come to once sealed. `position` is the
/// order of the sign-ins, and the runtime role cannot write it. `id` sorts by its bytes whatever
/// the database's collation is, so the list goes by the index of the primary key.
///
/// A row says for its whole life whose it is. `user_connections_guard`, for the schema's owner
/// too, refuses an update that changes that, that does not count the version up by one, or that
/// is of a row whose user has to sign in again: such a row is only deleted. A new row is connected
/// and at version 1. It casts the times to `timestamptz`.
///
/// The platform scope is set first (the rule of version 13); no other table is read or changed.
const USER_CONNECTIONS_SQL: &str = concat!(
    r#"
SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);
CREATE TABLE user_connections (
    tenant     TEXT   NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$'
                                      AND tenant <> 'platform'),
    id         TEXT   COLLATE "C" NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    provider   TEXT   NOT NULL CHECK (provider ~ '^[A-Za-z0-9_-]{1,64}$'),
    user_tag   TEXT   NOT NULL CHECK (user_tag ~ '^t1:[0-9a-f]{32}$'),
    user_info  TEXT   NOT NULL CHECK (octet_length(user_info) <= 8192
                                      AND left(user_info, 7) = '{"ct":"'),
    credential TEXT   NULL CHECK (octet_length(credential) <= 65536
                                  AND left(credential, 7) = '{"ct":"'),
    state      TEXT   NOT NULL CHECK (state IN ('connected', 'sign_in_needed')),
    version    BIGINT NOT NULL CHECK (version >= 1),
    created_at TEXT   NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    updated_at TEXT   NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'),
    position   BIGINT GENERATED ALWAYS AS IDENTITY CHECK (position > 0),
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, user_tag, provider),
    UNIQUE (tenant, position),
    CONSTRAINT user_connections_credential_state
        CHECK ((state = 'connected') = (credential IS NOT NULL))
);
CREATE INDEX user_connections_provider_idx ON user_connections (tenant, provider, id);
CREATE FUNCTION user_connections_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.version <> 1 OR NEW.state <> 'connected' THEN
            RAISE EXCEPTION 'attenuo: a user connection begins connected and at version 1';
        END IF;
    ELSE
        IF (NEW.tenant, NEW.id, NEW.provider, NEW.user_tag, NEW.user_info, NEW.created_at,
            NEW.position)
           IS DISTINCT FROM
           (OLD.tenant, OLD.id, OLD.provider, OLD.user_tag, OLD.user_info, OLD.created_at,
            OLD.position) THEN
            RAISE EXCEPTION 'attenuo: whose a user connection is never changes';
        END IF;
        IF NEW.version IS DISTINCT FROM OLD.version + 1 THEN
            RAISE EXCEPTION 'attenuo: the version of a user connection goes up by one';
        END IF;
        IF OLD.state <> 'connected' THEN
            RAISE EXCEPTION 'attenuo: a user connection that needs a sign-in is only deleted';
        END IF;
    END IF;
    BEGIN
        PERFORM NEW.created_at::timestamptz, NEW.updated_at::timestamptz;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'attenuo: a user connection of tenant % holds a time that is not a time',
            NEW.tenant;
    END;
    RETURN NEW;
END $$;
CREATE TRIGGER user_connections_changes BEFORE INSERT OR UPDATE ON user_connections
    FOR EACH ROW EXECUTE FUNCTION user_connections_guard();
"#,
    connection_tenant_tables!(row_security)
);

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
    Migration {
        version: 13,
        description: "row-level security (ADR-0039 section 7): enabled and forced on every \
                      table with a `tenant` column, with a policy that lets a transaction read \
                      and write only the rows of the tenant in its `attenuo.tenant` setting, \
                      and one that lets a transaction whose `attenuo.scope` is `platform` read \
                      every row and write none",
        compatible_from: 13,
        sql: V13,
    },
    Migration {
        version: 14,
        description: "one audit chain per tenant (ADR-0039 section 6): `chain_meta`, \
                      `tenant_audit_heads`, `tenant_audit`, `tenant_checkpoints` and \
                      `tenant_audit_anchors`, keyed by the tenant, with the audit triggers made \
                      for them from one template (each head checked against its own tenant's \
                      rows, each row against its tenant's genesis and name), row-level security \
                      on each as in version 13, and the takeover guard also refusing a \
                      transaction that moved a tenant's head; all empty, the default chain \
                      unchanged",
        compatible_from: 14,
        sql: V14,
    },
    Migration {
        version: 15,
        description: "keeping and shipping a tenant's audit chain (ADR-0039 section 6): \
                      `audit_pending` gets a `tenant` column (every row the default tenant's) \
                      and row-level security, and its guards hold a pending record to its own \
                      tenant's chain; the delete and anchor guards of the tenants' chains made \
                      from the template of the default chain's, so the prune role prunes a \
                      tenant's chain behind its own anchor; `tenant_audit_chain_id_idx`; \
                      `checkpoint_deliveries` gets the `chain` of a delivery (NULL for the \
                      default chain); the default chain unchanged",
        compatible_from: 15,
        sql: V15,
    },
    Migration {
        version: 16,
        description: "each tenant's quotas (ADR-0039 section 8): the partial indexes \
                      `leases_tenant_expiry_idx` on `leases (tenant, expires_at)` (the expiry \
                      ordered byte by byte) and `leases_tenant_offset_idx` on the expiries not \
                      written in UTC, both of the leases not revoked, and \
                      `approvals_tenant_pending_idx` and `approvals_tenant_pending_offset_idx` \
                      likewise of the pending approvals, which count a tenant's live leases and \
                      pending approvals, and a `tenant` column (text, not null, default \
                      'default') on `used_credentials`, the tenant whose request recorded each \
                      single-use credential marker, with `used_credentials_tenant_idx` on \
                      `(tenant, expires_at)`; every existing marker is the default tenant's; the \
                      key stays global and the table has no row-level security; no row is \
                      rewritten",
        compatible_from: 16,
        sql: V16,
    },
    Migration {
        version: 17,
        description: "each tenant's notifiers and export sinks (ADR-0039 sections 6 and 7): a \
                      `tenant` column (text, not null, default 'default') on `notice_outbox`, \
                      the tenant whose notifier stores each notice, every existing notice the \
                      default tenant's, with row-level security; and `tenant_export_cursors`, \
                      the cursors of the `[[audit.export]]` sinks of the tenants' chains, keyed \
                      by tenant and sink name, empty, with row-level security and the guard of \
                      `audit_export_cursors` held to the tenant's own head; no row is rewritten",
        // A build of version 16 reads `notice_outbox` with no tenant setting, which row-level
        // security now answers with no row: it must not run on this schema.
        compatible_from: 17,
        sql: V17,
    },
    Migration {
        version: 18,
        description: "the tenancy markers and the names of tenants (ADR-0039 sections 7 and \
                      10): `audit_meta_guard` made again so that the keys `tenancy` and \
                      `tenant_import:*` are inserted only by the schema's owner and never \
                      changed; `tenant_names` (each name a tenant was served under, and whether \
                      it is retired), a platform table that only the platform scope reads or \
                      writes, whose rows are never deleted or renamed, empty; the record \
                      format gate on the inserts of `audit` and `tenant_audit`; no row is \
                      rewritten",
        // The guards are database functions and hold whatever build runs on the schema. A
        // build of version 17 is refused anyway: its start-up check lists the triggers a
        // schema may have and would refuse the ones this step adds (a schema with a trigger
        // it does not know reads as changed by hand), and its lease store does not check
        // `min_reader_version`. Marking the step incompatible makes that refusal plain
        // (`SchemaTooNew`) at open and at a takeover. `attenuo store migrate` does not check
        // for a node that holds the lease: stopping the older nodes first is the operator's.
        compatible_from: 18,
        sql: V18,
    },
    Migration {
        version: 19,
        description: "imported chains in the tenant tables (ADR-0039 section 6, point 15): \
                      `chain_meta` gets `base_seq` (bigint, not null, default 0) and checks \
                      that allow a chain imported from a single-tenant store (genesis version \
                      1, the global genesis, `v2_from_seq` past `base_seq`) beside a chain \
                      started here (version 2 from seq 1); `chain_meta_insert_guard` lets only \
                      the schema's owner write an imported chain's row; the head start, row, \
                      checkpoint and anchor guards of the tenants' chains made again for both \
                      forms, an imported section written only by the owner; no row is \
                      rewritten",
        // A build of version 18 reads an imported chain as one started here and would hold
        // its imported section to version 2 (it fails closed), and its start-up check would
        // refuse the trigger this step adds; marking the step incompatible makes that refusal
        // plain (`SchemaTooNew`).
        compatible_from: 19,
        sql: V19,
    },
    Migration {
        version: 20,
        description:
            "key ceilings per chain (tenancy design section 4.8): `audit_key_ceilings` gets \
                      `chain` (text, null: the default chain, every existing row), keyed by \
                      the unique index `audit_key_ceilings_key` on `(COALESCE(chain, ''), kid, \
                      signer_kid)` in place of its primary key; `audit_key_ceiling_guard` made \
                      again to cap a row of another chain at that chain's head, which the \
                      inserting transaction must see; a row of another chain is signed over \
                      bytes that name it; no row is rewritten",
        // A build of version 19 reads every row of `audit_key_ceilings` as a ceiling of the
        // default chain, and its insert names the primary key this step drops; marking the
        // step incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: 20,
        sql: V20,
    },
    Migration {
        version: 21,
        description: "customer-held encryption keys (ADR-0040 section 8): `encryption_keys`, \
                      `encryption_state` and `encryption_forget` with row-level security, key \
                      rows deleted only through `encryption_shred` (`SECURITY DEFINER`); record \
                      ids unique among a chain's rows; the v3 entry hash of a sealed record, taken \
                      once min_reader_version is 3 and under a key row of its tenant, in both \
                      chain checks and the pending check; `audit_meta.entry_hash_sealed`, written by \
                      a migration only; `blind_key_wrapped` beside a nullable `blind_key` on \
                      both export cursor tables, kept as written; no row is rewritten",
        // A build of version 20 compares `audit_meta_guard` with the body version 18 wrote
        // and would refuse the one this step makes again, and it does not know the new
        // tables; marking the step incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: 21,
        sql: V21,
    },
    Migration {
        version: 22,
        description: "accounts and groups of console operators (ADR-0045): `console_accounts`, \
                      `console_groups`, `console_group_members` and `console_scim_state`, \
                      platform tables with no `tenant` column, empty; `console_logins` gets \
                      `started_at_change` (0 for a sign-in in progress), `console_sessions` \
                      gets `external_id` and `client_id` (null for a session made before); no \
                      row is rewritten",
        // A build of version 21 makes console sessions without looking at `console_accounts`, so
        // one that took the lease over would let a blocked person in. Its start-up check of the
        // login's privileges would also refuse the grants on the new tables, but only at its
        // start; marking the step incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: 22,
        sql: V22,
    },
    Migration {
        version: crate::delegated_keys::DELEGATED_KEYS_SCHEMA,
        description: "delegated token keys (ADR-0041 section 2): `delegated_keys`, empty, with \
                      row-level security and the index `delegated_keys_in_force_idx`; a row is \
                      kept as written but for `withdrawn_at`, which is set once, and is never \
                      deleted (`delegated_keys_guard`); no other table is read or changed",
        // The start-up check of a build of version 22 refuses a login with grants it does not
        // know, and the runtime role gets those of the new table; marking the step
        // incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: crate::delegated_keys::DELEGATED_KEYS_SCHEMA,
        sql: V23,
    },
    Migration {
        version: 24,
        description: "indexes for many tenants: the newest deliveries of a chain \
                      (`checkpoint_deliveries_default_idx` and \
                      `checkpoint_deliveries_chain_idx`, in place of \
                      `checkpoint_deliveries_newest_idx`) and the allowed admin records of a \
                      tenant's chain by tool (`tenant_audit_admin_idx`); no row is \
                      written",
        // A build of version 23 would run on this schema as it is. The step has a number of
        // its own as every step does, so the two builds never write one schema side by side.
        compatible_from: 24,
        sql: V24,
    },
    Migration {
        version: 25,
        description: "the entries of the newest record of the digests in force, one row per \
                      name (`cluster_in_force_entries`), empty; `cluster_in_force` stays as it \
                      is, and the record signs one digest over the rows; no row is written",
        // The start-up check of a build of version 24 refuses a login with grants it does not
        // know, and that build would record a cluster with tenants in the older form; marking
        // the step incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: 25,
        sql: V25,
    },
    Migration {
        version: 26,
        description: "a second key ceiling of the default chain for the same key and signer when \
                      the first is 0 (tenancy design section 4.18): the unique index \
                      `audit_key_ceilings_key` gets a fourth column, `chain IS NULL AND ceiling \
                      = 0`; no row is read by the server or written",
        // A build of version 25 names the three columns of the old index in its insert of a
        // ceiling, which Postgres refuses without an index on exactly those; marking the step
        // incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: 26,
        sql: V26,
    },
    Migration {
        version: crate::chains::SINK_NOTES_STEP,
        description: "nothing: on SQLite the step adds the notes of what the checkpoint sink \
                      took, which Postgres keeps in `checkpoint_deliveries`",
        // As for version 24: a build of version 26 would run on this schema as it is.
        compatible_from: crate::chains::SINK_NOTES_STEP,
        sql: "-- nothing\n",
    },
    Migration {
        version: REPLACED_KEYS_SCHEMA,
        description: "wrapped keys replaced in place (ADR-0040 section 3): \
                      `encryption_replace_wrapped` and `encryption_replace_run_limit_keys` \
                      (`SECURITY DEFINER`), which first keep what they replace in \
                      `encryption_replaced`, a new table with row-level security that no login of \
                      the server reads or writes; `encryption_shred` deletes the tenant's rows \
                      there too; no row is read or written",
        // The start-up check of a build of the version before refuses a tenant table it does not
        // know; marking the step incompatible makes the refusal plain (`SchemaTooNew`).
        compatible_from: REPLACED_KEYS_SCHEMA,
        sql: V_REPLACED,
    },
    Migration {
        version: SIGN_INS_SCHEMA,
        description: "console sign-ins without a row (ADR-0050): `console_logins` is dropped with \
                      its rows, so a sign-in in progress has to be started again; \
                      `console_used_sign_ins`, empty, holds the marks of used sign-ins; \
                      `console_scim_state` gets `cancel_counter` (0); no session is read or \
                      written",
        // A build of the version before reads and writes the table that goes.
        compatible_from: SIGN_INS_SCHEMA,
        sql: V_SIGN_INS,
    },
    Migration {
        version: LEFT_OUT_SCHEMA,
        description: "`run_labels.left_out`: whether the span index of the run may lack some of \
                      what its results held, true on every row there is; `approvals.index_incomplete` (false) and \
                      `approvals.args_left_out` (0): what an approval shows of it; no row is \
                      rewritten",
        // A build of the version before does not know the column and would not set it.
        compatible_from: LEFT_OUT_SCHEMA,
        sql: V_LEFT_OUT,
    },
    Migration {
        version: crate::key_history::KEY_HISTORY_SCHEMA,
        description: "the key history: `key_history`, empty, with row-level security: from when \
                      on a key signed the audit chain or the tokens of a tenant; a row is only \
                      added, one more than the tenant's highest, and never changed or deleted \
                      (`key_history_guard`); no other table is read or changed",
        // As the delegated token keys: the runtime role gets grants an older build does not
        // know, and its start-up check refuses them.
        compatible_from: crate::key_history::KEY_HISTORY_SCHEMA,
        sql: V_KEY_HISTORY,
    },
    Migration {
        version: crate::user_connections::USER_CONNECTIONS_SCHEMA,
        description: "the sign-ins of users at the tools behind attenuo (ADR-0046 section 8): \
                      `user_connections`, empty, with row-level security, one row per tenant, \
                      provider and user with the credential and the user sealed; a row keeps \
                      whose it is and counts its version up at every change \
                      (`user_connections_guard`); no other table is read or changed",
        // As for the delegated token keys: a build of the version before refuses a login with
        // grants it does not know, and the runtime role gets those of the new table.
        compatible_from: crate::user_connections::USER_CONNECTIONS_SCHEMA,
        sql: USER_CONNECTIONS_SQL,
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
    "console_used_sign_ins",
    "console_sessions",
    "console_accounts",
    "console_groups",
    "console_group_members",
    "console_scim_state",
    "cluster_in_force_entries",
];

pub(super) fn key_hex() -> Result<String, AuditError> {
    use aws_lc_rs::rand::SecureRandom;
    let mut b = [0u8; 32];
    aws_lc_rs::rand::SystemRandom::new()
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
                audit_ready(&mut tx, found)?;
                row_security_ready(&mut tx, found)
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
/// the record format this build reads, so a build never activates a format it cannot read. A
/// version below the stored one is refused (it only grows); the same one changes nothing.
/// Format 2 is refused on a schema without the tenancy marker: `attenuo store enable-tenancy`
/// is what raises a schema to it, together with the marker, and a schema raised alone would
/// shut out older builds while tenancy is still not turned on. Only the
/// schema's owner may write it (the `audit_meta` trigger refuses anyone else).
pub(crate) fn activate_format(
    conn: &mut PgConn,
    schema: &str,
    budget: Duration,
    version: u32,
) -> Result<FormatActivation, AuditError> {
    let reader = crate::log::reader_for(schema);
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
        super::log::format_verdict(&meta, reader)?;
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
        if version == attenuo_core::RECORD_FORMAT_TENANCY {
            let marked: bool = get(
                &tx.query_one(
                    "SELECT EXISTS (SELECT 1 FROM audit_meta WHERE key = 'tenancy')",
                    &[],
                )?,
                0,
            )?;
            if !marked {
                return Err(AuditError::Storage(format!(
                    "record format {version} is the one tenancy needs, and tenancy is not \
                     turned on for this schema (it holds no tenancy marker): run `attenuo store \
                     enable-tenancy`, which writes the marker and activates the format in one \
                     transaction. Nothing was changed"
                )));
            }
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
/// an advisory lock so two migrations never run at once. Each step may run for `step` (its
/// statements and the client's deadline alike) and waits at most `lock` for a lock.
pub(crate) fn migrate(
    conn: &mut PgConn,
    schema: &str,
    step: Duration,
    lock: Duration,
) -> Result<SchemaVersion, AuditError> {
    migrate_to(conn, schema, step, lock, POSTGRES_SCHEMA_VERSION)
}

/// [`migrate`], stopping at `target` (at most [`POSTGRES_SCHEMA_VERSION`]): tests bring a
/// schema to an older version to check a later step on it.
///
/// Each step's transaction sets its own bounds, whatever the session's (the connection's
/// `statement_timeout` of a few seconds is for the server's short statements): an index built
/// on a large table runs for as long as the step may (`step_bound`, the client's deadline
/// too), while a lock another session holds (a node of the old build still writing) is waited
/// for only `lock`, so the step fails at once and says so rather than queueing every write
/// behind it.
pub(crate) fn migrate_to(
    conn: &mut PgConn,
    schema: &str,
    step_bound: Duration,
    lock: Duration,
    target: u32,
) -> Result<SchemaVersion, AuditError> {
    debug_assert!(super::valid_schema(schema));
    debug_assert!(target <= POSTGRES_SCHEMA_VERSION);
    let ms = |d: Duration| d.as_millis().clamp(1, i32::MAX as u128);
    let mut bounds = format!(
        "SET LOCAL statement_timeout = {}; SET LOCAL lock_timeout = {}; \
         SET LOCAL idle_in_transaction_session_timeout = {};",
        ms(step_bound),
        ms(lock),
        ms(step_bound)
    );
    if conn.server_version >= 170_000 {
        // Off first: a timer a role or database default armed as the transaction began is
        // not raised by setting a larger value, only stopped by 0 (as `import` does); then
        // the step's own bound. Not testable on a server before 17, which has no such timer.
        bounds.push_str(&format!(
            " SET LOCAL transaction_timeout = 0; SET LOCAL transaction_timeout = {};",
            ms(step_bound)
        ));
    }
    let mut migrated_from = None;
    loop {
        let deadline = Deadline::after(step_bound);
        let mut tx = Tx {
            conn: &mut *conn,
            deadline,
            schema,
            open: true,
            epoch: None,
        };
        let step = (|| {
            tx.batch("BEGIN")?;
            tx.batch(&bounds)?;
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
                audit_ready(&mut tx, at)?;
                if at >= 13 {
                    row_security_ready(&mut tx, at)?;
                }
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

/// The triggers of version 17: the guard of the tenants' export cursors.
#[rustfmt::skip]
const NOTIFY_TRIGGERS: &[(&str, &str, &str)] = &[
    ("tenant_export_cursors_guard", "tenant_export_cursors", "tenant_export_cursor_guard"),
];

/// The triggers of version 18: the guards of `tenant_names`, and the record format gate of
/// both chains.
#[rustfmt::skip]
const TENANT_NAMES_TRIGGERS: &[(&str, &str, &str)] = &[
    ("tenant_names_guard", "tenant_names", "tenant_names_guard"),
    ("tenant_names_no_delete", "tenant_names", "audit_refuse"),
    ("tenant_names_no_truncate", "tenant_names", "audit_refuse"),
    ("audit_format_gate", "audit", "audit_format_guard"),
    ("tenant_audit_format_gate", "tenant_audit", "audit_format_guard"),
];

/// The triggers of the tenants' audit chains (schema 14, `tenant_chains.sql`), as
/// [`AUDIT_TRIGGERS`]: each a namesake of a version 5 trigger of the default chain, made from
/// the same template for the tenant tables.
#[rustfmt::skip]
const TENANT_CHAIN_TRIGGERS_14: &[(&str, &str, &str)] = &[
    ("chain_meta_no_change", "chain_meta", "tenant_chain_refuse"),
    ("chain_meta_no_truncate", "chain_meta", "tenant_chain_refuse"),
    ("tenant_audit_heads_start", "tenant_audit_heads", "tenant_audit_head_start"),
    ("tenant_audit_heads_no_delete", "tenant_audit_heads", "tenant_chain_refuse"),
    ("tenant_audit_heads_no_truncate", "tenant_audit_heads", "tenant_chain_refuse"),
    ("tenant_audit_heads_forward", "tenant_audit_heads", "tenant_audit_head_grows"),
    ("tenant_audit_heads_name_the_top", "tenant_audit_heads", "tenant_audit_head_check"),
    ("tenant_audit_no_update", "tenant_audit", "tenant_chain_refuse"),
    ("tenant_audit_no_truncate", "tenant_audit", "tenant_chain_refuse"),
    ("tenant_audit_no_delete", "tenant_audit", "tenant_audit_not_pruned"),
    ("tenant_audit_chain", "tenant_audit", "tenant_audit_chain_check"),
    ("tenant_audit_head_covers", "tenant_audit", "tenant_audit_head_check"),
    ("tenant_checkpoints_no_update", "tenant_checkpoints", "tenant_chain_refuse"),
    ("tenant_checkpoints_no_truncate", "tenant_checkpoints", "tenant_chain_refuse"),
    ("tenant_checkpoints_no_delete", "tenant_checkpoints", "tenant_audit_not_pruned"),
    ("tenant_checkpoints_insert", "tenant_checkpoints", "tenant_checkpoint_insert_guard"),
    ("tenant_audit_anchors_no_change", "tenant_audit_anchors", "tenant_audit_not_pruned"),
    ("tenant_audit_anchors_no_truncate", "tenant_audit_anchors", "tenant_chain_refuse"),
];

/// The triggers of the tenants' audit chains from schema 15 on (`tenant_prune.sql`): those of
/// version 14, with the delete and anchor guards made from the template of the default
/// chain's.
#[rustfmt::skip]
const TENANT_CHAIN_TRIGGERS: &[(&str, &str, &str)] = &[
    ("chain_meta_no_change", "chain_meta", "tenant_chain_refuse"),
    ("chain_meta_no_truncate", "chain_meta", "tenant_chain_refuse"),
    ("tenant_audit_heads_start", "tenant_audit_heads", "tenant_audit_head_start"),
    ("tenant_audit_heads_no_delete", "tenant_audit_heads", "tenant_chain_refuse"),
    ("tenant_audit_heads_no_truncate", "tenant_audit_heads", "tenant_chain_refuse"),
    ("tenant_audit_heads_forward", "tenant_audit_heads", "tenant_audit_head_grows"),
    ("tenant_audit_heads_name_the_top", "tenant_audit_heads", "tenant_audit_head_check"),
    ("tenant_audit_no_update", "tenant_audit", "tenant_chain_refuse"),
    ("tenant_audit_no_truncate", "tenant_audit", "tenant_chain_refuse"),
    ("tenant_audit_delete", "tenant_audit", "tenant_audit_delete_guard"),
    ("tenant_audit_chain", "tenant_audit", "tenant_audit_chain_check"),
    ("tenant_audit_head_covers", "tenant_audit", "tenant_audit_head_check"),
    ("tenant_checkpoints_no_update", "tenant_checkpoints", "tenant_chain_refuse"),
    ("tenant_checkpoints_no_truncate", "tenant_checkpoints", "tenant_chain_refuse"),
    ("tenant_checkpoints_delete", "tenant_checkpoints", "tenant_checkpoint_delete_guard"),
    ("tenant_checkpoints_insert", "tenant_checkpoints", "tenant_checkpoint_insert_guard"),
    ("tenant_audit_anchors_insert", "tenant_audit_anchors", "tenant_audit_anchor_insert_guard"),
    ("tenant_audit_anchors_no_delete", "tenant_audit_anchors", "tenant_chain_refuse"),
    ("tenant_audit_anchors_no_truncate", "tenant_audit_anchors", "tenant_chain_refuse"),
    ("tenant_audit_anchors_update", "tenant_audit_anchors", "tenant_audit_anchor_update_guard"),
];

/// The triggers of version 19: the guard of an imported chain's `chain_meta` row.
#[rustfmt::skip]
const IMPORTED_CHAIN_TRIGGERS: &[(&str, &str, &str)] = &[
    ("chain_meta_insert", "chain_meta", "chain_meta_insert_guard"),
];

/// The triggers of version 21: the guards of the encryption state and of the forget markers.
#[rustfmt::skip]
const ENCRYPTION_TRIGGERS: &[(&str, &str, &str)] = &[
    ("encryption_keys_times", "encryption_keys", "encryption_keys_guard"),
    ("encryption_state_changes", "encryption_state", "encryption_state_guard"),
    ("encryption_state_no_truncate", "encryption_state", "audit_refuse"),
    ("encryption_forget_changes", "encryption_forget", "encryption_forget_guard"),
    ("encryption_forget_no_truncate", "encryption_forget", "audit_refuse"),
];

/// The triggers of the delegated token keys.
#[rustfmt::skip]
const DELEGATION_TRIGGERS: &[(&str, &str, &str)] = &[
    ("delegated_keys_changes", "delegated_keys", "delegated_keys_guard"),
    ("delegated_keys_no_truncate", "delegated_keys", "audit_refuse"),
];

/// The triggers of version 25: the guard of the entries of the digests in force.
#[rustfmt::skip]
const ENTRIES_TRIGGERS: &[(&str, &str, &str)] = &[
    ("cluster_in_force_entries_inserts", "cluster_in_force_entries", "cluster_in_force_entries_guard"),
    ("cluster_in_force_entries_updates", "cluster_in_force_entries", "cluster_in_force_entries_guard"),
    ("cluster_in_force_entries_deletes", "cluster_in_force_entries", "cluster_in_force_entries_guard"),
    ("cluster_in_force_entries_no_truncate", "cluster_in_force_entries", "audit_refuse"),
];

/// The triggers of the key history.
#[rustfmt::skip]
const HISTORY_TRIGGERS: &[(&str, &str, &str)] = &[
    ("key_history_changes", "key_history", "key_history_guard"),
    ("key_history_no_truncate", "key_history", "audit_refuse"),
];

/// The trigger of the connections of users.
#[rustfmt::skip]
const CONNECTION_TRIGGERS: &[(&str, &str, &str)] = &[
    ("user_connections_changes", "user_connections", "user_connections_guard"),
];

/// The triggers a schema at `version` has: those of the tenants' chains from version 14 on,
/// with their prune guards from version 15 on, the guard of the tenants' export cursors from
/// version 17 on, the guards of `tenant_names` from version 18 on, the guard of an imported
/// chain's `chain_meta` row from version 19 on, the guards of the encryption tables from
/// version 21 on, the guard of the delegated token keys from the version that adds them, the
/// guard of the entries of the digests in force from version 25 on, the guard of the key history
/// from the version that adds it, and the guard of the connections of users from the version that
/// adds them.
fn expected_triggers(version: u32) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut all = AUDIT_TRIGGERS.to_vec();
    match version {
        ..=13 => {}
        14 => all.extend_from_slice(TENANT_CHAIN_TRIGGERS_14),
        _ => all.extend_from_slice(TENANT_CHAIN_TRIGGERS),
    }
    if version >= 17 {
        all.extend_from_slice(NOTIFY_TRIGGERS);
    }
    if version >= 18 {
        all.extend_from_slice(TENANT_NAMES_TRIGGERS);
    }
    if version >= 19 {
        all.extend_from_slice(IMPORTED_CHAIN_TRIGGERS);
    }
    if version >= 21 {
        all.extend_from_slice(ENCRYPTION_TRIGGERS);
    }
    if version >= crate::delegated_keys::DELEGATED_KEYS_SCHEMA {
        all.extend_from_slice(DELEGATION_TRIGGERS);
    }
    if version >= 25 {
        all.extend_from_slice(ENTRIES_TRIGGERS);
    }
    if version >= crate::key_history::KEY_HISTORY_SCHEMA {
        all.extend_from_slice(HISTORY_TRIGGERS);
    }
    if version >= crate::user_connections::USER_CONNECTIONS_SCHEMA {
        all.extend_from_slice(CONNECTION_TRIGGERS);
    }
    all
}

/// The tables with row-level security in a schema at `version`: the lease-store tables from
/// version 13, the tables of the tenants' chains from version 14, the pending records from
/// version 15, the notices and the tenants' export cursors from version 17, the tables of
/// encryption keys from version 21, then the delegated token keys, the replaced keys, the key
/// history and the connections of users.
pub(super) fn tenant_tables_at(version: u32) -> Vec<&'static str> {
    match version {
        ..=12 => Vec::new(),
        13 => super::LEASE_TENANT_TABLES.to_vec(),
        14 => super::TENANT_TABLES_14.to_vec(),
        15 | 16 => super::TENANT_TABLES_15.to_vec(),
        17..=20 => super::TENANT_TABLES_17.to_vec(),
        21 | 22 => super::TENANT_TABLES_21.to_vec(),
        v if v < REPLACED_KEYS_SCHEMA => super::TENANT_TABLES_23.to_vec(),
        v if v < crate::key_history::KEY_HISTORY_SCHEMA => super::TENANT_TABLES_28.to_vec(),
        v if v < crate::user_connections::USER_CONNECTIONS_SCHEMA => {
            super::TENANT_TABLES_31.to_vec()
        }
        _ => super::TENANT_TABLES.to_vec(),
    }
}

/// Refuse a schema at the current version that is not one this build made: one a build of
/// PR 5 migrated (every version, no audit tables), one a build of PR 6 migrated (no leader
/// fence tables), or one whose audit or fence triggers are missing or disabled (a schema
/// restored without them, or a trigger an owner turned off).
pub(super) fn audit_ready(tx: &mut Tx<'_>, version: u32) -> Result<(), AuditError> {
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
    let mut definers = vec![
        ("cluster_fence", "cluster_fence(bigint)"),
        (
            "cluster_node_report",
            "cluster_node_report(text, bytea, text, bigint, text)",
        ),
    ];
    // The one way a key row is deleted (version 21).
    if version >= 21 {
        definers.push(("encryption_shred", "encryption_shred(text)"));
    }
    // The one way a wrapped key or a sealed run-limit key is replaced.
    if version >= REPLACED_KEYS_SCHEMA {
        definers.push((
            "encryption_replace_wrapped",
            "encryption_replace_wrapped(text, bytea, text, text, bigint, bytea)",
        ));
        definers.push((
            "encryption_replace_run_limit_keys",
            "encryption_replace_run_limit_keys(text[], text[])",
        ));
    }
    for (name, signature) in definers {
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
    triggers_verdict(&found, &expected_triggers(version))?;
    if version >= 18 {
        guard_bodies_ready(tx, version)?;
    }
    Ok(())
}

/// The trigger functions of version 18 that the start-up check compares with the
/// migration's, each with the table whose owner must own it: a trigger that is there and
/// fires is not enough if its function was replaced by one that passes everything, or made
/// to run as its owner (`SECURITY DEFINER`, which makes the owner check of the guards true for
/// every role), or to look names up on another path.
const V18_GUARDS: &[(&str, &str)] = &[
    ("audit_meta_guard", "audit_meta"),
    ("audit_format_guard", "audit"),
    ("tenant_names_guard", "tenant_names"),
];

/// The trigger functions of version 19 the start-up check compares with the migration's, as
/// [`V18_GUARDS`]: each checks a member of the owner's role, so each must be the one the
/// migration made, `SECURITY INVOKER`, owned by its table's owner.
const V19_GUARDS: &[(&str, &str)] = &[
    ("chain_meta_insert_guard", "chain_meta"),
    ("tenant_audit_head_start", "tenant_audit_heads"),
    ("tenant_audit_chain_check", "tenant_audit"),
    ("tenant_checkpoint_insert_guard", "tenant_checkpoints"),
    ("tenant_audit_anchor_insert_guard", "tenant_audit_anchors"),
];

/// The trigger functions of version 20 the start-up check compares with the migration's, as
/// [`V18_GUARDS`]: the guard of `audit_key_ceilings` holds a ceiling to the head of its chain,
/// so it must be the one the migration made.
const V20_GUARDS: &[(&str, &str)] = &[("audit_key_ceiling_guard", "audit_key_ceilings")];

/// The trigger functions of version 21 the start-up check compares with the migration's, as
/// [`V18_GUARDS`]: the chain checks hash a sealed record with v3 and refuse a record id twice
/// in a chain; the pending check refuses an unknown sealed form; `audit_meta_guard` keeps
/// `entry_hash_sealed` to a migration; the cursor guards keep a blind key, clear or wrapped,
/// as written; the guards of the encryption tables keep a sealing time and a forget marker.
/// `audit_meta_guard` and `tenant_audit_chain_check` take the place of their earlier entries.
const V21_GUARDS: &[(&str, &str)] = &[
    ("audit_chain_check", "audit"),
    ("tenant_audit_chain_check", "tenant_audit"),
    ("audit_pending_check", "audit_pending"),
    ("audit_meta_guard", "audit_meta"),
    ("audit_export_cursor_guard", "audit_export_cursors"),
    ("tenant_export_cursor_guard", "tenant_export_cursors"),
    ("encryption_keys_guard", "encryption_keys"),
    ("encryption_state_guard", "encryption_state"),
    ("encryption_forget_guard", "encryption_forget"),
];

/// The trigger function of `delegated_keys` the start-up check compares with the migration's, as
/// [`V18_GUARDS`]: it keeps a row as written, its withdrawal included.
const DELEGATION_GUARDS: &[(&str, &str)] = &[("delegated_keys_guard", "delegated_keys")];

/// The trigger function of `cluster_in_force_entries`, compared as those are.
const ENTRIES_GUARDS: &[(&str, &str)] =
    &[("cluster_in_force_entries_guard", "cluster_in_force_entries")];
/// The trigger function of `key_history` the start-up check compares with the migration's, as
/// [`V18_GUARDS`]: it keeps the rows as they were added, in one order without a gap.
const HISTORY_GUARDS: &[(&str, &str)] = &[("key_history_guard", "key_history")];

/// The trigger function of `user_connections` the start-up check compares with the migration's,
/// as [`V18_GUARDS`]: it keeps whose a row is and counts its version.
const CONNECTION_GUARDS: &[(&str, &str)] = &[("user_connections_guard", "user_connections")];

/// The guards [`guard_bodies_ready`] checks at `version`, each with its table and the SQL of
/// the migration that made it last (a later entry of a name takes the place of an earlier).
fn guards_at(version: u32) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut all: Vec<(&'static str, &'static str, &'static str)> = Vec::new();
    let mut add = |guards: &[(&'static str, &'static str)], sql: &'static str| {
        for (n, t) in guards {
            all.retain(|(name, _, _)| name != n);
            all.push((*n, *t, sql));
        }
    };
    add(V18_GUARDS, V18);
    if version >= 19 {
        add(V19_GUARDS, V19);
    }
    if version >= 20 {
        add(V20_GUARDS, V20);
    }
    if version >= 21 {
        add(V21_GUARDS, V21);
    }
    if version >= crate::delegated_keys::DELEGATED_KEYS_SCHEMA {
        add(DELEGATION_GUARDS, V23);
    }
    if version >= 25 {
        add(ENTRIES_GUARDS, V25);
    }
    if version >= crate::key_history::KEY_HISTORY_SCHEMA {
        add(HISTORY_GUARDS, V_KEY_HISTORY);
    }
    if version >= crate::user_connections::USER_CONNECTIONS_SCHEMA {
        add(CONNECTION_GUARDS, USER_CONNECTIONS_SQL);
    }
    all
}

/// The body (between its `$$`) of the function `name` in `sql`, with the schema named.
fn function_body(sql: &str, name: &str, schema: &str) -> Option<String> {
    let at = sql.find(&format!("FUNCTION {name}()"))?;
    let rest = &sql[at..];
    let open = rest.find("$$")? + 2;
    let close = rest[open..].find("$$")? + open;
    Some(rest[open..close].replace("{schema}", schema))
}

/// The `search_path` the function `name` of `sql` sets (`SET search_path = ...` before its
/// body), with the schema named, as `pg_proc.proconfig` holds it.
fn function_search_path(sql: &str, name: &str, schema: &str) -> Option<String> {
    let at = sql.find(&format!("FUNCTION {name}()"))?;
    let rest = &sql[at..];
    let head = &rest[..rest.find("$$")?];
    let set = head.find("SET search_path = ")? + "SET search_path = ".len();
    let value = head[set..].split(" AS").next()?.trim();
    Some(format!("search_path={}", value.replace("{schema}", schema)))
}

/// One function of the schema as the catalogue holds it, for [`guard_verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct GuardRow {
    source: String,
    security_definer: bool,
    config: Option<Vec<String>>,
    args: i32,
    language: String,
    owned_by_table_owner: bool,
}

/// Whether the functions named `name` in the schema (`rows`) are exactly the one the
/// migration made: one function, no arguments, `plpgsql`, `SECURITY INVOKER`, the body and
/// the `search_path` the migration wrote, owned by the owner of the table it guards.
fn guard_verdict(rows: &[GuardRow], body: Option<&str>, search_path: Option<&str>) -> bool {
    let [row] = rows else {
        return false;
    };
    let (Some(body), Some(search_path)) = (body, search_path) else {
        return false;
    };
    row.source == body
        && !row.security_definer
        && row.config.as_deref() == Some(&[search_path.to_string()][..])
        && row.args == 0
        && row.language == "plpgsql"
        && row.owned_by_table_owner
}

/// Refuse a schema whose guards of version 18 ([`V18_GUARDS`]), from version 19 those of
/// version 19 ([`V19_GUARDS`]), from version 20 those of version 20 ([`V20_GUARDS`]), and
/// from version 21 those of version 21 ([`V21_GUARDS`]), are not the migration's.
fn guard_bodies_ready(tx: &mut Tx<'_>, version: u32) -> Result<(), AuditError> {
    let schema: String = get(
        &tx.query_one("SELECT pg_catalog.current_schema()::text", &[])?,
        0,
    )?;
    for (name, table, sql) in guards_at(version) {
        let mut rows = Vec::new();
        for r in tx.query(
            "SELECT p.prosrc, p.prosecdef, p.proconfig::text[], p.pronargs::int4, \
             l.lanname::text, \
             p.proowner = (SELECT c.relowner FROM pg_catalog.pg_class c \
                           WHERE c.relname = $2 AND c.relnamespace = \
                           pg_catalog.to_regnamespace(pg_catalog.current_schema())) \
             FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang \
             WHERE p.proname = $1 \
               AND p.pronamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema())",
            &[&name, &table],
        )? {
            rows.push(GuardRow {
                source: get(&r, 0)?,
                security_definer: get(&r, 1)?,
                config: get(&r, 2)?,
                args: get(&r, 3)?,
                language: get(&r, 4)?,
                owned_by_table_owner: get::<Option<bool>>(&r, 5)?.unwrap_or(false),
            });
        }
        let body = function_body(sql, name, &schema);
        let search_path = function_search_path(sql, name, &schema);
        if !guard_verdict(&rows, body.as_deref(), search_path.as_deref()) {
            return Err(AuditError::Storage(format!(
                "the Postgres schema's function {name} is missing or not the one its migration \
                 made (its body, its search_path, SECURITY INVOKER, its language, its owner, or \
                 a second function of that name): a guard of the audit tables could pass what \
                 it must refuse; the schema was changed outside attenuo, so find out who \
                 changed it and restore it from a backup"
            )));
        }
    }
    Ok(())
}

/// The verdict on the triggers found on the schema's tables: `(name, table, function,
/// function in the schema, enabled)` each.
fn triggers_verdict(
    found: &[(String, String, String, bool, bool)],
    triggers: &[(&str, &str, &str)],
) -> Result<(), AuditError> {
    let expected = |name: &str, table: &str, function: &str, own: bool| {
        own && triggers
            .iter()
            .any(|(n, t, f)| *n == name && *t == table && *f == function)
    };
    // The tables the server uses: those of the expected triggers, those the migration grants its
    // logins, and the one that only the schema's functions write. A table of the schema that is
    // none of these is not read or written by the server, so a trigger on it changes nothing the
    // server relies on.
    let grants = super::privileges::granted(true, true);
    let store_table = |table: &str| {
        triggers.iter().any(|(_, t, _)| *t == table)
            || super::REPLACED_TENANT_TABLES.contains(&table)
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
    let missing: Vec<&str> = triggers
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

/// Refuse a schema whose tenant tables are not as version 13 made them: row-level security
/// enabled and forced on each of [`TENANT_TABLES`](super::TENANT_TABLES), with exactly the
/// policies of [`ROW_POLICIES`](super::ROW_POLICIES) (permissive, for every role, the same
/// command and expressions) and no other. A policy dropped, changed or added, or security
/// turned off or not forced on one table, stops the store from opening.
pub(super) fn row_security_ready(tx: &mut Tx<'_>, version: u32) -> Result<(), AuditError> {
    let problems = row_security_problems(tx, version)?;
    if problems.is_empty() {
        return Ok(());
    }
    Err(AuditError::Storage(format!(
        "the Postgres schema's row-level security is not as the migration made it ({}): a \
         tenant's rows would not be kept from another tenant's transactions; restore the \
         schema from a migration and run `attenuo store migrate` (ADR-0039 section 7)",
        problems.join("; ")
    )))
}

/// What [`row_security_ready`] finds wrong, one line each; empty when nothing is.
pub(super) fn row_security_problems(
    tx: &mut Tx<'_>,
    version: u32,
) -> Result<Vec<String>, AuditError> {
    let names: Vec<&str> = tenant_tables_at(version);
    let rows = tx.query(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity \
         FROM pg_catalog.pg_class c \
         WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
           AND c.relkind IN ('r', 'p') AND c.relname = ANY($1)",
        &[&names],
    )?;
    let mut tables = Vec::with_capacity(rows.len());
    for r in &rows {
        tables.push((get::<String>(r, 0)?, get::<bool>(r, 1)?, get::<bool>(r, 2)?));
    }
    let rows = tx.query(
        "SELECT c.relname::text, p.polname::text, p.polcmd::text, p.polpermissive, \
         p.polroles = ARRAY[0]::oid[], pg_catalog.pg_get_expr(p.polqual, p.polrelid), \
         pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) \
         FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid \
         WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
           AND c.relname = ANY($1)",
        &[&names],
    )?;
    let mut policies = Vec::with_capacity(rows.len());
    for r in &rows {
        policies.push(PolicyRow {
            table: get(r, 0)?,
            name: get(r, 1)?,
            command: get(r, 2)?,
            permissive: get(r, 3)?,
            public: get(r, 4)?,
            using: get(r, 5)?,
            check: get(r, 6)?,
        });
    }
    let mut problems = row_security_verdict(&names, &tables, &policies);
    if version >= 18 {
        problems.extend(platform_table_problems(tx)?);
    }
    Ok(problems)
}

/// The platform tables under row-level security from version 18 (`tenant_names`), and the
/// one policy each has: read and written only in the platform scope.
pub(crate) const PLATFORM_TABLES: &[&str] = &["tenant_names"];

/// The policy of each of [`PLATFORM_TABLES`]: `(name, command, USING, WITH CHECK)`, as
/// Postgres prints the expressions back.
pub(crate) const PLATFORM_POLICY: (&str, char, &str, &str) = (
    "platform_rows",
    '*',
    "(current_setting('attenuo.scope'::text, true) = 'platform'::text)",
    "(current_setting('attenuo.scope'::text, true) = 'platform'::text)",
);

/// What is wrong with the row-level security of [`PLATFORM_TABLES`], one line each.
fn platform_table_problems(tx: &mut Tx<'_>) -> Result<Vec<String>, AuditError> {
    let mut problems = Vec::new();
    for t in PLATFORM_TABLES {
        let row = tx.query_opt(
            "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_catalog.pg_class c \
             WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
               AND c.relkind = 'r' AND c.relname = $1",
            &[t],
        )?;
        match row {
            None => problems.push(format!("table {t} is missing")),
            Some(r) => {
                if !get::<bool>(&r, 0)? {
                    problems.push(format!("row-level security is off on {t}"));
                } else if !get::<bool>(&r, 1)? {
                    problems.push(format!("row-level security is not forced on {t}"));
                }
            }
        }
        let rows = tx.query(
            "SELECT p.polname::text, p.polcmd::text, p.polpermissive, \
             p.polroles = ARRAY[0]::oid[], pg_catalog.pg_get_expr(p.polqual, p.polrelid), \
             pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) \
             FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid \
             WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
               AND c.relname = $1",
            &[t],
        )?;
        let (name, command, using, check) = PLATFORM_POLICY;
        let mut seen = false;
        for r in &rows {
            let p_name: String = get(r, 0)?;
            let right = p_name == name
                && get::<String>(r, 1)? == command.to_string()
                && get::<bool>(r, 2)?
                && get::<bool>(r, 3)?
                && get::<Option<String>>(r, 4)?.as_deref() == Some(using)
                && get::<Option<String>>(r, 5)?.as_deref() == Some(check);
            if p_name == name && right && !seen {
                seen = true;
            } else if p_name == name {
                problems.push(format!("policy {name} on {t} differs"));
            } else {
                problems.push(format!(
                    "policy {p_name} on {t} was not made by the migration"
                ));
            }
        }
        if !seen
            && !rows
                .iter()
                .any(|r| get::<String>(r, 0).ok().as_deref() == Some(name))
        {
            problems.push(format!("policy {name} on {t} is missing"));
        }
    }
    Ok(problems)
}

/// One policy on a tenant table, as the catalogue holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PolicyRow {
    pub(super) table: String,
    pub(super) name: String,
    /// `pg_policy.polcmd`: `*` for every command, `r` for `SELECT`.
    pub(super) command: String,
    pub(super) permissive: bool,
    /// The policy is for `PUBLIC` only.
    pub(super) public: bool,
    pub(super) using: Option<String>,
    pub(super) check: Option<String>,
}

/// The problems of `tables` (`(name, enabled, forced)` each) and `policies`, against `want`
/// (the tables of [`tenant_tables_at`]) and [`ROW_POLICIES`](super::ROW_POLICIES).
pub(super) fn row_security_verdict(
    want: &[&str],
    tables: &[(String, bool, bool)],
    policies: &[PolicyRow],
) -> Vec<String> {
    let mut problems = Vec::new();
    for t in want {
        match tables.iter().find(|(name, _, _)| name == t) {
            None => problems.push(format!("table {t} is missing")),
            Some((_, enabled, forced)) => {
                if !enabled {
                    problems.push(format!("row-level security is off on {t}"));
                } else if !forced {
                    problems.push(format!("row-level security is not forced on {t}"));
                }
            }
        }
        for (name, command, using, check) in super::ROW_POLICIES {
            let found: Vec<&PolicyRow> = policies
                .iter()
                .filter(|p| p.table == *t && p.name == *name)
                .collect();
            let right = |p: &PolicyRow| {
                p.permissive
                    && p.public
                    && p.command == command.to_string()
                    && p.using.as_deref() == Some(*using)
                    && p.check.as_deref() == *check
            };
            match found.as_slice() {
                [] => problems.push(format!("policy {name} on {t} is missing")),
                [p] if right(p) => {}
                _ => problems.push(format!("policy {name} on {t} differs")),
            }
        }
    }
    for p in policies {
        if !super::ROW_POLICIES.iter().any(|(name, ..)| p.name == *name) {
            problems.push(format!(
                "policy {} on {} was not made by the migration",
                p.name, p.table
            ));
        }
    }
    problems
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
/// prune anchor covers (the delete triggers), in the default chain and, from version 15, in
/// the tenants' chains.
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
        // The tenants' chains (version 14), as the default chain's tables: rows inserted,
        // never updated or deleted (the triggers refuse it too); only a head moves.
        let chains: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.tenant_audit_heads') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if chains {
            tx.batch(
                "GRANT SELECT, INSERT ON chain_meta, tenant_audit, tenant_checkpoints, \
                     tenant_audit_anchors TO attenuo_runtime;
                 REVOKE UPDATE, DELETE, TRUNCATE ON chain_meta, tenant_audit, \
                     tenant_checkpoints, tenant_audit_anchors FROM attenuo_runtime;
                 GRANT SELECT, INSERT, UPDATE ON tenant_audit_heads TO attenuo_runtime;
                 REVOKE DELETE, TRUNCATE ON tenant_audit_heads FROM attenuo_runtime;",
            )?;
        }
        // The tenants' export cursors (version 17), as `audit_export_cursors`: inserted and
        // moved, never deleted.
        let cursors: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.tenant_export_cursors') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if cursors {
            tx.batch(
                "GRANT SELECT, INSERT, UPDATE ON tenant_export_cursors TO attenuo_runtime;
                 REVOKE DELETE, TRUNCATE ON tenant_export_cursors FROM attenuo_runtime;",
            )?;
        }
        // The names of tenants (version 18): a row inserted, then only its state, time and
        // record changed; never renamed or deleted.
        let names: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.tenant_names') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if names {
            tx.batch(
                "REVOKE UPDATE, DELETE, TRUNCATE ON tenant_names FROM attenuo_runtime;
                 GRANT SELECT, INSERT ON tenant_names TO attenuo_runtime;
                 GRANT UPDATE (state, changed_at, record_id) ON tenant_names TO attenuo_runtime;",
            )?;
        }
        // The encryption tables (version 21): a key row is inserted, then only its state, its
        // claim and its retirement change; it is deleted only through `encryption_shred`. A
        // tenant's sealing time and forget marker are inserted and changed, never deleted.
        let keys: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.encryption_keys') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if keys {
            tx.batch(
                "REVOKE UPDATE, DELETE, TRUNCATE ON encryption_keys, encryption_state, \
                     encryption_forget FROM attenuo_runtime;
                 GRANT SELECT, INSERT ON encryption_keys, encryption_state, encryption_forget \
                     TO attenuo_runtime;
                 GRANT UPDATE (state, claimed_by, claimed_epoch, retired_at) ON encryption_keys \
                     TO attenuo_runtime;
                 GRANT UPDATE (values_sealed_at) ON encryption_state TO attenuo_runtime;
                 GRANT UPDATE (generation) ON encryption_forget TO attenuo_runtime;
                 GRANT EXECUTE ON FUNCTION encryption_shred(TEXT) TO attenuo_runtime;",
            )?;
        }
        // The functions that replace a wrapped key and the sealed run-limit keys. On the table of
        // what they replaced nobody but its owner has a privilege.
        let replaced: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.encryption_replaced') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if replaced {
            tx.batch(
                "REVOKE ALL ON encryption_replaced FROM attenuo_runtime;
                 GRANT EXECUTE ON FUNCTION encryption_replace_wrapped(TEXT, BYTEA, TEXT, TEXT, \
                     BIGINT, BYTEA), encryption_replace_run_limit_keys(TEXT[], TEXT[]) \
                     TO attenuo_runtime;",
            )?;
        }
        // The delegated token keys: a row is inserted, then only withdrawn, and never deleted.
        let delegated: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.delegated_keys') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if delegated {
            tx.batch(
                "REVOKE UPDATE, DELETE, TRUNCATE ON delegated_keys FROM attenuo_runtime;
                 GRANT SELECT, INSERT ON delegated_keys TO attenuo_runtime;
                 GRANT UPDATE (withdrawn_at) ON delegated_keys TO attenuo_runtime;",
            )?;
        }
        // The key history: rows are only added.
        let history: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.key_history') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if history {
            tx.batch(
                "REVOKE UPDATE, DELETE, TRUNCATE ON key_history FROM attenuo_runtime;
                 GRANT SELECT, INSERT ON key_history TO attenuo_runtime;",
            )?;
        }
        // The connections of users: a row is inserted with every column but `position`, its
        // credential and state change, and it is deleted.
        let connections: bool = get(
            &tx.query_one(
                "SELECT to_regclass(quote_ident($1) || '.user_connections') IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if connections {
            tx.batch(
                "REVOKE INSERT, UPDATE, TRUNCATE ON user_connections FROM attenuo_runtime;
                 GRANT SELECT, DELETE ON user_connections TO attenuo_runtime;
                 GRANT INSERT (tenant, id, provider, user_tag, user_info, credential, state, \
                 version, created_at, updated_at) ON user_connections TO attenuo_runtime;
                 GRANT UPDATE (credential, state, version, updated_at) ON user_connections \
                 TO attenuo_runtime;",
            )?;
        }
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
        // The tenants' chains, pruned as the default chain is (version 15): the delete
        // triggers of version 15 hold the role to the rows its tenant's anchor covers.
        let prunable: bool = get(
            &tx.query_one(
                "SELECT to_regprocedure(quote_ident($1) || '.tenant_audit_delete_guard()') \
                 IS NOT NULL",
                &[&schema],
            )?,
            0,
        )?;
        if prunable {
            tx.batch(
                "GRANT SELECT ON tenant_audit_heads, tenant_audit_anchors TO attenuo_prune;
                 GRANT SELECT, DELETE ON tenant_audit, tenant_checkpoints TO attenuo_prune;
                 GRANT UPDATE (state, shipped_at) ON tenant_audit_anchors TO attenuo_prune;",
            )?;
        }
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

    /// A build of the version before does not run on version 22, where it would let a person
    /// sign in whose account is blocked, nor on a later one, which holds a table, an index or a
    /// column it does not know, misses one it uses, or has the number alone: it refuses the
    /// schema (`SchemaTooNew`), at open and at a takeover. This build runs on each.
    #[test]
    fn a_build_of_the_version_before_does_not_run_on_version_22_or_a_later_one() {
        for version in 22..=POSTGRES_SCHEMA_VERSION {
            let step = MIGRATIONS.iter().find(|m| m.version == version).unwrap();
            assert!(!runs_on(version - 1, step.version, step.compatible_from));
            assert!(runs_on(version, step.version, step.compatible_from));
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

    /// Version 13 enables, forces and makes both policies on every table with a `tenant`
    /// column and on no other: the tables of migration 11, the two lease-prune tables that
    /// got the column there, and nothing that holds no `tenant`.
    #[test]
    fn version_13_covers_every_tenant_table() {
        let mut tables: Vec<&str> = crate::sqlite::TENANT_TABLES.to_vec();
        tables.extend(["lease_sessions", "lease_prune_state", "lease_prune_runs"]);
        let mut want: Vec<&str> = super::super::LEASE_TENANT_TABLES.to_vec();
        tables.sort_unstable();
        want.sort_unstable();
        assert_eq!(tables, want);
        for t in super::super::LEASE_TENANT_TABLES {
            for line in [
                format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;"),
                format!("ALTER TABLE {t} FORCE ROW LEVEL SECURITY;"),
                format!("CREATE POLICY tenant_rows ON {t} AS PERMISSIVE FOR ALL TO PUBLIC "),
                format!("CREATE POLICY platform_read ON {t} AS PERMISSIVE FOR SELECT TO PUBLIC "),
            ] {
                assert_eq!(V13.matches(&line).count(), 1, "{line}");
            }
        }
        assert_eq!(V13.matches("ENABLE ROW LEVEL SECURITY").count(), want.len());
        assert_eq!(V13.matches("CREATE POLICY").count(), 2 * want.len());
        for t in [
            "used_credentials",
            "notice_outbox",
            "console_sessions",
            "audit",
        ] {
            assert!(!V13.contains(&format!(" {t} ")), "{t}");
        }
    }

    /// One template (ADR-0039 section 6): every trigger of the default chain's tables has its
    /// twin on the tenant chain tables, made from the twin of its function, and every trigger
    /// of the tenant chain tables is the twin of one. A new trigger on a default audit table
    /// fails here until its tenant twin is made (or the pair is listed with the reason).
    #[test]
    fn every_default_chain_trigger_has_its_tenant_twin() {
        // The default chain's tables and their tenant twins.
        const TABLES: &[(&str, &str)] = &[
            ("audit", "tenant_audit"),
            ("checkpoints", "tenant_checkpoints"),
            ("audit_head", "tenant_audit_heads"),
            ("audit_anchors", "tenant_audit_anchors"),
            ("audit_meta", "chain_meta"),
        ];
        // Each default function and its tenant twin, and the migration that makes the twin:
        // from version 15 every guard of a delete or an anchor has its own twin.
        const FUNCTIONS: &[(&str, &str, &str)] = &[
            ("audit_refuse", "tenant_chain_refuse", V14),
            ("audit_chain_check", "tenant_audit_chain_check", V14),
            ("audit_head_check", "tenant_audit_head_check", V14),
            ("audit_head_grows", "tenant_audit_head_grows", V14),
            (
                "checkpoint_insert_guard",
                "tenant_checkpoint_insert_guard",
                V14,
            ),
            ("audit_delete_guard", "tenant_audit_delete_guard", V15),
            (
                "checkpoint_delete_guard",
                "tenant_checkpoint_delete_guard",
                V15,
            ),
            (
                "audit_anchor_insert_guard",
                "tenant_audit_anchor_insert_guard",
                V15,
            ),
            (
                "audit_anchor_update_guard",
                "tenant_audit_anchor_update_guard",
                V15,
            ),
            ("audit_meta_guard", "tenant_chain_refuse", V14),
        ];
        // Each default trigger and its twins. `audit_head` is one row made by the migration,
        // so no insert reaches it; a tenant's head is made by its chain's first append, and
        // `tenant_audit_heads_start` holds that insert to the tenant's genesis.
        const TWINS: &[(&str, &[&str])] = &[
            ("audit_no_update", &["tenant_audit_no_update"]),
            ("audit_no_truncate", &["tenant_audit_no_truncate"]),
            ("audit_delete", &["tenant_audit_delete"]),
            ("audit_chain", &["tenant_audit_chain"]),
            ("audit_head_covers", &["tenant_audit_head_covers"]),
            ("checkpoints_no_update", &["tenant_checkpoints_no_update"]),
            (
                "checkpoints_no_truncate",
                &["tenant_checkpoints_no_truncate"],
            ),
            ("checkpoints_delete", &["tenant_checkpoints_delete"]),
            ("checkpoints_insert", &["tenant_checkpoints_insert"]),
            (
                "audit_head_no_insert_delete",
                &["tenant_audit_heads_no_delete", "tenant_audit_heads_start"],
            ),
            (
                "audit_head_no_truncate",
                &["tenant_audit_heads_no_truncate"],
            ),
            ("audit_head_forward", &["tenant_audit_heads_forward"]),
            (
                "audit_head_names_the_top",
                &["tenant_audit_heads_name_the_top"],
            ),
            ("audit_anchors_insert", &["tenant_audit_anchors_insert"]),
            (
                "audit_anchors_no_delete",
                &["tenant_audit_anchors_no_delete"],
            ),
            ("audit_anchors_update", &["tenant_audit_anchors_update"]),
            (
                "audit_anchors_no_truncate",
                &["tenant_audit_anchors_no_truncate"],
            ),
            ("audit_meta_changes", &["chain_meta_no_change"]),
            ("audit_meta_no_truncate", &["chain_meta_no_truncate"]),
        ];
        let find = |list: &[(&'static str, &'static str, &'static str)], name: &str| {
            *list
                .iter()
                .find(|(n, _, _)| *n == name)
                .unwrap_or_else(|| panic!("no trigger {name}"))
        };
        let twin_of = |table: &str| TABLES.iter().find(|(d, _)| *d == table).map(|(_, t)| *t);
        let defaults: Vec<_> = AUDIT_TRIGGERS
            .iter()
            .filter(|(_, table, _)| twin_of(table).is_some())
            .collect();
        for (name, table, function) in &defaults {
            let (_, twins) = TWINS
                .iter()
                .find(|(d, _)| d == name)
                .unwrap_or_else(|| panic!("the default trigger {name} has no tenant twin"));
            for twin in *twins {
                let (_, t_table, t_function) = find(TENANT_CHAIN_TRIGGERS, twin);
                assert_eq!(Some(t_table), twin_of(table), "{name} -> {twin}");
                if *twin != "tenant_audit_heads_start" {
                    let want = FUNCTIONS
                        .iter()
                        .find(|(d, _, _)| d == function)
                        .map(|(_, t, _)| *t)
                        .unwrap_or_else(|| panic!("{function} has no tenant twin"));
                    assert_eq!(t_function, want, "{name} -> {twin}");
                }
            }
        }
        assert_eq!(defaults.len(), TWINS.len());
        for (name, _, _) in TENANT_CHAIN_TRIGGERS {
            assert!(
                TWINS.iter().any(|(_, twins)| twins.contains(name)),
                "{name} is the twin of no default trigger"
            );
        }
        // Each twin function is in the migration, made once.
        for (_, twin, step) in FUNCTIONS {
            let made = format!("CREATE FUNCTION {twin}(");
            assert_eq!(step.matches(&made).count(), 1, "{twin}");
        }
        // The function version 14 made to refuse every prune is gone.
        assert!(V15.contains("DROP FUNCTION tenant_audit_not_pruned();"));
        assert!(TENANT_CHAIN_TRIGGERS
            .iter()
            .all(|(_, _, f)| *f != "tenant_audit_not_pruned"));
    }

    /// Version 14 makes the tenant chain tables, and enables, forces and makes both policies
    /// on each of them and on no other; the two lists make every tenant table.
    #[test]
    fn version_14_covers_every_chain_table() {
        let mut want: Vec<&str> = super::super::CHAIN_TENANT_TABLES.to_vec();
        want.sort_unstable();
        assert_eq!(
            want,
            [
                "chain_meta",
                "tenant_audit",
                "tenant_audit_anchors",
                "tenant_audit_heads",
                "tenant_checkpoints"
            ]
        );
        for t in super::super::CHAIN_TENANT_TABLES {
            assert_eq!(
                V14.matches(&format!("CREATE TABLE {t} (")).count(),
                1,
                "{t}"
            );
            for line in [
                format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;"),
                format!("ALTER TABLE {t} FORCE ROW LEVEL SECURITY;"),
                format!("CREATE POLICY tenant_rows ON {t} AS PERMISSIVE FOR ALL TO PUBLIC "),
                format!("CREATE POLICY platform_read ON {t} AS PERMISSIVE FOR SELECT TO PUBLIC "),
            ] {
                assert_eq!(V14.matches(&line).count(), 1, "{line}");
            }
        }
        assert_eq!(V14.matches("ENABLE ROW LEVEL SECURITY").count(), want.len());
        assert_eq!(V14.matches("CREATE POLICY").count(), 2 * want.len());
        let mut all: Vec<&str> = super::super::LEASE_TENANT_TABLES.to_vec();
        all.extend(super::super::CHAIN_TENANT_TABLES);
        all.extend(super::super::PENDING_TENANT_TABLES);
        all.extend(super::super::NOTIFY_TENANT_TABLES);
        all.extend(super::super::ENCRYPTION_TENANT_TABLES);
        all.extend(super::super::DELEGATION_TENANT_TABLES);
        all.extend(super::super::REPLACED_TENANT_TABLES);
        all.extend(super::super::HISTORY_TENANT_TABLES);
        all.extend(super::super::CONNECTION_TENANT_TABLES);
        all.sort_unstable();
        let mut tenant_tables = super::super::TENANT_TABLES.to_vec();
        tenant_tables.sort_unstable();
        assert_eq!(all, tenant_tables);
    }

    /// Version 21 gives row-level security to the three encryption tables and to nothing else,
    /// sets the platform scope before any statement, and its guards take the place of the
    /// earlier ones of the same name in the start-up check.
    #[test]
    fn version_21_covers_the_encryption_tables_and_nothing_more() {
        assert_eq!(
            super::super::ENCRYPTION_TENANT_TABLES,
            ["encryption_keys", "encryption_state", "encryption_forget"]
        );
        for t in super::super::ENCRYPTION_TENANT_TABLES {
            assert_eq!(
                V21.matches(&format!("CREATE TABLE {t} (")).count(),
                1,
                "{t}"
            );
            for line in [
                format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;"),
                format!("ALTER TABLE {t} FORCE ROW LEVEL SECURITY;"),
                format!("CREATE POLICY tenant_rows ON {t} AS PERMISSIVE FOR ALL TO PUBLIC "),
                format!("CREATE POLICY platform_read ON {t} AS PERMISSIVE FOR SELECT TO PUBLIC "),
            ] {
                assert_eq!(V21.matches(&line).count(), 1, "{line}");
            }
        }
        assert_eq!(V21.matches("ENABLE ROW LEVEL SECURITY").count(), 3);
        assert_eq!(V21.matches("CREATE POLICY").count(), 6);
        let first = V21
            .lines()
            .find(|l| !l.trim().is_empty() && !l.starts_with("--"))
            .unwrap();
        assert_eq!(
            first,
            "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);"
        );
        assert_eq!(tenant_tables_at(20), super::super::TENANT_TABLES_17);
        assert_eq!(tenant_tables_at(21), super::super::TENANT_TABLES_21);
        assert_eq!(tenant_tables_at(22), super::super::TENANT_TABLES_21);
        assert_eq!(tenant_tables_at(23), super::super::TENANT_TABLES_23);
        assert_eq!(
            tenant_tables_at(POSTGRES_SCHEMA_VERSION),
            super::super::TENANT_TABLES
        );
        assert_eq!(
            tenant_tables_at(REPLACED_KEYS_SCHEMA),
            super::super::TENANT_TABLES_28
        );
        let guards = guards_at(21);
        for (name, _) in V21_GUARDS {
            let found: Vec<_> = guards.iter().filter(|(n, _, _)| n == name).collect();
            assert_eq!(found.len(), 1, "{name}");
            assert_eq!(found[0].2, V21, "{name}");
            assert!(function_body(V21, name, "s").is_some(), "{name}");
            assert!(function_search_path(V21, name, "s").is_some(), "{name}");
        }
        assert_eq!(
            guards.len(),
            V18_GUARDS.len() + V19_GUARDS.len() + V20_GUARDS.len() + V21_GUARDS.len() - 2
        );
        let at_20 = guards_at(20);
        assert!(at_20
            .iter()
            .any(|(n, _, sql)| *n == "audit_meta_guard" && *sql == V18));
        assert!(!at_20.iter().any(|(n, _, _)| *n == "encryption_state_guard"));
    }

    /// The step of the replaced keys gives row-level security to its one table and to nothing
    /// else, and the check of the version before stays as it was.
    #[test]
    fn the_step_of_the_replaced_keys_covers_its_one_table() {
        let t = "encryption_replaced";
        assert_eq!(super::super::REPLACED_TENANT_TABLES, [t]);
        assert_eq!(V_REPLACED.matches("CREATE TABLE").count(), 1);
        for line in [
            format!("CREATE TABLE {t} ("),
            format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;"),
            format!("ALTER TABLE {t} FORCE ROW LEVEL SECURITY;"),
            format!("CREATE POLICY tenant_rows ON {t} AS PERMISSIVE FOR ALL TO PUBLIC "),
            format!("CREATE POLICY platform_read ON {t} AS PERMISSIVE FOR SELECT TO PUBLIC "),
        ] {
            assert_eq!(V_REPLACED.matches(&line).count(), 1, "{line}");
        }
        assert_eq!(V_REPLACED.matches("ROW LEVEL SECURITY").count(), 2);
        assert_eq!(V_REPLACED.matches("CREATE POLICY").count(), 2);
        let at = |v| tenant_tables_at(v);
        assert_eq!(at(REPLACED_KEYS_SCHEMA), super::super::TENANT_TABLES_28);
        assert_eq!(at(REPLACED_KEYS_SCHEMA - 1), super::super::TENANT_TABLES_23);
    }

    /// Whatever deletes a key row deletes what was kept of it: in the newest text of each
    /// function of the schema, and in no statement of the server itself, which deletes none.
    #[test]
    fn whatever_deletes_a_key_row_deletes_what_was_kept_of_it() {
        let mut functions = std::collections::BTreeMap::new();
        for m in MIGRATIONS {
            for text in m.sql.split("FUNCTION ").skip(1) {
                // `REVOKE ... ON FUNCTION name(...)` and `EXECUTE FUNCTION name()` have no body.
                let head = text.split("$$").next().unwrap_or_default();
                if head.contains("RETURNS") && !head.contains(';') {
                    let name = head.split('(').next().unwrap();
                    let body = text.split("$$").nth(1).unwrap();
                    functions.insert(name, body);
                }
            }
        }
        // However it is written: the case, the white space, a schema before the name.
        let deletes = |body: &str, table: &str| {
            let words: Vec<String> = body
                .replace("\\\"", "")
                .replace('"', " ")
                .split(|c: char| c.is_whitespace() || "\\;,()'".contains(c))
                .filter(|w| !w.is_empty())
                .map(|w| w.to_ascii_lowercase())
                .collect();
            let is_it = |w: &String| w.rsplit('.').next() == Some(table);
            (0..words.len()).any(|i| {
                let named = match words[i].as_str() {
                    "delete" => words.get(i + 1).is_some_and(|w| w == "from"),
                    "truncate" => true,
                    _ => false,
                };
                named && words[i + 1..].iter().take(3).any(is_it)
            })
        };
        for of_one in [
            "delete\n from  only {schema}.t WHERE",
            "DELETE FROM t",
            r#"TRUNCATE TABLE \"a\".\"t\";"#,
            "TRUNCATE t",
        ] {
            assert!(deletes(of_one, "t"), "{of_one}");
        }
        assert!(!deletes("DELETE FROM t_other WHERE t", "t"));
        let of_keys: Vec<&str> = functions
            .iter()
            .filter(|(_, body)| deletes(body, "encryption_keys"))
            .map(|(name, body)| {
                assert!(deletes(body, "encryption_replaced"), "{name}");
                *name
            })
            .collect();
        assert_eq!(of_keys, ["encryption_shred"]);
        assert!(functions.contains_key("encryption_replace_wrapped"));

        let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut dirs = vec![sources.clone()];
        let (mut read, mut named) = (0, Vec::new());
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                if path.is_dir() {
                    if !["tests", "target", "benches", "fuzz"].contains(&name.as_str()) {
                        dirs.push(path);
                    }
                    continue;
                }
                let is_test = name == "tests.rs" || name.ends_with("_tests.rs");
                if !name.ends_with(".rs") || is_test {
                    continue;
                }
                read += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                if text.contains("encryption_replaced") {
                    let below = path.strip_prefix(&sources).unwrap();
                    named.push(below.to_str().unwrap().to_owned());
                }
                if name != "migrations.rs" {
                    assert!(!deletes(&text, "encryption_keys"), "{}", path.display());
                }
            }
        }
        assert!(read > 200, "{read} files");
        // Who else names the table: its lists, the emptiness check of an import, which copies no
        // row of it, and the owner's commands. No export, key bundle or tenant import does.
        named.sort_unstable();
        assert_eq!(
            named,
            [
                "attenuo-audit/src/key_rows.rs",
                "attenuo-audit/src/postgres/import.rs",
                "attenuo-audit/src/postgres/migrations.rs",
                "attenuo-audit/src/postgres/mod.rs",
                "attenuo-audit/src/postgres/replaced_keys.rs",
                "attenuo-audit/src/store_copy.rs",
            ]
        );
    }

    /// The migration of the delegated token keys gives row-level security to its one table and
    /// to nothing else, sets the platform scope before any statement, adds its guard and its
    /// triggers to the start-up check, and leaves the check of the version before as it was. A
    /// build of the version before does not run on it.
    #[test]
    fn the_delegated_keys_migration_covers_its_table_and_nothing_more() {
        assert_eq!(super::super::DELEGATION_TENANT_TABLES, ["delegated_keys"]);
        for line in [
            "CREATE TABLE delegated_keys (",
            "ALTER TABLE delegated_keys ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE delegated_keys FORCE ROW LEVEL SECURITY;",
            "CREATE POLICY tenant_rows ON delegated_keys AS PERMISSIVE FOR ALL TO PUBLIC ",
            "CREATE POLICY platform_read ON delegated_keys AS PERMISSIVE FOR SELECT TO PUBLIC ",
        ] {
            assert_eq!(V23.matches(line).count(), 1, "{line}");
        }
        assert_eq!(V23.matches("CREATE TABLE").count(), 1);
        assert_eq!(V23.matches("ENABLE ROW LEVEL SECURITY").count(), 1);
        assert_eq!(V23.matches("CREATE POLICY").count(), 2);
        let first = V23.lines().find(|l| !l.trim().is_empty()).unwrap();
        assert_eq!(
            first,
            "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);"
        );

        let at = crate::delegated_keys::DELEGATED_KEYS_SCHEMA;
        let before = at - 1;
        assert!(tenant_tables_at(at).contains(&"delegated_keys"));
        assert!(!tenant_tables_at(before).contains(&"delegated_keys"));
        let guard = |v| {
            guards_at(v)
                .into_iter()
                .find(|(_, t, _)| *t == "delegated_keys")
        };
        assert_eq!(
            guard(at),
            Some(("delegated_keys_guard", "delegated_keys", V23))
        );
        assert_eq!(guard(before), None);
        assert!(function_body(V23, "delegated_keys_guard", "s").is_some());
        assert!(function_search_path(V23, "delegated_keys_guard", "s").is_some());
        let triggers = |v| {
            expected_triggers(v)
                .iter()
                .filter(|(_, t, _)| *t == "delegated_keys")
                .count()
        };
        assert_eq!((triggers(before), triggers(at)), (0, 2));

        let step = MIGRATIONS.iter().find(|m| m.version == at).unwrap();
        assert!(!runs_on(before, step.version, step.compatible_from));
        assert!(runs_on(at, step.version, step.compatible_from));
    }

    /// The migration of the key history gives row-level security to its one table and to
    /// nothing else, sets the platform scope before any statement, adds its guard and its
    /// triggers to the start-up check, and leaves the check of the version before as it was. A
    /// build of the version before does not run on it.
    #[test]
    fn the_key_history_migration_covers_its_table_and_nothing_more() {
        assert_eq!(super::super::HISTORY_TENANT_TABLES, ["key_history"]);
        for line in [
            "CREATE TABLE key_history (",
            "ALTER TABLE key_history ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE key_history FORCE ROW LEVEL SECURITY;",
            "CREATE POLICY tenant_rows ON key_history AS PERMISSIVE FOR ALL TO PUBLIC ",
            "CREATE POLICY platform_read ON key_history AS PERMISSIVE FOR SELECT TO PUBLIC ",
        ] {
            assert_eq!(V_KEY_HISTORY.matches(line).count(), 1, "{line}");
        }
        assert_eq!(V_KEY_HISTORY.matches("CREATE TABLE").count(), 1);
        assert_eq!(
            V_KEY_HISTORY.matches("ENABLE ROW LEVEL SECURITY").count(),
            1
        );
        assert_eq!(V_KEY_HISTORY.matches("CREATE POLICY").count(), 2);
        let first = V_KEY_HISTORY
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap();
        assert_eq!(
            first,
            "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);"
        );

        let at = crate::key_history::KEY_HISTORY_SCHEMA;
        let before = at - 1;
        assert_eq!(tenant_tables_at(at), super::super::TENANT_TABLES_31);
        assert!(tenant_tables_at(at).contains(&"key_history"));
        assert!(!tenant_tables_at(before).contains(&"key_history"));
        assert!(tenant_tables_at(before).contains(&"delegated_keys"));
        let guard = |v| {
            guards_at(v)
                .into_iter()
                .find(|(_, t, _)| *t == "key_history")
        };
        assert_eq!(
            guard(at),
            Some(("key_history_guard", "key_history", V_KEY_HISTORY))
        );
        assert_eq!(guard(before), None);
        assert!(function_body(V_KEY_HISTORY, "key_history_guard", "s").is_some());
        assert!(function_search_path(V_KEY_HISTORY, "key_history_guard", "s").is_some());
        let triggers = |v| {
            expected_triggers(v)
                .iter()
                .filter(|(_, t, _)| *t == "key_history")
                .count()
        };
        assert_eq!((triggers(before), triggers(at)), (0, 2));

        let step = MIGRATIONS.iter().find(|m| m.version == at).unwrap();
        assert!(!runs_on(before, step.version, step.compatible_from));
        assert!(runs_on(at, step.version, step.compatible_from));
    }

    /// The migration of the connections of users gives row-level security to its one table and to
    /// nothing else, sets the platform scope before any statement, adds its guard and its trigger
    /// to the start-up check, and leaves the check of the version before as it was. A build of
    /// the version before does not run on it.
    #[test]
    fn the_user_connections_migration_covers_its_table_and_nothing_more() {
        const SQL: &str = USER_CONNECTIONS_SQL;
        assert_eq!(super::super::CONNECTION_TENANT_TABLES, ["user_connections"]);
        for line in [
            "CREATE TABLE user_connections (",
            "ALTER TABLE user_connections ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE user_connections FORCE ROW LEVEL SECURITY;",
            "CREATE POLICY tenant_rows ON user_connections AS PERMISSIVE FOR ALL TO PUBLIC ",
            "CREATE POLICY platform_read ON user_connections AS PERMISSIVE FOR SELECT TO PUBLIC ",
        ] {
            assert_eq!(SQL.matches(line).count(), 1, "{line}");
        }
        assert_eq!(SQL.matches("CREATE TABLE").count(), 1);
        assert_eq!(SQL.matches("ENABLE ROW LEVEL SECURITY").count(), 1);
        assert_eq!(SQL.matches("CREATE POLICY").count(), 2);
        let first = SQL.lines().find(|l| !l.trim().is_empty()).unwrap();
        assert_eq!(
            first,
            "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);"
        );

        let at = crate::user_connections::USER_CONNECTIONS_SCHEMA;
        let before = at - 1;
        assert_eq!(tenant_tables_at(at), super::super::TENANT_TABLES);
        assert_eq!(tenant_tables_at(before), super::super::TENANT_TABLES_31);
        assert!(super::super::TENANT_TABLES.contains(&"user_connections"));
        assert!(!super::super::TENANT_TABLES_31.contains(&"user_connections"));
        let guard = |v| {
            guards_at(v)
                .into_iter()
                .find(|(_, t, _)| *t == "user_connections")
        };
        assert_eq!(
            guard(at),
            Some(("user_connections_guard", "user_connections", SQL))
        );
        assert_eq!(guard(before), None);
        assert!(function_body(SQL, "user_connections_guard", "s").is_some());
        assert!(function_search_path(SQL, "user_connections_guard", "s").is_some());
        let triggers = |v| {
            expected_triggers(v)
                .iter()
                .filter(|(_, t, _)| *t == "user_connections")
                .count()
        };
        assert_eq!((triggers(before), triggers(at)), (0, 1));

        let step = MIGRATIONS.iter().find(|m| m.version == at).unwrap();
        assert!(!runs_on(before, step.version, step.compatible_from));
        assert!(runs_on(at, step.version, step.compatible_from));
    }

    /// Version 15 gives `audit_pending` its tenant and row-level security, and nothing else
    /// row-level security; it sets the platform scope before any statement, rewrites no
    /// default trigger but the pending and delivery guards it replaces in place, and builds
    /// the tenant run index.
    #[test]
    fn version_15_covers_the_pending_records_and_nothing_more() {
        assert_eq!(super::super::PENDING_TENANT_TABLES, ["audit_pending"]);
        for line in [
            "ALTER TABLE audit_pending ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';",
            "ALTER TABLE audit_pending ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE audit_pending FORCE ROW LEVEL SECURITY;",
            "CREATE POLICY tenant_rows ON audit_pending AS PERMISSIVE FOR ALL TO PUBLIC ",
            "CREATE POLICY platform_read ON audit_pending AS PERMISSIVE FOR SELECT TO PUBLIC ",
            "CREATE INDEX tenant_audit_chain_id_idx ON tenant_audit (tenant, chain_id, seq);",
            "ALTER TABLE checkpoint_deliveries ADD COLUMN chain TEXT NULL",
        ] {
            assert_eq!(V15.matches(line).count(), 1, "{line}");
        }
        assert_eq!(V15.matches("ENABLE ROW LEVEL SECURITY").count(), 1);
        assert_eq!(V15.matches("CREATE POLICY").count(), 2);
        // The scope is the first statement (the rule for later migrations of version 13).
        let first = V15
            .lines()
            .find(|l| !l.trim().is_empty() && !l.starts_with("--"))
            .unwrap();
        assert_eq!(
            first,
            "SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);"
        );
        // No table is made or rewritten: no `CREATE TABLE`, no column type changed.
        assert!(!V15.contains("CREATE TABLE"));
        assert!(!V15.contains("ALTER COLUMN"));
        assert_eq!(tenant_tables_at(14), super::super::TENANT_TABLES_14);
        assert_eq!(tenant_tables_at(15), super::super::TENANT_TABLES_15);
        // Three refusals of version 14 become five guards (an anchor's insert, update and
        // delete are now three triggers, as for the default chain).
        assert_eq!(expected_triggers(14).len() + 2, expected_triggers(15).len());
    }

    fn clean_catalogue() -> (Vec<(String, bool, bool)>, Vec<PolicyRow>) {
        let tables = super::super::TENANT_TABLES
            .iter()
            .map(|t| ((*t).to_owned(), true, true))
            .collect();
        let mut policies = Vec::new();
        for t in super::super::TENANT_TABLES {
            for (name, command, using, check) in super::super::ROW_POLICIES {
                policies.push(PolicyRow {
                    table: (*t).to_owned(),
                    name: (*name).to_owned(),
                    command: command.to_string(),
                    permissive: true,
                    public: true,
                    using: Some((*using).to_owned()),
                    check: check.map(str::to_owned),
                });
            }
        }
        (tables, policies)
    }

    /// The verdict passes the catalogue the migration makes and refuses each way one table's
    /// row-level security can be weakened.
    #[test]
    fn row_security_verdict_refuses_each_weakening() {
        let (tables, policies) = clean_catalogue();
        assert!(row_security_verdict(super::super::TENANT_TABLES, &tables, &policies).is_empty());
        type Change = fn(&mut Vec<(String, bool, bool)>, &mut Vec<PolicyRow>);
        let cases: Vec<(Change, &str)> = vec![
            (
                |t, _| t[3].1 = false,
                "row-level security is off on lease_resources",
            ),
            (|t, _| t[0].2 = false, "not forced on leases"),
            (
                |t, _| {
                    t.remove(5);
                },
                "table hop_limits is missing",
            ),
            (
                |_, p| {
                    p.remove(0);
                },
                "policy tenant_rows on leases is missing",
            ),
            (
                |_, p| p[2].check = None,
                "policy tenant_rows on lease_bindings differs",
            ),
            (
                |_, p| {
                    p[0].using = Some(
                        "(tenant = COALESCE(NULLIF(current_setting('attenuo.tenant'::text, \
                         true), ''::text), 'default'::text))"
                            .into(),
                    );
                },
                "policy tenant_rows on leases differs",
            ),
            (
                |_, p| p[1].command = "*".into(),
                "policy platform_read on leases differs",
            ),
            (
                |_, p| p[1].permissive = false,
                "policy platform_read on leases differs",
            ),
            (
                |_, p| p[1].public = false,
                "policy platform_read on leases differs",
            ),
            (
                |_, p| {
                    let mut extra = p[0].clone();
                    extra.name = "open".into();
                    extra.using = Some("true".into());
                    p.push(extra);
                },
                "policy open on leases was not made by the migration",
            ),
            (
                |_, p| {
                    let twice = p[0].clone();
                    p.push(twice);
                },
                "policy tenant_rows on leases differs",
            ),
        ];
        for (change, needle) in cases {
            let (mut t, mut p) = clean_catalogue();
            change(&mut t, &mut p);
            let found = row_security_verdict(super::super::TENANT_TABLES, &t, &p);
            assert!(
                found.iter().any(|f| f.contains(needle)),
                "{needle}: {found:?}"
            );
        }
        // Every table is judged: security not forced, or a policy missing, on any one of
        // them is found.
        for (i, table) in super::super::TENANT_TABLES.iter().enumerate() {
            let (mut t, p) = clean_catalogue();
            t[i].2 = false;
            assert_eq!(
                row_security_verdict(super::super::TENANT_TABLES, &t, &p),
                [format!("row-level security is not forced on {table}")]
            );
            let (t, mut p) = clean_catalogue();
            p.retain(|r| !(r.table == *table && r.name == "platform_read"));
            assert_eq!(
                row_security_verdict(super::super::TENANT_TABLES, &t, &p),
                [format!("policy platform_read on {table} is missing")]
            );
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

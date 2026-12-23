//! `attenuo store import`: copy a stopped server's SQLite store into an empty Postgres schema
//! (ADR-0037 section 12; plan PR 9). The SQLite side (opening the file read-only, its checks,
//! its verify) is `sqlite/import_source.rs`; the per-table digest is `digest.rs`.
//!
//! **Who runs it.** The schema's owner (the migration login, a member of `attenuo_migrate`),
//! as `attenuo store migrate` does, never the runtime login: the copy writes rows the runtime
//! role may not write (the budget keys, `min_reader_version`'s neighbour the import marker,
//! the identity sequences), and it turns one trigger off inside its transaction (below), which
//! only the owner can. A login that is not a member of the owner of the audit tables is
//! refused before anything is written.
//!
//! **The steps.**
//!
//! 1. The source: opened read-only under the single-writer fence and checked
//!    ([`Source::open`]); then verified with the keys given (the server's JWKS, retired keys
//!    too): the hash chain from genesis or from the newest anchor, every checkpoint and every
//!    anchor. A source that does not verify is refused, and nothing is written.
//! 2. The target: the schema is at this build's version exactly, its triggers are all there
//!    and enabled, its record format is this build's, and it is empty: no row in any table but
//!    those the migration made, no leader ever (epoch 0), the generated budget keys. A table
//!    this build does not know is refused.
//! 3. The marker: in a transaction of its own, `audit_meta` gets the row `import_from_sqlite`
//!    with state `pending`. Until the copy commits, no server opens the schema and no node
//!    takes it over (`format_verdict`), so a failed or interrupted import cannot be mistaken
//!    for an empty store. A dry run writes no marker.
//! 4. The copy, in one transaction, so it commits whole or not at all: the budget keys; the
//!    audit head moved to the newest anchor's boundary (a pruned log); the checkpoint there;
//!    the retained audit rows in seq order, a batch at a time, the head moved after each batch
//!    and the deferred head checks run at once, so their queue stays small; the other
//!    checkpoints; the anchors; the lease-store tables; the DPoP liveness marker; the export
//!    cursors. Then, for a store tenancy was turned on for, each chain other than the default
//!    with its export cursors and names, and the tenancy markers (`import/chains.rs`, which
//!    also verifies each chain under its own keys before anything is written). Rows are
//!    copied as stored: nothing is hashed or signed again, times and JSON stay text, BLOBs
//!    become `bytea`. The audit rows go through the chain trigger, which checks each link and
//!    hash again; the rows' epoch is 0 (no leader yet).
//! 5. The check, in the same transaction: a digest of every copied table read back from
//!    Postgres equals the source's; the signed verify of the Postgres copy (read back) with
//!    the same keys gives the same head, entries, checkpoints, anchors and newest signed seq,
//!    and so does each other chain's under its own keys, and the tenancy state judged from
//!    the copy is the source's;
//!    every trigger is enabled; the source was not written to meanwhile. Only then the marker
//!    becomes `done` (with who, when, the source's head and a digest of the table digests)
//!    and the transaction commits. A dry run rolls back here.
//!
//! **The triggers turned off.** An anchor names a boundary whose rows a prune deleted, and
//! its prune record, which a later prune may have deleted too; the insert trigger of
//! `audit_anchors` accepts only the anchor a prune writes in its own transaction over rows
//! that are there. So the copy turns that trigger off (`ALTER TABLE ... DISABLE TRIGGER`)
//! for the anchors' insert only, and on again right after, in [`with_trigger_off`], the one
//! place that does it; the same for the anchors of each tenant's own chain
//! (`tenant_audit_anchors_insert`, one chain's insert at a time). `ALTER TABLE` is transactional in Postgres: if anything fails
//! before the commit, the rollback undoes the `DISABLE` too, and the commit is reached only
//! after every trigger was checked enabled again. The anchors were verified on the source
//! (signatures, the chain of `previous_through_seq`, the newest one's checkpoint and prune
//! record) and are verified again on the copy before the commit. No other trigger is touched
//! (the anchors of a tenant's imported section go through their guard), and
//! `session_replication_role` is never set.
//!
//! **Delegated token keys** (`delegated_keys`) are copied, the withdrawn and expired ones too:
//! the tokens a key signed keep verifying after the move, a withdrawn key stays withdrawn, and
//! the certificates the audit records name stay readable. A row whose certificate says
//! something else than its columns is refused (`bad_value`).
//!
//! **Not copied.** The console's sign-ins in progress and sessions ([`NOT_COPIED_TABLES`]):
//! operators sign in again. Their accounts and groups are copied, with the change counter, so
//! that a person who was blocked stays blocked. `checkpoint_deliveries` starts empty (SQLite
//! kept the sink's progress in memory): the first leader ships the newest checkpoint again,
//! and a prune waits for a delivery after the import. The leader rows stay at epoch 0, so the
//! first node to start is the first leader. Rows below the newest anchor that a prune had not
//! deleted yet are not retained and not copied. The schema version history is Postgres's own.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::Serialize;
use time::OffsetDateTime;
use tokio_postgres::types::ToSql;

use super::digest::{Digester, TableDigest, Value};
use super::pool::{Deadline, PgConn};
use super::{get, Connector, PostgresConfig, Tx};
use crate::checkpoint::{verify_with_checkpoints, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::delegated_keys::DelegatedKeyRow;
use crate::error::AuditError;
use crate::log::{entry_from_columns, AuditEntry, EntryColumns, GENESIS_HASH};
use crate::prune::StoredAnchor;
use crate::sqlite::import_source::Source;

mod chains;

pub use chains::{ChainKeys, ChainReport};

/// The `audit_meta` key of the import's marker.
pub const IMPORT_MARKER_KEY: &str = "import_from_sqlite";

/// Rows per insert statement, by default.
pub const DEFAULT_BATCH_ROWS: usize = 1000;

/// Bytes of values a batch holds at most before it is written, whatever its row count.
const BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Rows one `FETCH` of the digest read reads.
const FETCH_ROWS: i64 = 1000;

/// The type a column must hold, on both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ty {
    Text,
    OptText,
    Int,
    OptInt,
    Blob,
    OptBlob,
    /// SQLite `INTEGER` 0 or 1, Postgres `boolean`.
    Bool,
}

impl Ty {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::OptText => "text or NULL",
            Self::Int => "an integer",
            Self::OptInt => "an integer or NULL",
            Self::Blob => "bytes",
            Self::OptBlob => "bytes or NULL",
            Self::Bool => "0 or 1",
        }
    }

    fn pg(self) -> &'static str {
        match self {
            Self::Text | Self::OptText => "text",
            Self::Int | Self::OptInt => "bigint",
            Self::Blob | Self::OptBlob => "bytea",
            Self::Bool => "boolean",
        }
    }
}

/// One table the import copies.
pub(crate) struct TableSpec {
    /// The table's name, the same on both sides.
    pub(crate) name: &'static str,
    /// Its columns: SQLite's names (Postgres has the same ones) and types, in the order the
    /// values are read, written and hashed.
    pub(crate) columns: &'static [(&'static str, Ty)],
    /// The SQLite `ORDER BY`: `rowid` where the Postgres table numbers its rows in insert
    /// order (`pos`), so the numbers follow SQLite's; else the key.
    pub(crate) sqlite_order: &'static str,
    /// The Postgres `ORDER BY` that gives the rows in the same order.
    pub(crate) pg_order: &'static str,
    /// The insert keeps the values of a `GENERATED ALWAYS` identity column
    /// (`OVERRIDING SYSTEM VALUE`).
    overriding: bool,
}

use Ty::{Blob, Bool, Int, OptBlob, OptInt, OptText, Text};

/// The audit log (its retained rows), copied apart.
pub(crate) const AUDIT: TableSpec = TableSpec {
    name: "audit",
    columns: &[
        ("seq", Int),
        ("prev_hash", Text),
        ("entry_hash", Text),
        ("at", Text),
        ("decision", Text),
        ("reason", Text),
        ("originating_subject", Text),
        ("agents", Text),
        ("chain_depth", Int),
        ("chain_digest", Text),
        ("leases", Text),
        ("server", Text),
        ("tool", Text),
        ("arguments_digest", Text),
        ("session_id", OptText),
        ("policy_ids", Text),
        ("record_json", Text),
        ("kind", Text),
        ("chain_id", OptText),
    ],
    sqlite_order: "seq",
    pg_order: "seq",
    overriding: false,
};

/// The checkpoints (the retained ones), copied apart.
pub(crate) const CHECKPOINTS: TableSpec = TableSpec {
    name: "checkpoints",
    columns: &[
        ("seq", Int),
        ("head_hash", Text),
        ("at", Text),
        ("kid", Text),
        ("signature", Text),
    ],
    sqlite_order: "seq",
    pg_order: "seq",
    overriding: false,
};

/// The prune anchors, copied apart.
pub(crate) const ANCHORS: TableSpec = TableSpec {
    name: "audit_anchors",
    columns: &[
        ("through_seq", Int),
        ("through_hash", Text),
        ("prune_seq", Int),
        ("prune_entry_hash", Text),
        ("previous_through_seq", OptInt),
        ("archive_sha256", OptText),
        ("at", Text),
        ("kid", Text),
        ("signature", Text),
        ("state", Text),
        ("shipped_at", OptText),
    ],
    sqlite_order: "through_seq",
    pg_order: "through_seq",
    overriding: false,
};

/// The budget keys: the migration's generated ones are replaced with the source's.
pub(crate) const BUDGET_META: TableSpec = TableSpec {
    name: "budget_meta",
    columns: &[("key", Text), ("value", Text)],
    sqlite_order: "key",
    pg_order: "key COLLATE \"C\"",
    overriding: false,
};

/// The lease-store tables, in the order they are copied, the export cursors last (their
/// trigger reads the head).
pub(crate) const TABLES: &[TableSpec] = &[
    BUDGET_META,
    TableSpec {
        name: "leases",
        columns: &[
            ("id", Text),
            ("parent", OptText),
            ("expires_at", Text),
            ("revoked_at", OptText),
            ("revoke_reason", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "rowid",
        pg_order: "pos",
        overriding: false,
    },
    TableSpec {
        name: "lease_bindings",
        columns: &[("id", Text), ("binding", Text), ("tenant", Text)],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "lease_subjects",
        columns: &[
            ("id", Text),
            ("subject", Text),
            ("issuer", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "lease_sessions",
        columns: &[
            ("session", Text),
            ("server", Text),
            ("chain_id", Text),
            ("bound_at", Text),
            ("tenant", Text),
        ],
        sqlite_order: "rowid",
        pg_order: "pos",
        overriding: false,
    },
    TableSpec {
        name: "lease_resources",
        columns: &[("id", Text), ("resources", Text), ("tenant", Text)],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "lease_cnf",
        columns: &[
            ("id", Text),
            ("member", OptText),
            ("thumbprint", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "hop_limits",
        columns: &[("lease", Text), ("limits", Text), ("tenant", Text)],
        sqlite_order: "lease",
        pg_order: "lease COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "run_labels",
        columns: &[
            ("chain_id", Text),
            ("source", Text),
            ("decision_id", Text),
            ("seq", Int),
            ("at", Text),
            ("tenant", Text),
        ],
        sqlite_order: "chain_id, source",
        pg_order: "chain_id COLLATE \"C\", source COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "run_spans",
        columns: &[
            ("chain_id", Text),
            ("hash", Blob),
            ("seq", Int),
            ("tenant", Text),
        ],
        sqlite_order: "chain_id, hash, seq",
        pg_order: "chain_id COLLATE \"C\", hash, seq",
        overriding: false,
    },
    TableSpec {
        name: "run_span_counts",
        columns: &[("chain_id", Text), ("spans", Int), ("tenant", Text)],
        sqlite_order: "chain_id",
        pg_order: "chain_id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "approvals",
        columns: &[
            ("id", Text),
            ("chain_id", Text),
            ("lease", Text),
            ("call_hash", Text),
            ("server", Text),
            ("tool", Text),
            ("arguments", Text),
            ("labels", Text),
            ("decision_id", Text),
            ("chain", Text),
            ("created_at", Text),
            ("expires_at", Text),
            ("state", Text),
            ("approver_subject", OptText),
            ("approver_method", OptText),
            ("decided_at", OptText),
            ("consumed_by", OptText),
            ("jkt", OptText),
            ("untrusted_args", OptText),
            ("position", Int),
            ("x5t_s256", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "position",
        pg_order: "position",
        overriding: true,
    },
    TableSpec {
        name: "budget_counters",
        columns: &[
            ("lease", Text),
            ("cap", Int),
            ("kind", Text),
            ("arg", Text),
            ("value", Text),
            ("used", Int),
            ("tenant", Text),
        ],
        sqlite_order: "rowid",
        pg_order: "pos",
        overriding: false,
    },
    TableSpec {
        name: "budget_charges",
        columns: &[
            ("decision_id", Text),
            ("lease", Text),
            ("cap", Int),
            ("kind", Text),
            ("arg", Text),
            ("value", Text),
            ("amount", Int),
            ("at", Text),
            ("refunded_at", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "rowid",
        pg_order: "pos",
        overriding: false,
    },
    TableSpec {
        name: "user_windows",
        columns: &[
            ("user", Text),
            ("window_kind", Text),
            ("window_start", Int),
            ("tool", Text),
            ("measure", Text),
            ("used", Int),
            ("tenant", Text),
        ],
        sqlite_order: "\"user\", window_kind, window_start, tool, measure",
        pg_order: "\"user\" COLLATE \"C\", window_kind COLLATE \"C\", window_start, \
                   tool COLLATE \"C\", measure COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "user_window_charges",
        columns: &[
            ("decision_id", Text),
            ("user", Text),
            ("window_kind", Text),
            ("window_start", Int),
            ("tool", Text),
            ("measure", Text),
            ("amount", Int),
            ("at", Text),
            ("refunded_at", OptText),
            ("tenant", Text),
        ],
        sqlite_order: "rowid",
        pg_order: "pos",
        overriding: false,
    },
    TableSpec {
        name: "used_credentials",
        columns: &[("key", Blob), ("expires_at", Int), ("tenant", Text)],
        sqlite_order: "key",
        pg_order: "key",
        overriding: false,
    },
    TableSpec {
        name: "notice_outbox",
        columns: &[
            ("id", Int),
            ("event_id", Text),
            ("kind", Text),
            ("approval_id", Text),
            ("body", Blob),
            ("created_at", Int),
            ("attempts", Int),
            ("next_attempt_at", OptInt),
            ("delivered_at", OptInt),
            ("given_up_at", OptInt),
            ("tenant", Text),
        ],
        sqlite_order: "id",
        pg_order: "id",
        overriding: true,
    },
    TableSpec {
        name: "delegated_keys",
        columns: &[
            ("tenant", Text),
            ("kid", Text),
            ("node", Text),
            ("epoch", OptInt),
            ("certified_by", Text),
            ("not_before", Int),
            ("not_after", Int),
            ("verify_until", Int),
            ("certificate", Text),
            ("created_at", Text),
            ("withdrawn_at", OptText),
        ],
        sqlite_order: "tenant, kid",
        pg_order: "tenant COLLATE \"C\", kid COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "console_accounts",
        columns: &[
            ("id", Text),
            ("issuer", Text),
            ("external_id", Text),
            ("user_name", Text),
            ("user_name_key", Text),
            ("state", Text),
            ("held", Bool),
            ("last_change", Int),
            ("created_at", Int),
            ("updated_at", Int),
        ],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "console_groups",
        columns: &[
            ("id", Text),
            ("issuer", Text),
            ("display_name", Text),
            ("display_name_key", Text),
            ("external_id", OptText),
            ("incomplete", Bool),
            ("created_at", Int),
            ("updated_at", Int),
        ],
        sqlite_order: "id",
        pg_order: "id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "console_group_members",
        columns: &[("group_id", Text), ("account_id", Text)],
        sqlite_order: "group_id, account_id",
        pg_order: "group_id COLLATE \"C\", account_id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "console_scim_state",
        columns: &[
            ("id", Int),
            ("change_counter", Int),
            ("unknown_change", Int),
            ("issuer", OptText),
            ("client_id", OptText),
            ("join_claim", OptText),
            ("unknown_accounts", OptText),
        ],
        sqlite_order: "id",
        pg_order: "id",
        overriding: false,
    },
    TableSpec {
        name: "audit_export_cursors",
        columns: &[
            ("name", Text),
            ("delivered_seq", Int),
            ("delivered_hash", OptText),
            ("last_sent_seq", Int),
            ("inflight_through", OptInt),
            ("pending_dropped", Int),
            ("dropped_total", Int),
            ("last_drop_from", OptInt),
            ("last_drop_through", OptInt),
            ("last_drop_at", OptText),
            ("max_lag_records", OptInt),
            ("active", Bool),
            ("delivered_at", OptText),
            ("created_at", Text),
            ("blind_key", Blob),
            ("blind_key_wrapped", OptBlob),
        ],
        sqlite_order: "name",
        pg_order: "name COLLATE \"C\"",
        overriding: false,
    },
];

/// The Postgres tables the import knows that have no SQLite counterpart: those the
/// migration made and leaves as they are. A schema with any other table is refused.
const POSTGRES_ONLY: &[&str] = &[
    "schema_migrations",
    "audit_meta",
    "audit_head",
    "audit_pending",
    "lease_prune_state",
    "lease_prune_runs",
    "cluster_epoch",
    "cluster_lease",
    "cluster_nodes",
    "cluster_in_force",
    "audit_key_ceilings",
    "checkpoint_deliveries",
    "tenant_audit_heads",
];

/// `chain_meta` as SQLite holds it: the form of each chain other than the default. Postgres
/// has no `genesis_hash` column (its `tenant_genesis` computes it); the source's is checked
/// against the form and not copied.
pub(crate) const CHAIN_META: TableSpec = TableSpec {
    name: "chain_meta",
    columns: &[
        ("tenant", Text),
        ("genesis_version", Int),
        ("v2_from_seq", Int),
        ("genesis_hash", Text),
        ("base_seq", Int),
    ],
    sqlite_order: "tenant",
    pg_order: "tenant COLLATE \"C\"",
    overriding: false,
};

/// The rows of the chains other than the default: the tenant, then the columns of [`AUDIT`].
pub(crate) const TENANT_AUDIT: TableSpec = TableSpec {
    name: "tenant_audit",
    columns: &[
        ("tenant", Text),
        ("seq", Int),
        ("prev_hash", Text),
        ("entry_hash", Text),
        ("at", Text),
        ("decision", Text),
        ("reason", Text),
        ("originating_subject", Text),
        ("agents", Text),
        ("chain_depth", Int),
        ("chain_digest", Text),
        ("leases", Text),
        ("server", Text),
        ("tool", Text),
        ("arguments_digest", Text),
        ("session_id", OptText),
        ("policy_ids", Text),
        ("record_json", Text),
        ("kind", Text),
        ("chain_id", OptText),
    ],
    sqlite_order: "tenant, seq",
    pg_order: "tenant COLLATE \"C\", seq",
    overriding: false,
};

/// The checkpoints of the chains other than the default.
pub(crate) const TENANT_CHECKPOINTS: TableSpec = TableSpec {
    name: "tenant_checkpoints",
    columns: &[
        ("tenant", Text),
        ("seq", Int),
        ("head_hash", Text),
        ("at", Text),
        ("kid", Text),
        ("signature", Text),
    ],
    sqlite_order: "tenant, seq",
    pg_order: "tenant COLLATE \"C\", seq",
    overriding: false,
};

/// The prune anchors of the chains other than the default.
pub(crate) const TENANT_ANCHORS: TableSpec = TableSpec {
    name: "tenant_audit_anchors",
    columns: &[
        ("tenant", Text),
        ("through_seq", Int),
        ("through_hash", Text),
        ("prune_seq", Int),
        ("prune_entry_hash", Text),
        ("previous_through_seq", OptInt),
        ("archive_sha256", OptText),
        ("at", Text),
        ("kid", Text),
        ("signature", Text),
        ("state", Text),
        ("shipped_at", OptText),
    ],
    sqlite_order: "tenant, through_seq",
    pg_order: "tenant COLLATE \"C\", through_seq",
    overriding: false,
};

/// The export cursors of the chains other than the default: the tenant, then the columns of
/// `audit_export_cursors`.
pub(crate) const TENANT_EXPORT_CURSORS: TableSpec = TableSpec {
    name: "tenant_export_cursors",
    columns: &[
        ("tenant", Text),
        ("name", Text),
        ("delivered_seq", Int),
        ("delivered_hash", OptText),
        ("last_sent_seq", Int),
        ("inflight_through", OptInt),
        ("pending_dropped", Int),
        ("dropped_total", Int),
        ("last_drop_from", OptInt),
        ("last_drop_through", OptInt),
        ("last_drop_at", OptText),
        ("max_lag_records", OptInt),
        ("active", Bool),
        ("delivered_at", OptText),
        ("created_at", Text),
        ("blind_key", Blob),
        ("blind_key_wrapped", OptBlob),
    ],
    sqlite_order: "tenant, name",
    pg_order: "tenant COLLATE \"C\", name COLLATE \"C\"",
    overriding: false,
};

/// The names tenants were served under. `changed_at` is text on SQLite and `timestamptz` on
/// Postgres: it is copied as the instant it names, and digested in one form on both sides
/// (`changed_at_form`).
pub(crate) const TENANT_NAMES: TableSpec = TableSpec {
    name: "tenant_names",
    columns: &[
        ("tenant", Text),
        ("state", Text),
        ("changed_at", Text),
        ("record_id", OptText),
    ],
    sqlite_order: "tenant",
    pg_order: "tenant COLLATE \"C\"",
    overriding: false,
};

/// The tables of the chains other than the default, in the order the source checks their
/// columns.
pub(crate) const TENANT_SPECS: &[&TableSpec] = &[
    &CHAIN_META,
    &TENANT_AUDIT,
    &TENANT_CHECKPOINTS,
    &TENANT_ANCHORS,
    &TENANT_EXPORT_CURSORS,
    &TENANT_NAMES,
];

/// The tables of the tenants' audit chains that both stores have (schema 14), the cursors of
/// their export sinks (schema 17) and the names of tenants (schema 18). The target must hold
/// none of their rows, as of every other table; the import copies what the source holds of
/// them chain by chain (`import/chains.rs`).
pub(crate) const CHAIN_TABLES: &[&str] = &[
    "chain_meta",
    "tenant_audit",
    "tenant_checkpoints",
    "tenant_audit_anchors",
    "tenant_export_cursors",
    "tenant_names",
];

/// The tables both stores have that the import leaves empty on purpose, with no row copied:
/// the console's sign-ins in progress and sessions (schema 12). A session is a few hours of an
/// operator's sign-in, not history: after an import the operators sign in again. Copying them
/// would also carry sessions from a file that may have been copied or kept elsewhere into the
/// new store. The target must hold none, as every other table.
pub(crate) const NOT_COPIED_TABLES: &[&str] = &["console_logins", "console_sessions"];

/// The tables of customer-held encryption keys that both stores have (schema 21). The import
/// copies none of them: a source file that holds a row of one, or an export cursor whose
/// blind key is wrapped, is refused (`encryption`), and the target must hold none, as every
/// other table.
pub(crate) const ENCRYPTION_TABLES: &[&str] =
    &["encryption_keys", "encryption_state", "encryption_forget"];

/// Why an import did not happen.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// A check refused, before anything was written to the target: the code names the check.
    #[error("{code}: {detail}")]
    Refused {
        /// A short stable name of the check (`in_use`, `not_empty`, `source_unverified`, ...).
        code: &'static str,
        /// What was found, and what to do.
        detail: String,
    },
    /// The target holds the import marker in state `pending` and nothing else: the copy did
    /// not commit. No server starts on it; run the import again (it starts over), or drop the
    /// schema and migrate it again.
    #[error("the import did not finish, and the target is marked so: {0}")]
    Unfinished(Box<ImportError>),
    /// The copy's `COMMIT` did not answer clearly: its answer was lost, or it came back with
    /// Postgres's warning that the wait for a synchronous standby was cancelled. `committed`
    /// is what the marker read afterwards on a new connection says: `Some(true)` when the
    /// copy is in the target (it may not have reached a standby), `None` when the marker
    /// could not be read, or the copy's transaction was still open (a `COMMIT` that waits
    /// for a synchronous standby), so the copy may still commit. (When the marker, read
    /// after the copy's transaction ended, says the copy did not commit, the answer is
    /// [`ImportError::Unfinished`].)
    #[error("{}", not_confirmed(*.committed, .detail))]
    NotConfirmed {
        /// Whether the copy is in the target, if that could be read.
        committed: Option<bool>,
        /// What the commit answered.
        detail: String,
    },
    /// A store or file fault, before anything was written to the target.
    #[error(transparent)]
    Failed(#[from] AuditError),
}

fn not_confirmed(committed: Option<bool>, detail: &str) -> String {
    match committed {
        Some(true) => format!(
            "the copy committed, but its commit was not confirmed ({detail}): the target holds \
             the whole copy and the marker `{IMPORT_MARKER_KEY}` in state `done`, and with \
             synchronous replication it may not have reached the standby, so a failover now \
             could lose it. Check that the standby holds the marker in state `done` before a \
             server starts; if it does not, drop the schema, migrate it again and run the \
             import again"
        ),
        _ => format!(
            "the copy's commit did not answer ({detail}), and its outcome could not be read \
             afterwards (the marker could not be read, or the copy's transaction was still \
             open, as a commit that waits for a synchronous standby is): the copy may or may \
             not be in the target, and may still commit. Do not run the import again, and do \
             not start a server on it, before you know. Once no session of the import is left \
             in `pg_stat_activity`, read the marker `{IMPORT_MARKER_KEY}` in the schema's \
             `audit_meta`: `done` means the copy committed, `pending` that it did not (then \
             run the import again)"
        ),
    }
}

impl ImportError {
    /// The code of a refusal, also inside [`ImportError::Unfinished`].
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            Self::Unfinished(inner) => inner.code(),
            Self::NotConfirmed { .. } | Self::Failed(_) => None,
        }
    }
}

fn refuse(code: &'static str, detail: impl Into<String>) -> ImportError {
    ImportError::Refused {
        code,
        detail: detail.into(),
    }
}

/// A step of the copy, for the tests' hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportStep {
    /// The marker `pending` committed; the copy's transaction has not begun.
    Marked,
    /// The copy's transaction checked the target and replaced the budget keys.
    BudgetKeys,
    /// One batch of audit rows is in, the head moved over it; the number is the rows so far.
    AuditBatch(u64),
    /// Every checkpoint is in.
    Checkpoints,
    /// The anchors are in, with the anchor insert trigger still off.
    AnchorTriggerOff,
    /// Every lease-store table is in.
    LeaseTables,
    /// A chain other than the default has its anchors in, with its anchor insert trigger
    /// still off.
    TenantAnchorTriggerOff,
    /// Every chain other than the default is in, with the tenants' export cursors and names.
    TenantChains,
    /// The check passed; the transaction commits next (or rolls back, in a dry run).
    Verified,
}

/// The tests' hook: called at each step with the backend pid of the copy's connection.
#[cfg(any(test, feature = "testing"))]
type StepHook = Box<dyn FnMut(ImportStep, i32) -> Result<(), String> + Send>;

/// How to import.
pub struct ImportOptions {
    dry_run: bool,
    batch_rows: usize,
    chain_keys: ChainKeys,
    #[cfg(any(test, feature = "testing"))]
    hook: Option<StepHook>,
    /// Tests: the fault the copy's `COMMIT` meets.
    #[cfg(any(test, feature = "testing"))]
    commit_fault: Option<super::CommitFault>,
    /// Tests: the copy's `COMMIT` does not answer and its transaction stays open.
    #[cfg(any(test, feature = "testing"))]
    commit_held: bool,
    /// Tests: reading the source's leases for the report fails.
    #[cfg(any(test, feature = "testing"))]
    fail_lease_read: bool,
    /// Tests: the record format the import reads, in place of
    /// [`READER_VERSION`](crate::READER_VERSION).
    #[cfg(any(test, feature = "testing"))]
    reader: Option<u32>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            batch_rows: DEFAULT_BATCH_ROWS,
            chain_keys: ChainKeys::new(),
            #[cfg(any(test, feature = "testing"))]
            hook: None,
            #[cfg(any(test, feature = "testing"))]
            commit_fault: None,
            #[cfg(any(test, feature = "testing"))]
            commit_held: false,
            #[cfg(any(test, feature = "testing"))]
            fail_lease_read: false,
            #[cfg(any(test, feature = "testing"))]
            reader: None,
        }
    }
}

impl std::fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportOptions")
            .field("dry_run", &self.dry_run)
            .field("batch_rows", &self.batch_rows)
            .finish_non_exhaustive()
    }
}

impl ImportOptions {
    /// Tests: import as a build that reads records up to the format `reader` (the test
    /// reader of format 2, [`TENANCY_READER_VERSION`](crate::TENANCY_READER_VERSION)).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn reading_for_tests(mut self, reader: u32) -> Self {
        self.reader = Some(reader);
        self
    }

    /// The record format this import reads.
    fn reader(&self) -> u32 {
        #[cfg(any(test, feature = "testing"))]
        if let Some(r) = self.reader {
            return r;
        }
        crate::READER_VERSION
    }

    /// Do every step and every check, then roll the copy back: the target is not changed
    /// (no marker either), and the report's time is how long the copy took.
    pub fn dry_run(mut self, on: bool) -> Self {
        self.dry_run = on;
        self
    }

    /// Rows per insert statement (at least 1).
    pub fn batch_rows(mut self, rows: usize) -> Self {
        self.batch_rows = rows.max(1);
        self
    }

    /// The keys each chain other than the default is verified under ([`ChainKeys`]). A
    /// source with such a chain and no keys for it is refused (`keys_missing`).
    pub fn chain_keys(mut self, keys: ChainKeys) -> Self {
        self.chain_keys = keys;
        self
    }

    /// Tests: call `hook` at each [`ImportStep`] with the backend pid of the copy's
    /// connection; an `Err` fails the import there.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn on_step(
        mut self,
        hook: impl FnMut(ImportStep, i32) -> Result<(), String> + Send + 'static,
    ) -> Self {
        self.hook = Some(Box::new(hook));
        self
    }

    /// Tests: make the copy's `COMMIT` meet `fault`.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn fail_commit(mut self, fault: super::CommitFault) -> Self {
        self.commit_fault = Some(fault);
        self
    }

    /// Tests: the copy's `COMMIT` does not answer in time, as one that still waits for a
    /// synchronous standby: its transaction stays open, with its locks, until the import
    /// returns.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn hold_commit(mut self) -> Self {
        self.commit_held = true;
        self
    }

    /// Tests: reading the source's leases for the report fails.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn fail_lease_read(mut self) -> Self {
        self.fail_lease_read = true;
        self
    }

    #[allow(unused_variables, clippy::unnecessary_wraps, clippy::unused_self)]
    fn step(&mut self, step: ImportStep, pid: i32) -> Result<(), ImportError> {
        #[cfg(any(test, feature = "testing"))]
        if let Some(hook) = self.hook.as_mut() {
            hook(step, pid).map_err(|e| AuditError::Storage(format!("test hook: {e}")))?;
        }
        Ok(())
    }
}

/// The leases of the copy at its end, against the clock: those that are still active, those
/// that ran out, and those that run out within the time the copy took (with the server
/// stopped for at least that long, they lapse before it is back).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LeaseLapse {
    /// Not revoked and not expired when the copy ended.
    pub active: u64,
    /// Not revoked, and expired when the copy ended.
    pub expired: u64,
    /// Of the active ones, those that expire within the copy's time from its end.
    pub expire_within_estimate: u64,
    /// Revoked.
    pub revoked: u64,
}

/// What an import did and found.
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    /// The SQLite file.
    pub source: std::path::PathBuf,
    /// Its size with its `-wal`, in bytes.
    pub source_bytes: u64,
    /// A dry run: the copy was rolled back.
    pub dry_run: bool,
    /// The target schema.
    pub schema: String,
    /// The schema version of both.
    pub schema_version: u32,
    /// The newest entry's seq and hash, the same on both sides (`None` for an empty log).
    pub head: Option<(u64, String)>,
    /// The newest anchor's boundary, for a pruned log.
    pub pruned_through: Option<u64>,
    /// The signed verify of the copy, read back from Postgres (the same as the source's).
    pub verify: SignedVerifyReport,
    /// Every copied table with its rows and digest, the same on both sides.
    pub tables: Vec<TableDigest>,
    /// The bytes of the values copied.
    pub bytes_copied: u64,
    /// The DPoP liveness marker copied, when the source has one.
    pub dpop_max_iat: Option<String>,
    /// How long the copy took, with its checks (the source's verify left out).
    pub copy_millis: u64,
    /// The leases against the clock.
    pub leases: LeaseLapse,
    /// What the target holds that the source did not give.
    pub not_copied: Vec<&'static str>,
    /// Each chain other than the default (the tenants' and the platform's), in the order of
    /// their names, as copied and verified under its own keys.
    pub chains: Vec<ChainReport>,
    /// The tenancy state the store had and the copy has (`pending` or `enabled`), when it
    /// has the tenancy marker.
    pub tenancy: Option<String>,
    /// The tenancy markers copied (`tenancy`, `tenant_import:<tenant>`).
    pub markers: Vec<String>,
    /// The SHA-256 (hex) of each import marker copied, by tenant: what
    /// `[tenancy.imports.<tenant>]` pins in the platform's config.
    pub import_markers: BTreeMap<String, String>,
}

impl ImportReport {
    /// What the output ends with for a store with imported tenants: the exact config lines that
    /// pin their markers, after a line that says what they are for. Nothing for a store with
    /// none. The markers are copied byte for byte, so the lines are the ones the config has.
    pub fn pin_lines(&self) -> Vec<String> {
        if self.import_markers.is_empty() {
            return Vec::new();
        }
        std::iter::once(COPIED_PINS_NOTE.to_owned())
            .chain(
                self.import_markers
                    .iter()
                    .flat_map(|(t, d)| crate::tenant_import::pin_lines(t, d)),
            )
            .collect()
    }
}

/// The line before the config lines of the import markers a copy holds.
const COPIED_PINS_NOTE: &str =
    "the platform's config must pin the import markers copied, with these lines on every node. \
     They are the lines it has already: if they differ, a marker in the file is not the one its \
     import wrote, so do not take them";

/// What [`import_sqlite`] leaves out, for the report.
const NOT_COPIED: &[&str] = &[
    "checkpoint_deliveries starts empty: the first leader ships the newest checkpoint again, \
     and a prune waits for a delivery after the import",
    "the leader rows start at epoch 0: the first node to start becomes the first leader",
    "rows below the newest prune anchor that the prune had not deleted yet",
    "the SQLite file's single-writer lock and schema history (Postgres keeps its own)",
    "console sign-ins in progress and console sessions (console_logins, console_sessions): \
     operators sign in to the console again after the import",
];

/// The SQL of the inserts and the digest reads of [`TABLES`], made once.
/// Each table's statements are its own text: the connection caches a prepared statement by
/// its text, and a `FETCH` prepared for one table's columns does not read another's.
/// The checkpoints and anchors of the tenants' chains get an insert and no reader: only
/// `trust.rs` reads those tables (`trust::tenant_rows_for_verify`), and a reader made here at
/// run time would be one its scan of the source's text cannot see.
#[allow(clippy::type_complexity)]
fn all_table_sql() -> &'static [(&'static str, String, Option<(String, String)>)] {
    static SQL: OnceLock<Vec<(&'static str, String, Option<(String, String)>)>> = OnceLock::new();
    SQL.get_or_init(|| {
        TABLES
            .iter()
            .chain([
                &AUDIT,
                &TENANT_AUDIT,
                &TENANT_CHECKPOINTS,
                &TENANT_ANCHORS,
                &TENANT_EXPORT_CURSORS,
            ])
            .map(|t| {
                let cols: Vec<String> = t.columns.iter().map(|(c, _)| format!("\"{c}\"")).collect();
                let arrays: Vec<String> = t
                    .columns
                    .iter()
                    .enumerate()
                    .map(|(i, (_, ty))| format!("${}::{}[]", i + 1, ty.pg()))
                    .collect();
                let u: Vec<String> = cols.iter().map(|c| format!("u.{c}")).collect();
                let insert = format!(
                    "INSERT INTO {} ({}){} SELECT {} FROM unnest({}) WITH ORDINALITY \
                     AS u({}, import_ordinal) ORDER BY import_ordinal",
                    t.name,
                    cols.join(", "),
                    if t.overriding {
                        " OVERRIDING SYSTEM VALUE"
                    } else {
                        ""
                    },
                    u.join(", "),
                    arrays.join(", "),
                    cols.join(", ")
                );
                let reader = (t.name != TENANT_CHECKPOINTS.name && t.name != TENANT_ANCHORS.name)
                    .then(|| {
                        (
                            format!(
                                "DECLARE import_digest_{} NO SCROLL CURSOR FOR SELECT {} FROM {} ORDER BY {}",
                                t.name,
                                cols.join(", "),
                                t.name,
                                t.pg_order
                            ),
                            format!("FETCH {FETCH_ROWS} FROM import_digest_{}", t.name),
                        )
                    });
                (t.name, insert, reader)
            })
            .collect()
    })
}

/// The insert of the rows of `spec` (one of [`all_table_sql`]'s tables).
fn insert_sql(spec: &'static TableSpec) -> &'static str {
    all_table_sql()
        .iter()
        .find(|(n, _, _)| *n == spec.name)
        .map(|(_, insert, _)| insert.as_str())
        .expect("every table copied by its spec has its SQL")
}

/// The digest read of `spec` (`DECLARE`, `FETCH`): `None` for the checkpoints and anchors of
/// the tenants' chains, which only `trust.rs` reads.
fn reader_sql(spec: &'static TableSpec) -> Option<(&'static str, &'static str)> {
    all_table_sql()
        .iter()
        .find(|(n, _, _)| *n == spec.name)
        .and_then(|(_, _, r)| r.as_ref())
        .map(|(declare, fetch)| (declare.as_str(), fetch.as_str()))
}

/// The insert of the audit rows: the record id from the record, the epoch given (0).
const AUDIT_INSERT: &str = "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, \
     decision, reason, originating_subject, agents, chain_depth, chain_digest, leases, server, \
     tool, arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
     SELECT u.seq, u.prev_hash, u.entry_hash, u.record_json::json ->> 'id', u.at, u.decision, \
     u.reason, u.originating_subject, u.agents, u.chain_depth, u.chain_digest, u.leases, \
     u.server, u.tool, u.arguments_digest, u.session_id, u.policy_ids, u.record_json, u.kind, \
     u.chain_id, $20 FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], \
     $6::text[], $7::text[], $8::text[], $9::bigint[], $10::text[], $11::text[], $12::text[], \
     $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[]) \
     WITH ORDINALITY AS u(seq, prev_hash, entry_hash, at, decision, reason, originating_subject, \
     agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
     policy_ids, record_json, kind, chain_id, import_ordinal) ORDER BY import_ordinal";

/// The insert of the checkpoints, as stored.
const CHECKPOINT_INSERT: &str = "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
     SELECT * FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[])";

/// The insert of the anchors, as stored, run only with their insert trigger off
/// ([`with_anchor_trigger_off`]).
const ANCHOR_INSERT: &str = "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, \
     prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
     shipped_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)";

/// Which of the tables the import fills hold a row, in one statement.
pub(crate) const NON_EMPTY: &str = "SELECT array_remove(ARRAY[ \
     CASE WHEN EXISTS (SELECT 1 FROM audit) THEN 'audit' END, \
     CASE WHEN EXISTS (SELECT 1 FROM checkpoints) THEN 'checkpoints' END, \
     CASE WHEN EXISTS (SELECT 1 FROM audit_anchors) THEN 'audit_anchors' END, \
     CASE WHEN EXISTS (SELECT 1 FROM audit_pending) THEN 'audit_pending' END, \
     CASE WHEN EXISTS (SELECT 1 FROM checkpoint_deliveries) THEN 'checkpoint_deliveries' END, \
     CASE WHEN EXISTS (SELECT 1 FROM cluster_nodes) THEN 'cluster_nodes' END, \
     CASE WHEN EXISTS (SELECT 1 FROM cluster_in_force) THEN 'cluster_in_force' END, \
     CASE WHEN EXISTS (SELECT 1 FROM audit_key_ceilings) THEN 'audit_key_ceilings' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_prune_runs) THEN 'lease_prune_runs' END, \
     CASE WHEN EXISTS (SELECT 1 FROM leases) THEN 'leases' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_bindings) THEN 'lease_bindings' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_subjects) THEN 'lease_subjects' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_sessions) THEN 'lease_sessions' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_resources) THEN 'lease_resources' END, \
     CASE WHEN EXISTS (SELECT 1 FROM lease_cnf) THEN 'lease_cnf' END, \
     CASE WHEN EXISTS (SELECT 1 FROM hop_limits) THEN 'hop_limits' END, \
     CASE WHEN EXISTS (SELECT 1 FROM run_labels) THEN 'run_labels' END, \
     CASE WHEN EXISTS (SELECT 1 FROM run_spans) THEN 'run_spans' END, \
     CASE WHEN EXISTS (SELECT 1 FROM run_span_counts) THEN 'run_span_counts' END, \
     CASE WHEN EXISTS (SELECT 1 FROM approvals) THEN 'approvals' END, \
     CASE WHEN EXISTS (SELECT 1 FROM budget_counters) THEN 'budget_counters' END, \
     CASE WHEN EXISTS (SELECT 1 FROM budget_charges) THEN 'budget_charges' END, \
     CASE WHEN EXISTS (SELECT 1 FROM user_windows) THEN 'user_windows' END, \
     CASE WHEN EXISTS (SELECT 1 FROM user_window_charges) THEN 'user_window_charges' END, \
     CASE WHEN EXISTS (SELECT 1 FROM used_credentials) THEN 'used_credentials' END, \
     CASE WHEN EXISTS (SELECT 1 FROM notice_outbox) THEN 'notice_outbox' END, \
     CASE WHEN EXISTS (SELECT 1 FROM delegated_keys) THEN 'delegated_keys' END, \
     CASE WHEN EXISTS (SELECT 1 FROM audit_export_cursors) THEN 'audit_export_cursors' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_logins) THEN 'console_logins' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_sessions) THEN 'console_sessions' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_accounts) THEN 'console_accounts' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_groups) THEN 'console_groups' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_group_members) THEN 'console_group_members' END, \
     CASE WHEN EXISTS (SELECT 1 FROM console_scim_state) THEN 'console_scim_state' END, \
     CASE WHEN EXISTS (SELECT 1 FROM chain_meta) THEN 'chain_meta' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_audit_heads) THEN 'tenant_audit_heads' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_audit) THEN 'tenant_audit' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_checkpoints) THEN 'tenant_checkpoints' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_audit_anchors) THEN 'tenant_audit_anchors' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_export_cursors) THEN 'tenant_export_cursors' END, \
     CASE WHEN EXISTS (SELECT 1 FROM tenant_names) THEN 'tenant_names' END, \
     CASE WHEN EXISTS (SELECT 1 FROM encryption_keys) THEN 'encryption_keys' END, \
     CASE WHEN EXISTS (SELECT 1 FROM encryption_state) THEN 'encryption_state' END, \
     CASE WHEN EXISTS (SELECT 1 FROM encryption_forget) THEN 'encryption_forget' END \
     ], NULL)::text[]";

/// The rows the migration made, as it made them: the head at genesis, no leader ever, the
/// sweep state of every tenant empty; and the keys of `audit_meta` and `budget_meta`.
const MADE_BY_MIGRATION: &str = "SELECT \
     (SELECT seq = 0 AND entry_hash = $1 AND epoch = 0 FROM audit_head WHERE id = 1), \
     (SELECT epoch = 0 AND node_id IS NULL FROM cluster_epoch WHERE id = 1), \
     (SELECT epoch = 0 AND node_id IS NULL AND lease_until = '-infinity' \
         FROM cluster_lease WHERE id = 1), \
     NOT EXISTS (SELECT 1 FROM lease_prune_state WHERE cursor IS NOT NULL OR sweep IS NOT NULL), \
     ARRAY(SELECT key FROM audit_meta ORDER BY key COLLATE \"C\")::text[], \
     ARRAY(SELECT key FROM budget_meta ORDER BY key COLLATE \"C\")::text[], \
     (SELECT value FROM audit_meta WHERE key = 'import_from_sqlite')";

/// The schema's tables, for the check that the import knows every one.
const SCHEMA_TABLES: &str = "SELECT c.relname::text FROM pg_catalog.pg_class c \
     WHERE c.relnamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
     AND c.relkind IN ('r', 'p') ORDER BY 1";

/// Whether the login may act as the owner of the audit tables (the schema's owner, who made
/// them), and its name.
const OWNER_CHECK: &str = "SELECT pg_catalog.pg_has_role(current_user, \
     (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = to_regclass('audit')), \
     'MEMBER'), current_user::text";

/// One column of a batch.
enum Col {
    Text(Vec<Option<String>>),
    Int(Vec<Option<i64>>),
    Blob(Vec<Option<Vec<u8>>>),
    Bool(Vec<Option<bool>>),
}

/// Rows gathered for one insert.
struct Batch {
    cols: Vec<Col>,
    rows: usize,
    bytes: usize,
}

impl Batch {
    fn new(spec: &TableSpec) -> Self {
        Self {
            cols: spec
                .columns
                .iter()
                .map(|(_, ty)| match ty {
                    Ty::Text | Ty::OptText => Col::Text(Vec::new()),
                    Ty::Int | Ty::OptInt => Col::Int(Vec::new()),
                    Ty::Blob | Ty::OptBlob => Col::Blob(Vec::new()),
                    Ty::Bool => Col::Bool(Vec::new()),
                })
                .collect(),
            rows: 0,
            bytes: 0,
        }
    }

    fn push(&mut self, values: Vec<Value>) {
        for (col, v) in self.cols.iter_mut().zip(values) {
            self.bytes += v.size();
            match (col, v) {
                (Col::Text(c), Value::Text(t)) => c.push(Some(t)),
                (Col::Int(c), Value::Int(n)) => c.push(Some(n)),
                (Col::Bool(c), Value::Int(n)) => c.push(Some(n != 0)),
                (Col::Blob(c), Value::Blob(b)) => c.push(Some(b)),
                (Col::Text(c), _) => c.push(None),
                (Col::Int(c), _) => c.push(None),
                (Col::Bool(c), _) => c.push(None),
                (Col::Blob(c), _) => c.push(None),
            }
        }
        self.rows += 1;
    }

    fn full(&self, max_rows: usize) -> bool {
        self.rows >= max_rows || self.bytes >= BATCH_BYTES
    }

    fn params(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.cols
            .iter()
            .map(|c| -> &(dyn ToSql + Sync) {
                match c {
                    Col::Text(v) => v,
                    Col::Int(v) => v,
                    Col::Blob(v) => v,
                    Col::Bool(v) => v,
                }
            })
            .collect()
    }
}

/// A row of Postgres decoded by the spec's types; a boolean as 0 or 1.
pub(crate) fn values_of(
    row: &tokio_postgres::Row,
    spec: &TableSpec,
) -> Result<Vec<Value>, AuditError> {
    spec.columns
        .iter()
        .enumerate()
        .map(|(i, (_, ty))| {
            Ok(match ty {
                Ty::Text => Value::Text(get(row, i)?),
                Ty::OptText => get::<Option<String>>(row, i)?.map_or(Value::Null, Value::Text),
                Ty::Int => Value::Int(get(row, i)?),
                Ty::OptInt => get::<Option<i64>>(row, i)?.map_or(Value::Null, Value::Int),
                Ty::Blob => Value::Blob(get(row, i)?),
                Ty::OptBlob => get::<Option<Vec<u8>>>(row, i)?.map_or(Value::Null, Value::Blob),
                Ty::Bool => Value::Int(i64::from(get::<bool>(row, i)?)),
            })
        })
        .collect()
}

fn checkpoint_values(c: &Checkpoint) -> Vec<Value> {
    vec![
        Value::Int(i64::try_from(c.seq).unwrap_or(i64::MAX)),
        Value::Text(c.head_hash.clone()),
        Value::Text(c.at.clone()),
        Value::Text(c.kid.clone()),
        Value::Text(c.signature.clone()),
    ]
}

fn anchor_values(s: &StoredAnchor) -> Vec<Value> {
    let a = &s.anchor;
    let int = |n: u64| Value::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let opt = |t: &Option<String>| t.clone().map_or(Value::Null, Value::Text);
    vec![
        int(a.through_seq),
        Value::Text(a.through_hash.clone()),
        int(a.prune_seq),
        Value::Text(a.prune_entry_hash.clone()),
        a.previous_through_seq.map_or(Value::Null, int),
        opt(&a.archive_sha256),
        Value::Text(a.at.clone()),
        Value::Text(a.kid.clone()),
        Value::Text(a.signature.clone()),
        Value::Text(s.state.as_str().to_owned()),
        opt(&s.shipped_at),
    ]
}

/// Whether the record text holds the escape of U+0000, which Postgres's `json` functions (the
/// chain trigger's) cannot turn into text: such a record is refused with its seq before the
/// copy starts.
fn holds_nul_escape(record_json: &str) -> bool {
    let b = record_json.as_bytes();
    record_json.match_indices("\\u0000").any(|(i, _)| {
        // The escape counts only when the backslash is not itself escaped.
        let backslashes = b[..i].iter().rev().take_while(|&&c| c == b'\\').count();
        backslashes % 2 == 0
    })
}

/// The checks of a row beyond its types (which [`Source::rows`] checks), for what the Postgres
/// store refuses and SQLite let through: a record holding U+0000, an export cursor past the
/// head (`head_seq`, the newest retained entry, or the prune boundary).
pub(crate) fn row_check(
    spec: &TableSpec,
    values: &[Value],
    head_seq: u64,
) -> Result<(), ImportError> {
    // A value a `CHECK` of the Postgres table refuses (finding D6): refused here, with its
    // table, row and column, and not at its insert halfway through the copy.
    let bad = |row: String, column: &str, value: String, rule: &str| {
        refuse(
            "bad_value",
            format!(
                "{} {row}: {column} is {value}, which the Postgres store refuses ({rule}); \
                 this store cannot be imported as it is",
                spec.name
            ),
        )
    };
    let column = |name: &str| spec.columns.iter().position(|(c, _)| *c == name);
    let int_at = |name: &str| {
        column(name).and_then(|i| match &values[i] {
            Value::Int(v) => Some(*v),
            _ => None,
        })
    };
    let key = || match values.first() {
        Some(Value::Text(t)) => format!("{:?}", t.chars().take(64).collect::<String>()),
        Some(Value::Int(i)) => i.to_string(),
        _ => String::new(),
    };
    let checks: &[(&str, i64, &str)] = match spec.name {
        "audit" => &[("seq", 1, "seq > 0")],
        "checkpoints" => &[("seq", 0, "seq >= 0")],
        "audit_anchors" => &[("through_seq", 1, "through_seq > 0")],
        "run_span_counts" => &[("spans", 1, "spans > 0")],
        "console_accounts" => &[("last_change", 0, "last_change >= 0")],
        "console_scim_state" => &[
            ("id", 1, "id = 1"),
            ("change_counter", 0, "change_counter >= 0"),
            ("unknown_change", 0, "unknown_change >= 0"),
        ],
        "audit_export_cursors" => &[
            ("delivered_seq", 0, "delivered_seq >= 0"),
            ("last_sent_seq", 0, "last_sent_seq >= 0"),
            ("pending_dropped", 0, "pending_dropped >= 0"),
            ("dropped_total", 0, "dropped_total >= 0"),
            ("max_lag_records", 0, "max_lag_records >= 0"),
        ],
        _ => &[],
    };
    for (name, min, rule) in checks {
        if let Some(v) = int_at(name).filter(|v| v < min) {
            return Err(bad(key(), name, v.to_string(), rule));
        }
    }
    if spec.name == "audit_export_cursors" {
        if let Some(Value::Blob(b)) = column("blind_key").map(|i| &values[i]) {
            if b.len() != 32 {
                return Err(bad(
                    key(),
                    "blind_key",
                    format!("{} bytes long", b.len()),
                    "length(blind_key) = 32",
                ));
            }
        }
    }
    let text_at = |name: &str| {
        column(name).and_then(|i| match &values[i] {
            Value::Text(t) => Some(t.as_str()),
            _ => None,
        })
    };
    let words: &[(&str, &[&str], &str)] = match spec.name {
        "console_accounts" => &[(
            "state",
            &["active", "inactive", "deleted"],
            "active, inactive or deleted",
        )],
        "console_scim_state" => &[("unknown_accounts", &["refuse", "allow"], "refuse or allow")],
        _ => &[],
    };
    for (name, allowed, rule) in words {
        if let Some(v) = text_at(name).filter(|v| !allowed.contains(v)) {
            let shown = format!("{:?}", v.chars().take(64).collect::<String>());
            return Err(bad(key(), name, shown, rule));
        }
    }
    match spec.name {
        "delegated_keys" => {
            if let Err(e) = delegated_key_check(values) {
                let text = |i: usize| match &values[i] {
                    Value::Text(t) => t.chars().take(64).collect::<String>(),
                    _ => String::new(),
                };
                return Err(refuse(
                    "bad_value",
                    format!(
                        "delegated_keys {:?} of tenant {:?}: {e}; this store cannot be imported \
                         as it is",
                        text(1),
                        text(0)
                    ),
                ));
            }
        }
        "console_scim_state" => {
            let settings = ["issuer", "client_id", "join_claim", "unknown_accounts"];
            let set = settings.iter().filter(|n| text_at(n).is_some()).count();
            if set != 0 && set != settings.len() {
                return Err(bad(
                    key(),
                    "issuer",
                    "set without the settings that go with it, or left out beside them".into(),
                    "issuer, client_id, join_claim and unknown_accounts are all set or all null",
                ));
            }
            if int_at("id").is_some_and(|id| id != 1) {
                return Err(bad(key(), "id", key(), "id = 1"));
            }
        }
        "audit" => {
            if let (Value::Int(seq), Value::Text(json)) = (&values[0], &values[16]) {
                if holds_nul_escape(json) {
                    return Err(refuse(
                        "bad_value",
                        format!(
                            "audit row {seq}: its record holds the character U+0000, which the \
                             Postgres store cannot hold (its triggers read the record as JSON \
                             text); this log cannot be imported"
                        ),
                    ));
                }
            }
        }
        "audit_export_cursors" => {
            if let (Value::Text(name), Value::Int(delivered)) = (&values[0], &values[1]) {
                if u64::try_from(*delivered).map_or(true, |d| d > head_seq) {
                    return Err(refuse(
                        "bad_value",
                        format!(
                            "audit_export_cursors {:?}: delivered_seq {delivered} is past the \
                             head (seq {head_seq}), which the Postgres store refuses",
                            name.chars().take(64).collect::<String>()
                        ),
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether a row of `delegated_keys`, its values in the order of its spec, is one a store may
/// hold: [`DelegatedKeyRow::check`], which every read of the copy would make.
fn delegated_key_check(values: &[Value]) -> Result<(), AuditError> {
    let wrong = || AuditError::Storage("a value of another type than its column's".into());
    let time = |t: &str| {
        OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
            .map_err(AuditError::from)
    };
    let [Value::Text(tenant), Value::Text(kid), Value::Text(node), epoch, Value::Text(certified_by), Value::Int(not_before), Value::Int(not_after), Value::Int(verify_until), Value::Text(certificate), Value::Text(created_at), withdrawn_at] =
        values
    else {
        return Err(wrong());
    };
    let tenant = if tenant == attenuo_core::tenant::DEFAULT_TENANT {
        attenuo_core::TenantId::default_tenant()
    } else {
        attenuo_core::TenantId::parse(tenant).map_err(|e| AuditError::Storage(e.to_string()))?
    };
    DelegatedKeyRow {
        kid: kid.clone(),
        node: node.clone(),
        epoch: match epoch {
            Value::Null => None,
            Value::Int(e) => Some(
                u64::try_from(*e)
                    .map_err(|_| AuditError::Storage(format!("epoch {e} is out of range")))?,
            ),
            _ => return Err(wrong()),
        },
        certified_by: certified_by.clone(),
        not_before: *not_before,
        not_after: *not_after,
        verify_until: *verify_until,
        certificate: certificate.clone(),
        created_at: time(created_at)?,
        withdrawn_at: match withdrawn_at {
            Value::Null => None,
            Value::Text(t) => Some(time(t)?),
            _ => return Err(wrong()),
        },
    }
    .check(&tenant)
}

/// Every row the copy will read, read once before anything is written: a value the Postgres
/// store cannot hold is refused here, with its table and key, and not halfway through the
/// copy.
///
/// An entry of the unsigned tail (after `last_signed`) timed more than [`TAIL_AHEAD`] ahead of
/// `now` is refused too (`tail_ahead`, finding D7): no checkpoint vouches for its time, and a
/// prune would wait for it.
fn prescan(
    source: &Source,
    head_seq: u64,
    last_signed: Option<u64>,
    now: OffsetDateTime,
) -> Result<(), ImportError> {
    for spec in TABLES.iter().chain([&AUDIT]) {
        source.rows(spec, |values| {
            row_check(spec, &values, head_seq)?;
            if spec.name == AUDIT.name {
                tail_check(&values, last_signed, now)?;
                format_check(&values, source.min_reader_version)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// A record of a format above the source's `min_reader_version` (the record format gate,
/// which every store applies at an append) is refused: no store of attenuo wrote it, and a
/// build that the file lets open could not read it.
pub(crate) fn format_check(values: &[Value], min_reader_version: u32) -> Result<(), ImportError> {
    let at = |name: &str| AUDIT.columns.iter().position(|(c, _)| *c == name);
    let (Some(Value::Int(seq)), Some(Value::Text(json))) = (
        at("seq").map(|i| &values[i]),
        at("record_json").map(|i| &values[i]),
    ) else {
        return Ok(());
    };
    let sealed =
        || serde_json::from_str::<serde_json::Value>(json).is_ok_and(|v| v.get("sealed").is_some());
    let format = match serde_json::from_str::<attenuo_core::DecisionRecord>(json) {
        Ok(record) => record.format_version(),
        Err(_) if sealed() => attenuo_core::RECORD_FORMAT_SEALED,
        // A record that does not parse is the verification's to report.
        Err(_) => return Ok(()),
    };
    if format > min_reader_version {
        return Err(refuse(
            "bad_value",
            format!(
                "audit seq {seq} holds a record of format {format}, above the file's \
                 min_reader_version {min_reader_version}: no attenuo store writes one, so the \
                 file was changed outside attenuo; it cannot be imported as it is"
            ),
        ));
    }
    Ok(())
}

/// How far ahead of the importing host's clock an unsigned entry may be timed.
const TAIL_AHEAD: Duration = Duration::from_secs(10 * 60);

fn tail_check(
    values: &[Value],
    last_signed: Option<u64>,
    now: OffsetDateTime,
) -> Result<(), ImportError> {
    let (Value::Int(seq), Value::Text(at)) = (&values[0], &values[3]) else {
        return Ok(());
    };
    if last_signed.is_some_and(|s| u64::try_from(*seq).is_ok_and(|q| q <= s)) {
        return Ok(());
    }
    let Ok(t) = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339) else {
        return Ok(());
    };
    if t > now + TAIL_AHEAD {
        return Err(refuse(
            "tail_ahead",
            format!(
                "audit seq {seq} is timed {at}, more than {} minutes ahead of this host's clock, \
                 and no checkpoint signs it: check the clocks of this host and of the server \
                 that wrote the file. Run the server on the file until it signs a checkpoint \
                 past that entry, then import again",
                TAIL_AHEAD.as_secs() / 60
            ),
        ));
    }
    Ok(())
}

/// Copy the SQLite store at `source` into the empty Postgres schema of `target` (see the
/// module docs), verifying the checkpoints and anchors with `keys`: the server's JWKS, with
/// the keys a rotation retired.
///
/// # Errors
///
/// [`ImportError::Refused`] when a check refuses before anything was written;
/// [`ImportError::Unfinished`] when something failed after the marker was written (the target
/// holds only the marker, and no server starts on it); [`ImportError::Failed`] for a fault
/// before anything was written.
pub fn import_sqlite(
    source: &std::path::Path,
    target: &PostgresConfig,
    keys: &CheckpointKeys,
    mut options: ImportOptions,
) -> Result<ImportReport, ImportError> {
    let source = Source::open(source, options.reader())?;
    let report = source.verify(keys)?;
    if !report.ok {
        let mut why = Vec::new();
        if let Some(seq) = report.first_bad_seq {
            why.push(format!("the hash chain breaks at seq {seq}"));
        }
        for b in report.bad_checkpoints.iter().take(5) {
            why.push(format!("checkpoint {}: {}", b.seq, b.reason));
        }
        for b in report.bad_anchors.iter().take(5) {
            why.push(format!("anchor through {}: {}", b.through_seq, b.reason));
        }
        return Err(refuse(
            "source_unverified",
            format!(
                "the SQLite audit log does not verify with the keys given ({}); nothing was \
                 written. Run `attenuo audit verify` on it, and give the server's JWKS with \
                 every retired key",
                why.join("; ")
            ),
        ));
    }
    // Each chain other than the default, under its own keys, before anything is written.
    let plans = chains::verify(&source, keys, &report, &options.chain_keys)?;
    let head = source.head()?;
    let now = OffsetDateTime::now_utc();
    prescan(
        &source,
        head.as_ref().map_or(source.floor, |h| h.0),
        report.last_signed_seq,
        now,
    )?;
    chains::prescan(&source, &plans, now)?;
    let connector = Connector::new(target)?;
    let mut conn = connector.connect()?;
    let budget = target.io_timeout.max(Duration::from_secs(60));
    let pid: i32 = {
        let row = conn.query("SELECT pg_backend_pid()", &[], Deadline::after(budget))?;
        row.first()
            .map(|r| get(r, 0))
            .transpose()?
            .unwrap_or_default()
    };
    // Step 2 and 3: the target is checked, and marked, in a transaction of its own.
    if !options.dry_run {
        let mut tx = begin(&mut conn, &target.schema, budget)?;
        let marked = (|| -> Result<(), ImportError> {
            check_target(&mut tx, options.reader())?;
            let marker = serde_json::json!({
                "state": "pending",
                "source_head_seq": head.as_ref().map(|h| h.0),
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_meta (key, value) VALUES ('import_from_sqlite', $1) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[&marker],
            )?;
            Ok(())
        })();
        let ended = end(&mut tx, marked.is_ok());
        marked?;
        // A marker's commit that did not answer clearly (its answer lost, the not-replicated
        // warning) may have left the `pending` marker and nothing else: an unfinished import.
        if let Err(e) = ended {
            return Err(if server_rolled_back(&e) {
                ImportError::Failed(e)
            } else {
                ImportError::Unfinished(Box::new(ImportError::Failed(e)))
            });
        }
        options
            .step(ImportStep::Marked, pid)
            .map_err(|e| ImportError::Unfinished(Box::new(e)))?;
    }
    let copied = copy(
        &source,
        &head,
        &report,
        keys,
        &plans,
        &mut conn,
        target,
        budget,
        pid,
        &mut options,
    );
    let (mut out, elapsed) = match copied {
        Ok(v) => v,
        Err(e) if options.dry_run => return Err(e),
        Err(ImportError::NotConfirmed { detail, .. }) => {
            // Settle it from the marker, read on a new connection: `done` is set in the
            // copy's own transaction. The copy's connection is closed first, so that a
            // transaction it left open ends with it (a `COMMIT` that still waits on the
            // server does not end so; the tests' held commit stands for one).
            #[cfg(any(test, feature = "testing"))]
            let keep = options.commit_held;
            #[cfg(not(any(test, feature = "testing")))]
            let keep = false;
            if !keep {
                drop(conn);
            }
            return Err(match marker_state(&connector, target, budget) {
                Some(state) if state == "done" => ImportError::NotConfirmed {
                    committed: Some(true),
                    detail,
                },
                Some(_) => ImportError::Unfinished(Box::new(ImportError::Failed(
                    AuditError::Storage(detail),
                ))),
                None => ImportError::NotConfirmed {
                    committed: None,
                    detail,
                },
            });
        }
        Err(e) => return Err(ImportError::Unfinished(Box::new(e))),
    };
    out.copy_millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    Ok(out)
}

/// The `state` of the import marker of `target`, read on a new connection once the copy's
/// transaction is over; `None` when it could not be read, or when that transaction may still
/// be open.
///
/// A `COMMIT` whose answer did not come in time may still be running on the server: one
/// that waits for a synchronous standby has its commit record written, but is not visible
/// to other sessions until the standby answers (or the wait is cancelled), and then commits.
/// Its marker reads `pending` meanwhile, which would be read as "the copy did not commit".
/// The copy's transaction holds the `migrate` lock to its end, so the marker is read under
/// that lock, taken with a short wait; when the lock is not had, the outcome stays open.
fn marker_state(
    connector: &Connector,
    target: &PostgresConfig,
    budget: Duration,
) -> Option<String> {
    let mut conn = connector.connect().ok()?;
    let mut tx = begin(&mut conn, &target.schema, budget).ok()?;
    let locked = tx
        .batch(&format!(
            "SET LOCAL lock_timeout = {}",
            MARKER_LOCK_WAIT.as_millis()
        ))
        .and_then(|()| tx.lock_keys([("migrate", Vec::new())]));
    if locked.is_err() {
        let _ = end(&mut tx, false);
        return None;
    }
    let state = tx
        .query_opt(
            "SELECT value::json ->> 'state' FROM audit_meta WHERE key = $1",
            &[&IMPORT_MARKER_KEY],
        )
        .ok()?
        .map(|r| get::<Option<String>>(&r, 0))
        .transpose()
        .ok()?
        .flatten()
        .unwrap_or_else(|| "none".into());
    let _ = end(&mut tx, false);
    Some(state)
}

/// How long [`marker_state`] waits for the copy's transaction to end.
const MARKER_LOCK_WAIT: Duration = Duration::from_secs(2);

/// `BEGIN` with the import's timeouts: the client's deadline per statement is `budget`, and
/// so is the server's `statement_timeout`; an idle gap in the transaction (the source read
/// between two statements) may last a minute; `transaction_timeout` is off for it.
fn begin<'c>(
    conn: &'c mut PgConn,
    schema: &'c str,
    budget: Duration,
) -> Result<Tx<'c>, AuditError> {
    let ms = |d: Duration| d.as_millis().min(i32::MAX as u128);
    let mut sql = format!(
        "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL client_min_messages = warning; \
         SET LOCAL synchronous_commit = on; SET LOCAL statement_timeout = {}; SET LOCAL idle_in_transaction_session_timeout = {};",
        ms(budget),
        ms(budget.max(Duration::from_secs(60)))
    );
    if conn.server_version >= 170_000 {
        sql.push_str(" SET LOCAL transaction_timeout = 0;");
    }
    // Row-level security (schema 13): the checks and the digests read every tenant's rows
    // (platform scope, read only); each tenant's rows are written under that tenant's
    // setting ([`copy_table`]).
    sql.push_str(&super::Scope::Platform.settings_sql()?);
    let mut tx = Tx {
        conn,
        deadline: Deadline::after(budget),
        schema,
        open: true,
        epoch: None,
    };
    if let Err(e) = tx.batch(&sql) {
        tx.conn.poison();
        return Err(e);
    }
    Ok(tx)
}

/// `COMMIT` when `commit`, else `ROLLBACK`. A `WARNING` with the commit (Postgres stopped
/// waiting for a synchronous standby) is an error: the copy is on the primary only.
fn end(tx: &mut Tx<'_>, commit: bool) -> Result<(), AuditError> {
    if commit {
        let before = tx.conn.warnings();
        return end_counted(tx, before);
    }
    end_with(tx, false, tx.conn.warnings())
}

/// `COMMIT`, an error when the server sent a warning after `before` warnings (counted from
/// before the statement that ends the transaction, or before a test's warning).
fn end_counted(tx: &mut Tx<'_>, before: u64) -> Result<(), AuditError> {
    end_with(tx, true, before)
}

fn end_with(tx: &mut Tx<'_>, commit: bool, before: u64) -> Result<(), AuditError> {
    tx.deadline = Deadline::after(tx.deadline.budget);
    let out = tx.batch(if commit { "COMMIT" } else { "ROLLBACK" });
    tx.open = false;
    if out.is_err() {
        tx.conn.poison();
    }
    out?;
    if commit && tx.conn.warnings() != before {
        return Err(AuditError::Storage(
            "the import committed with a warning from Postgres (the wait for a synchronous \
             standby was cancelled?): it may not be replicated. Check the standby before \
             a server starts on it"
                .into(),
        ));
    }
    Ok(())
}

/// Step 2: refuse a target that is not current, not protected, not empty, or one this login
/// cannot import into. A marker `pending` of an earlier import that did not finish is let
/// through: the copy starts over.
fn check_target(tx: &mut Tx<'_>, reader: u32) -> Result<(), ImportError> {
    tx.lock_keys([("migrate", Vec::new())])?;
    match super::migrations::current(tx)? {
        Some((v, _)) if v == super::POSTGRES_SCHEMA_VERSION => {}
        Some((v, _)) => {
            return Err(refuse(
                "schema_version",
                format!(
                    "the Postgres schema is at version {v}; this build imports into version {} \
                     only: migrate it with this build's `attenuo store migrate`",
                    super::POSTGRES_SCHEMA_VERSION
                ),
            ))
        }
        None => {
            return Err(refuse(
                "schema_version",
                "the Postgres schema is not migrated: run `attenuo store migrate` first",
            ))
        }
    }
    super::migrations::audit_ready(tx, super::migrations::POSTGRES_SCHEMA_VERSION)?;
    let meta = super::log::format_meta(tx)?;
    super::log::format_verdict_ignoring_import(&meta, reader)?;
    let owner = tx.query_one(OWNER_CHECK, &[])?;
    let (is_owner, user): (bool, String) = (get(&owner, 0)?, get(&owner, 1)?);
    if !is_owner {
        return Err(refuse(
            "not_owner",
            format!(
                "the login {user:?} is not a member of the role that owns the schema's tables: \
                 import with the migration login (`attenuo_migrate`), as for `attenuo store \
                 migrate`, never with the runtime login"
            ),
        ));
    }
    let tables: Vec<String> = tx
        .query(SCHEMA_TABLES, &[])?
        .iter()
        .map(|r| get(r, 0))
        .collect::<Result<_, _>>()?;
    let known: Vec<&str> = TABLES
        .iter()
        .chain([&AUDIT, &CHECKPOINTS, &ANCHORS])
        .map(|t| t.name)
        .chain(POSTGRES_ONLY.iter().copied())
        .chain(NOT_COPIED_TABLES.iter().copied())
        .chain(CHAIN_TABLES.iter().copied())
        .chain(ENCRYPTION_TABLES.iter().copied())
        .collect();
    let unknown: Vec<&str> = tables
        .iter()
        .map(String::as_str)
        .filter(|t| !known.contains(t))
        .collect();
    if !unknown.is_empty() {
        return Err(refuse(
            "unknown_schema",
            format!(
                "the Postgres schema holds tables this build does not know ({}): import into a \
                 schema `attenuo store migrate` made, and nothing else",
                unknown.join(", ")
            ),
        ));
    }
    let made = tx.query_one(MADE_BY_MIGRATION, &[&GENESIS_HASH])?;
    let head_fresh: Option<bool> = get(&made, 0)?;
    let epoch_fresh: Option<bool> = get(&made, 1)?;
    let lease_fresh: Option<bool> = get(&made, 2)?;
    let sweep_fresh: Option<bool> = get(&made, 3)?;
    let meta_keys: Vec<String> = get(&made, 4)?;
    let budget_keys: Vec<String> = get(&made, 5)?;
    let marker: Option<String> = get(&made, 6)?;
    let mut held: Vec<String> = tx
        .query_one(NON_EMPTY, &[])
        .and_then(|r| get::<Vec<String>>(&r, 0))?;
    if head_fresh != Some(true) {
        held.push("audit_head (it moved)".into());
    }
    if epoch_fresh != Some(true) || lease_fresh != Some(true) {
        held.push("cluster_epoch or cluster_lease (a node led it)".into());
    }
    if sweep_fresh != Some(true) {
        held.push("lease_prune_state".into());
    }
    let pending = marker
        .as_deref()
        .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
        .is_some_and(|v| v["state"] == "pending");
    let mut want_meta = vec!["entry_hash", "entry_hash_sealed", "min_reader_version"];
    if marker.is_some() {
        want_meta.push(IMPORT_MARKER_KEY);
        want_meta.sort_unstable();
        if !pending {
            held.push(format!(
                "audit_meta {IMPORT_MARKER_KEY} (an import finished)"
            ));
        }
    }
    if meta_keys != want_meta {
        held.push(format!("audit_meta (keys {})", meta_keys.join(", ")));
    }
    if budget_keys != ["span_key", "user_key", "value_key"] {
        held.push("budget_meta".into());
    }
    if !held.is_empty() {
        return Err(refuse(
            "not_empty",
            format!(
                "the Postgres schema is not empty ({}): an import goes only into a schema that \
                 `attenuo store migrate` just made and no server has used. Drop the schema and \
                 migrate it again, or pick another one",
                held.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Step 4 and 5 (module docs): the copy and its check, committed (or rolled back in a dry
/// run). Answers the report without its lease figures, and the time it took.
#[allow(clippy::too_many_arguments)]
fn copy(
    source: &Source,
    head: &Option<(u64, String)>,
    source_report: &SignedVerifyReport,
    keys: &CheckpointKeys,
    plans: &[chains::Plan],
    conn: &mut PgConn,
    target: &PostgresConfig,
    budget: Duration,
    pid: i32,
    options: &mut ImportOptions,
) -> Result<(ImportReport, Duration), ImportError> {
    let started = Instant::now();
    let mut tx = begin(conn, &target.schema, budget)?;
    let out = (|| -> Result<ImportReport, ImportError> {
        check_target(&mut tx, options.reader())?;
        // A takeover waits for the copy: it updates these rows, locked here to the copy's end.
        // (It then refuses the `pending` or imported schema: the marker, the budget keys.)
        tx.execute("SELECT 1 FROM cluster_epoch WHERE id = 1 FOR UPDATE", &[])?;
        tx.execute("SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE", &[])?;
        let mut digests: Vec<TableDigest> = Vec::new();
        let mut bytes: u64 = 0;
        let rows = options.batch_rows;

        // The budget keys: the source's, in place of the ones the migration generated.
        tx.execute("DELETE FROM budget_meta", &[])?;
        let head_seq = head.as_ref().map_or(source.floor, |h| h.0);
        digests.push(copy_table(
            source,
            &BUDGET_META,
            &mut tx,
            rows,
            &mut bytes,
            budget,
            head_seq,
        )?);
        options.step(ImportStep::BudgetKeys, pid)?;

        // The head at the newest anchor's boundary, and the checkpoint there.
        if let Some(hash) = &source.floor_hash {
            let seq = i64::try_from(source.floor).unwrap_or(i64::MAX);
            tx.deadline = Deadline::after(budget);
            tx.execute(
                "UPDATE audit_head SET seq = $1, entry_hash = $2 WHERE id = 1",
                &[&seq, hash],
            )?;
        }
        // The record format gate: the target's is the migration's, raised to the source's
        // when that is higher (never past this build's reader version: the source's check
        // refused such a file). Raised before any audit row is copied, in the same
        // transaction, so that the gate's trigger on `audit` takes the source's records of
        // the format the source allows.
        let target_reader = super::log::min_reader_version_in(&mut tx)?;
        let reader = copied_reader_version(source.min_reader_version, target_reader);
        if reader != target_reader {
            let value = reader.to_string();
            tx.execute(
                "UPDATE audit_meta SET value = $1 WHERE key = 'min_reader_version'",
                &[&value],
            )?;
        }
        let (early, late): (Vec<&Checkpoint>, Vec<&Checkpoint>) = source
            .checkpoints
            .iter()
            .partition(|c| c.seq <= source.floor);
        insert_checkpoints(&mut tx, &early, budget)?;

        // The retained audit rows, a batch at a time, the head moved over each batch.
        let mut digest = Digester::new(AUDIT.name);
        let mut batch = Batch::new(&AUDIT);
        let mut last: Option<(i64, String)> = None;
        let mut copied_rows: u64 = 0;
        let flush = |tx: &mut Tx<'_>,
                     batch: &mut Batch,
                     last: &Option<(i64, String)>,
                     copied_rows: &mut u64,
                     bytes: &mut u64|
         -> Result<(), ImportError> {
            if batch.rows == 0 {
                return Ok(());
            }
            let epoch: i64 = 0;
            let mut params = batch.params();
            params.push(&epoch);
            tx.deadline = Deadline::after(budget);
            tx.execute(AUDIT_INSERT, &params).map_err(|e| {
                ImportError::from(AuditError::Storage(format!(
                    "audit rows through seq {}: {e}",
                    last.as_ref().map_or(0, |l| l.0)
                )))
            })?;
            if let Some((seq, hash)) = last {
                tx.execute(
                    "UPDATE audit_head SET seq = $1, entry_hash = $2 WHERE id = 1",
                    &[seq, hash],
                )?;
            }
            tx.batch(
                "SET CONSTRAINTS audit_head_covers, audit_head_names_the_top IMMEDIATE; \
                 SET CONSTRAINTS audit_head_covers, audit_head_names_the_top DEFERRED",
            )?;
            *copied_rows += batch.rows as u64;
            *bytes += batch.bytes as u64;
            *batch = Batch::new(&AUDIT);
            Ok(())
        };
        let mut audit_rows = |values: Vec<Value>| -> Result<(), ImportError> {
            row_check(&AUDIT, &values, head_seq)?;
            let (Value::Int(seq), Value::Text(hash)) = (&values[0], &values[2]) else {
                unreachable!("typed by the spec");
            };
            last = Some((*seq, hash.clone()));
            digest.row(&values);
            batch.push(values);
            if batch.full(rows) {
                flush(&mut tx, &mut batch, &last, &mut copied_rows, &mut bytes)?;
                options.step(ImportStep::AuditBatch(copied_rows), pid)?;
            }
            Ok(())
        };
        source.rows(&AUDIT, &mut audit_rows)?;
        flush(&mut tx, &mut batch, &last, &mut copied_rows, &mut bytes)?;
        options.step(ImportStep::AuditBatch(copied_rows), pid)?;
        digests.push(digest.finish());
        match (&last, head) {
            (Some((s, h)), Some((hs, hh))) if u64::try_from(*s).ok() == Some(*hs) && h == hh => {}
            (None, None) => {}
            _ => {
                return Err(refuse(
                    "source_changed",
                    "the rows copied do not end at the head the source verify read",
                ))
            }
        }

        // The other checkpoints, then the anchors.
        insert_checkpoints(&mut tx, &late, budget)?;
        let mut d = Digester::new(CHECKPOINTS.name);
        for c in &source.checkpoints {
            d.row(&checkpoint_values(c));
            bytes += checkpoint_values(c)
                .iter()
                .map(|v| v.size() as u64)
                .sum::<u64>();
        }
        digests.push(d.finish());
        options.step(ImportStep::Checkpoints, pid)?;
        with_anchor_trigger_off(&mut tx, budget, |tx| {
            for a in &source.anchors {
                let v = anchor_values(a);
                bytes += v.iter().map(|v| v.size() as u64).sum::<u64>();
                let int = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
                let anchor = &a.anchor;
                tx.deadline = Deadline::after(budget);
                tx.execute(
                    ANCHOR_INSERT,
                    &[
                        &int(anchor.through_seq),
                        &anchor.through_hash,
                        &int(anchor.prune_seq),
                        &anchor.prune_entry_hash,
                        &anchor.previous_through_seq.map(int),
                        &anchor.archive_sha256,
                        &anchor.at,
                        &anchor.kid,
                        &anchor.signature,
                        &a.state.as_str(),
                        &a.shipped_at,
                    ],
                )?;
            }
            options.step(ImportStep::AnchorTriggerOff, pid)
        })?;
        let mut d = Digester::new(ANCHORS.name);
        for a in &source.anchors {
            d.row(&anchor_values(a));
        }
        digests.push(d.finish());

        // The lease-store tables, then the identity sequences past the values copied.
        for spec in TABLES.iter().skip(1) {
            digests.push(copy_table(
                source, spec, &mut tx, rows, &mut bytes, budget, head_seq,
            )?);
        }
        let positions: Option<i64> = tx
            .query_one("SELECT max(position) FROM approvals", &[])
            .and_then(|r| get(&r, 0))?;
        let position = positions
            .unwrap_or(0)
            .max(source.approvals_sequence.unwrap_or(0));
        // `setval` is not rolled back with the transaction: a dry run leaves the sequences as
        // they were (finding D4).
        if position >= 1 && !options.dry_run {
            tx.execute(
                "SELECT setval(pg_get_serial_sequence('approvals', 'position'), $1, true)",
                &[&position],
            )?;
        }
        let ids: Option<i64> = tx
            .query_one("SELECT max(id) FROM notice_outbox", &[])
            .and_then(|r| get(&r, 0))?;
        if let Some(id) = ids.filter(|&i| i >= 1 && !options.dry_run) {
            tx.execute(
                "SELECT setval(pg_get_serial_sequence('notice_outbox', 'id'), $1, true)",
                &[&id],
            )?;
        }
        if let Some(v) = &source.dpop_max_iat {
            tx.execute(
                "INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', $1)",
                &[v],
            )?;
        }
        options.step(ImportStep::LeaseTables, pid)?;

        // The chains other than the default, their cursors and names, then the markers.
        chains::copy(
            source,
            plans,
            &mut tx,
            rows,
            &mut bytes,
            budget,
            pid,
            options,
            &mut digests,
        )?;
        let markers = chains::copy_markers(source, &mut tx)?;

        // Step 5: the check, read back from Postgres in the same transaction.
        let copy_report = check_copy(
            &mut tx,
            &digests,
            head,
            source,
            source_report,
            keys,
            budget,
            reader,
        )?;
        let chain_reports = chains::check(&mut tx, source, plans, &digests, keys, budget)?;
        source.finish()?;
        let marker = serde_json::json!({
            "state": "done",
            "source_head_seq": head.as_ref().map(|h| h.0),
            "source_head_hash": head.as_ref().map(|h| h.1.clone()),
            "pruned_through": (source.floor > 0).then_some(source.floor),
            "tables_sha256": tables_digest(&digests),
        })
        .to_string();
        tx.execute(
            "INSERT INTO audit_meta (key, value) VALUES ('import_from_sqlite', \
             (($1::text::jsonb) || jsonb_build_object('by', current_user::text, \
             'at', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')))::text) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[&marker],
        )?;
        super::migrations::audit_ready(&mut tx, super::migrations::POSTGRES_SCHEMA_VERSION)?;
        // The leases against the clock, before the commit: a failure to read them fails the
        // copy, which commits nothing, and never an import that is done (finding D3).
        let leases = lapse(source, started.elapsed(), options)?;
        options.step(ImportStep::Verified, pid)?;
        Ok(ImportReport {
            source: source.path().to_path_buf(),
            source_bytes: source.file_bytes,
            dry_run: options.dry_run,
            schema: target.schema.clone(),
            schema_version: super::POSTGRES_SCHEMA_VERSION,
            head: head.clone(),
            pruned_through: (source.floor > 0).then_some(source.floor),
            verify: copy_report,
            tables: digests,
            bytes_copied: bytes,
            dpop_max_iat: source.dpop_max_iat.clone(),
            copy_millis: 0,
            leases,
            not_copied: NOT_COPIED.to_vec(),
            chains: chain_reports,
            tenancy: source.tenancy.as_ref().map(|t| t.as_str().to_owned()),
            markers,
            import_markers: source
                .import_markers
                .iter()
                .filter_map(|(key, text)| {
                    let tenant = key.strip_prefix(crate::tenant_import::IMPORT_MARKER_PREFIX)?;
                    let digest = attenuo_core::digest::sha256_bytes(text.as_bytes());
                    Some((tenant.to_owned(), digest))
                })
                .collect(),
        })
    })();
    let commit = out.is_ok() && !options.dry_run;
    #[cfg(any(test, feature = "testing"))]
    let fault = options.commit_fault.take().filter(|_| commit);
    #[cfg(not(any(test, feature = "testing")))]
    let fault = None;
    #[cfg(any(test, feature = "testing"))]
    if commit && options.commit_held {
        // Neither committed nor rolled back: the server keeps the transaction open until
        // the connection goes, when the import returns.
        tx.open = false;
        return Err(ImportError::NotConfirmed {
            committed: None,
            detail: "the commit did not answer in time (test hook)".into(),
        });
    }
    let ended = if commit {
        end_copy(&mut tx, fault)
    } else {
        end(&mut tx, false).map_err(ImportError::from)
    };
    let report = out?;
    ended?;
    Ok((report, started.elapsed()))
}

/// The copy's `COMMIT`. An error the server sent of a class that rolls back proves the copy
/// absent ([`ImportError::Failed`]); anything else (the answer lost, a deadline, the
/// not-replicated warning) leaves it open ([`ImportError::NotConfirmed`], settled by the
/// caller from the marker). `fault` is the tests' (always `None` in a release build).
fn end_copy(tx: &mut Tx<'_>, fault: Option<CommitFaultHook>) -> Result<(), ImportError> {
    let doubt = |e: AuditError| ImportError::NotConfirmed {
        committed: None,
        detail: e.to_string(),
    };
    #[cfg(any(test, feature = "testing"))]
    {
        let lost = |what: &str| {
            super::pool::db_error(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                format!("the connection was lost {what} (test hook)"),
            ))
        };
        match fault {
            Some(super::CommitFault::LostBeforeCommit) => {
                tx.conn.poison();
                tx.open = false;
                return Err(doubt(lost("before its commit")));
            }
            Some(super::CommitFault::ErrorAfterCommit) => {
                end(tx, true)?;
                tx.conn.poison();
                return Err(doubt(lost("after its commit")));
            }
            Some(super::CommitFault::NotReplicated) => {
                // Raised just before the `COMMIT` and counted with it.
                let before = tx.conn.warnings();
                tx.batch(
                    "DO $w$ BEGIN RAISE WARNING 'attenuo test: committed locally, but might \
                     not have been replicated'; END $w$",
                )?;
                return end_counted(tx, before).map_err(doubt);
            }
            Some(super::CommitFault::ServerRefused) | None => {}
        }
    }
    #[cfg(not(any(test, feature = "testing")))]
    let _: Option<CommitFaultHook> = fault;
    end(tx, true).map_err(|e| {
        if server_rolled_back(&e) {
            ImportError::Failed(e)
        } else {
            doubt(e)
        }
    })
}

/// The tests' commit fault, or nothing in a release build.
#[cfg(any(test, feature = "testing"))]
type CommitFaultHook = super::CommitFault;
#[cfg(not(any(test, feature = "testing")))]
type CommitFaultHook = std::convert::Infallible;

/// Whether `e` is an error the server sent that rolled the transaction back.
fn server_rolled_back(e: &AuditError) -> bool {
    match e {
        AuditError::Database(db) => db
            .downcast_ref::<super::ServerError>()
            .is_some_and(|s| s.severity() == "ERROR" && super::log::rolled_back(s.code())),
        _ => false,
    }
}

/// The one place that turns a trigger off (module docs): `audit_anchors_insert`, for `f`
/// only, inside the copy's transaction.
fn with_anchor_trigger_off(
    tx: &mut Tx<'_>,
    budget: Duration,
    f: impl FnOnce(&mut Tx<'_>) -> Result<(), ImportError>,
) -> Result<(), ImportError> {
    with_trigger_off(tx, budget, AnchorTrigger::Default, f)
}

/// The anchor insert triggers the copy turns off, each only around the insert of its anchors.
#[derive(Clone, Copy)]
enum AnchorTrigger {
    /// `audit_anchors_insert`, for the anchors of the default chain.
    Default,
    /// `tenant_audit_anchors_insert`, for the anchors of the chains of the tenants.
    Tenant,
}

impl AnchorTrigger {
    /// The statements that turn it off and on, and the query that says it is on: each
    /// written out whole, so no table or trigger name is built at run time.
    fn statements(self) -> [&'static str; 3] {
        match self {
            Self::Default => [
                "ALTER TABLE audit_anchors DISABLE TRIGGER audit_anchors_insert",
                "ALTER TABLE audit_anchors ENABLE TRIGGER audit_anchors_insert",
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t \
                 WHERE t.tgrelid = to_regclass('audit_anchors') \
                 AND t.tgname = 'audit_anchors_insert' AND t.tgenabled IN ('O', 'A'))",
            ],
            Self::Tenant => [
                "ALTER TABLE tenant_audit_anchors DISABLE TRIGGER tenant_audit_anchors_insert",
                "ALTER TABLE tenant_audit_anchors ENABLE TRIGGER tenant_audit_anchors_insert",
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t \
                 WHERE t.tgrelid = to_regclass('tenant_audit_anchors') \
                 AND t.tgname = 'tenant_audit_anchors_insert' AND t.tgenabled IN ('O', 'A'))",
            ],
        }
    }
}

/// Turn the anchor insert trigger `trigger` off for `f` only, inside the copy's transaction.
/// The trigger is turned on again right after `f`, and checked on; when `f` or that fails, the
/// error ends the copy and its rollback undoes the `DISABLE` with everything else.
fn with_trigger_off(
    tx: &mut Tx<'_>,
    budget: Duration,
    trigger: AnchorTrigger,
    f: impl FnOnce(&mut Tx<'_>) -> Result<(), ImportError>,
) -> Result<(), ImportError> {
    let [off, on_again, is_on] = trigger.statements();
    tx.deadline = Deadline::after(budget);
    tx.batch(off)?;
    f(tx)?;
    tx.deadline = Deadline::after(budget);
    tx.batch(on_again)?;
    let on: bool = get(&tx.query_one(is_on, &[])?, 0)?;
    if !on {
        return Err(AuditError::Storage(
            "the anchor insert trigger is not on again after the anchors' insert".into(),
        )
        .into());
    }
    Ok(())
}

fn insert_checkpoints(
    tx: &mut Tx<'_>,
    checkpoints: &[&Checkpoint],
    budget: Duration,
) -> Result<(), ImportError> {
    for chunk in checkpoints.chunks(DEFAULT_BATCH_ROWS) {
        let seqs: Vec<i64> = chunk
            .iter()
            .map(|c| i64::try_from(c.seq).unwrap_or(i64::MAX))
            .collect();
        let col = |f: fn(&Checkpoint) -> &String| -> Vec<String> {
            chunk.iter().map(|c| f(c).clone()).collect()
        };
        let (hashes, ats, kids, sigs) = (
            col(|c| &c.head_hash),
            col(|c| &c.at),
            col(|c| &c.kid),
            col(|c| &c.signature),
        );
        tx.deadline = Deadline::after(budget);
        tx.execute(CHECKPOINT_INSERT, &[&seqs, &hashes, &ats, &kids, &sigs])?;
    }
    Ok(())
}

/// Copy every row of `spec` from the source, in batches; its digest.
fn copy_table(
    source: &Source,
    spec: &'static TableSpec,
    tx: &mut Tx<'_>,
    max_rows: usize,
    bytes: &mut u64,
    budget: Duration,
    head_seq: u64,
) -> Result<TableDigest, ImportError> {
    let insert = insert_sql(spec);
    let mut digest = Digester::new(spec.name);
    let mut batch = Batch::new(spec);
    // A table with a `tenant` column has row-level security (schema 13): a row is written
    // only under its own tenant's setting, so a batch holds one tenant's rows, and the
    // setting changes (transaction-local) between batches. No policy lets the import write
    // a row for any tenant at once. The source refused a tenant that is not a tenant name
    // when it was opened; the name is passed as a parameter, not in the SQL.
    let tenant_at = spec.columns.iter().position(|(c, _)| *c == "tenant");
    let mut batch_tenant: Option<String> = None;
    let mut flush = |tx: &mut Tx<'_>, batch: &mut Batch| -> Result<(), ImportError> {
        if batch.rows == 0 {
            return Ok(());
        }
        tx.deadline = Deadline::after(budget);
        tx.execute(insert, &batch.params()).map_err(|e| {
            ImportError::from(AuditError::Storage(format!("table {}: {e}", spec.name)))
        })?;
        *bytes += batch.bytes as u64;
        *batch = Batch::new(spec);
        Ok(())
    };
    source.rows(spec, |values| {
        row_check(spec, &values, head_seq)?;
        if let Some(i) = tenant_at {
            let Value::Text(t) = &values[i] else {
                return Err(refuse(
                    "bad_value",
                    format!("{}: a row has no tenant", spec.name),
                ));
            };
            if batch_tenant.as_deref() != Some(t.as_str()) {
                flush(tx, &mut batch)?;
                tx.query("SELECT set_config('attenuo.tenant', $1, true)", &[t])?;
                batch_tenant = Some(t.clone());
            }
        }
        digest.row(&values);
        batch.push(values);
        if batch.full(max_rows) {
            flush(tx, &mut batch)?;
        }
        Ok(())
    })?;
    flush(tx, &mut batch)?;
    if batch_tenant.is_some() {
        tx.query("SELECT set_config('attenuo.tenant', '', true)", &[])?;
    }
    Ok(digest.finish())
}

/// The leases of the source against the clock now, `window` being how long the copy took
/// (up to its commit).
#[allow(unused_variables)]
fn lapse(
    source: &Source,
    window: Duration,
    options: &ImportOptions,
) -> Result<LeaseLapse, ImportError> {
    #[cfg(any(test, feature = "testing"))]
    if options.fail_lease_read {
        return Err(ImportError::Failed(AuditError::Storage(
            "the leases could not be read (test hook)".into(),
        )));
    }
    let leases = TABLES
        .iter()
        .find(|t| t.name == "leases")
        .expect("TABLES has the leases");
    let now = OffsetDateTime::now_utc();
    let soon = now + window;
    let mut out = LeaseLapse::default();
    source.rows(leases, |v| {
        if !matches!(v[3], Value::Null) {
            out.revoked += 1;
            return Ok(());
        }
        let expires = match &v[2] {
            Value::Text(t) => {
                OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
            }
            _ => None,
        };
        // A time that does not parse counts as run out: the server refuses such a lease.
        match expires {
            Some(at) if at > now => {
                out.active += 1;
                if at <= soon {
                    out.expire_within_estimate += 1;
                }
            }
            _ => out.expired += 1,
        }
        Ok(())
    })?;
    Ok(out)
}

/// A digest of the table digests, for the marker.
fn tables_digest(digests: &[TableDigest]) -> String {
    let mut d = Digester::new("tables");
    for t in digests {
        d.row(&[
            Value::Text(t.table.clone()),
            Value::Int(i64::try_from(t.rows).unwrap_or(i64::MAX)),
            Value::Text(t.sha256.clone()),
        ]);
    }
    d.finish().sha256
}

/// The digest of `spec`'s rows as Postgres holds them, read through a cursor in the spec's
/// order.
fn pg_digest(
    tx: &mut Tx<'_>,
    spec: &'static TableSpec,
    budget: Duration,
) -> Result<TableDigest, AuditError> {
    let Some((declare, fetch)) = reader_sql(spec) else {
        return Err(AuditError::Storage(format!(
            "the import reads {} back only through trust.rs",
            spec.name
        )));
    };
    let mut digest = Digester::new(spec.name);
    tx.deadline = Deadline::after(budget);
    tx.batch(declare)?;
    loop {
        tx.deadline = Deadline::after(budget);
        let rows = tx.query(fetch, &[])?;
        for r in &rows {
            digest.row(&values_of(r, spec)?);
        }
        if rows.len() < usize::try_from(FETCH_ROWS).unwrap_or(usize::MAX) {
            break;
        }
    }
    tx.batch(&format!("CLOSE import_digest_{}", spec.name))?;
    Ok(digest.finish())
}

/// The audit entries of the copy with `seq > after`, read back a page at a time on the
/// copy's transaction.
fn pg_entries<'a, 'c>(
    tx: &'a std::cell::RefCell<&'a mut Tx<'c>>,
    after: u64,
    budget: Duration,
) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + use<'a, 'c> {
    pg_entries_in(tx, None, after, budget)
}

/// The entries of a chain of the copy with `seq > after`: the default chain's (`tenant`
/// `None`), or the chain of `tenant`.
pub(crate) fn pg_entries_in<'a, 'c>(
    tx: &'a std::cell::RefCell<&'a mut Tx<'c>>,
    tenant: Option<&'a str>,
    after: u64,
    budget: Duration,
) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + use<'a, 'c> {
    let mut next = i64::try_from(after).unwrap_or(i64::MAX).saturating_add(1);
    let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
        std::collections::VecDeque::new();
    let mut done = false;
    std::iter::from_fn(move || loop {
        if let Some(item) = page.pop_front() {
            return Some(item);
        }
        if done {
            return None;
        }
        let read = (|| -> Result<Vec<Result<AuditEntry, AuditError>>, AuditError> {
            let mut tx = tx.borrow_mut();
            tx.deadline = Deadline::after(budget);
            let rows = match tenant {
                None => tx.query(
                    "SELECT seq, prev_hash, entry_hash, decision, reason, originating_subject, \
                     agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, \
                     session_id, policy_ids, record_json, kind, chain_id FROM audit \
                     WHERE seq >= $1 ORDER BY seq LIMIT $2",
                    &[&next, &FETCH_ROWS],
                )?,
                Some(t) => tx.query(
                    "SELECT seq, prev_hash, entry_hash, decision, reason, originating_subject, \
                     agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, \
                     session_id, policy_ids, record_json, kind, chain_id FROM tenant_audit \
                     WHERE tenant = $3 AND seq >= $1 ORDER BY seq LIMIT $2",
                    &[&next, &FETCH_ROWS, &t],
                )?,
            };
            if rows.len() < usize::try_from(FETCH_ROWS).unwrap_or(usize::MAX) {
                done = true;
            }
            let mut out = Vec::with_capacity(rows.len());
            for r in &rows {
                let seq: i64 = get(r, 0)?;
                next = seq.saturating_add(1);
                out.push(entry_from_columns(EntryColumns {
                    seq,
                    prev_hash: get(r, 1)?,
                    entry_hash: get(r, 2)?,
                    decision: get(r, 3)?,
                    reason: get(r, 4)?,
                    originating_subject: get(r, 5)?,
                    agents: get(r, 6)?,
                    chain_depth: get(r, 7)?,
                    chain_digest: get(r, 8)?,
                    leases: get(r, 9)?,
                    server: get(r, 10)?,
                    tool: get(r, 11)?,
                    arguments_digest: get(r, 12)?,
                    session_id: get(r, 13)?,
                    policy_ids: get(r, 14)?,
                    record_json: get(r, 15)?,
                    kind: get(r, 16)?,
                    chain_id: get(r, 17)?,
                }));
            }
            Ok(out)
        })();
        match read {
            Ok(rows) => page.extend(rows),
            Err(e) => {
                done = true;
                return Some(Err(e));
            }
        }
    })
}

/// The target's `min_reader_version` after the copy: the higher of the source's and the one
/// the target's migration wrote, so the copy never lowers the gate of either.
fn copied_reader_version(source: u32, target_before: u32) -> u32 {
    source.max(target_before)
}

/// The check after the copy: the target's `min_reader_version` is not the one the copy set.
fn reader_version_differs(found: u32, expected: u32) -> bool {
    found != expected
}

/// Step 5: the copy read back from Postgres must give the source's digests, head and signed
/// verify, and every trigger must be on.
#[allow(clippy::too_many_arguments)]
fn check_copy(
    tx: &mut Tx<'_>,
    digests: &[TableDigest],
    head: &Option<(u64, String)>,
    source: &Source,
    source_report: &SignedVerifyReport,
    keys: &CheckpointKeys,
    budget: Duration,
    reader: u32,
) -> Result<SignedVerifyReport, ImportError> {
    let differ = |what: String| {
        refuse(
            "copy_differs",
            format!("the copy read back from Postgres differs from the source: {what}"),
        )
    };
    for spec in TABLES.iter().chain([&AUDIT]) {
        let pg = pg_digest(tx, spec, budget)?;
        let src = digests
            .iter()
            .find(|d| d.table == spec.name)
            .expect("every table was digested");
        if &pg != src {
            return Err(differ(format!(
                "table {}: {} rows, digest {} (the source: {} rows, digest {})",
                spec.name, pg.rows, pg.sha256, src.rows, src.sha256
            )));
        }
    }
    tx.deadline = Deadline::after(budget);
    let (checkpoints, anchors) = super::trust::rows_for_verify(tx)?;
    let checkpoints: Vec<Checkpoint> = checkpoints.into_iter().map(|c| c.for_verify()).collect();
    let anchors: Vec<StoredAnchor> = anchors.into_iter().map(|a| a.for_verify()).collect();
    for (name, rows) in [
        (
            CHECKPOINTS.name,
            checkpoints
                .iter()
                .map(checkpoint_values)
                .collect::<Vec<_>>(),
        ),
        (
            ANCHORS.name,
            anchors.iter().map(anchor_values).collect::<Vec<_>>(),
        ),
    ] {
        let mut d = Digester::new(name);
        for r in &rows {
            d.row(r);
        }
        let pg = d.finish();
        let src = digests
            .iter()
            .find(|d| d.table == name)
            .expect("every table was digested");
        if &pg != src {
            return Err(differ(format!(
                "table {name}: {} rows, digest {} (the source: {} rows, digest {})",
                pg.rows, pg.sha256, src.rows, src.sha256
            )));
        }
    }
    let stored = tx.query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?;
    let (seq, hash): (i64, String) = (get(&stored, 0)?, get(&stored, 1)?);
    let want = head.clone().unwrap_or_else(|| {
        (
            source.floor,
            source
                .floor_hash
                .clone()
                .unwrap_or_else(|| GENESIS_HASH.to_owned()),
        )
    });
    if u64::try_from(seq).ok() != Some(want.0) || hash != want.1 {
        return Err(differ(format!(
            "the audit head is seq {seq}, hash {hash}; the source's newest entry is seq {}, \
             hash {}",
            want.0, want.1
        )));
    }
    let meta: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'dpop_max_iat'",
            &[],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    if meta != source.dpop_max_iat {
        return Err(differ("the DPoP liveness marker".into()));
    }
    if reader_version_differs(super::log::min_reader_version_in(tx)?, reader) {
        return Err(differ("the record format gate (min_reader_version)".into()));
    }
    let cell = std::cell::RefCell::new(tx);
    let report = if anchors.is_empty() {
        verify_with_checkpoints(
            pg_entries(&cell, 0, budget),
            &checkpoints,
            keys,
            crate::checkpoint::Start::Genesis,
        )?
    } else {
        crate::chain_engine::verify_pruned(
            |after| pg_entries(&cell, after.unwrap_or(0), budget),
            &checkpoints,
            &anchors,
            keys,
        )?
    };
    let same = report.ok
        && report.entries == source_report.entries
        && report.last_signed_seq == source_report.last_signed_seq
        && report.unsigned_tail == source_report.unsigned_tail
        && report.pruned_through == source_report.pruned_through
        && report.checkpoints == source_report.checkpoints
        && report.anchors == source_report.anchors;
    if !same {
        return Err(differ(format!(
            "its signed verify: ok {}, {} entries, checkpoint count {}, anchor count {}, newest \
             signed seq {:?} (the source: {} entries, checkpoint count {}, anchor count {}, \
             newest signed seq {:?})",
            report.ok,
            report.entries,
            report.checkpoints,
            report.anchors,
            report.last_signed_seq,
            source_report.entries,
            source_report.checkpoints,
            source_report.anchors,
            source_report.last_signed_seq
        )));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{copied_reader_version, holds_nul_escape, reader_version_differs};

    /// No reader of the checkpoints or anchors of the tenants' chains is made at run time:
    /// only `trust.rs` reads them, which its scan of the source's text checks. Every other
    /// table the import copies has its digest read.
    #[test]
    fn the_tenant_checkpoints_and_anchors_have_no_digest_reader() {
        use super::{reader_sql, TENANT_ANCHORS, TENANT_CHECKPOINTS};
        assert!(reader_sql(&TENANT_CHECKPOINTS).is_none());
        assert!(reader_sql(&TENANT_ANCHORS).is_none());
        for spec in super::TABLES.iter().chain([
            &super::AUDIT,
            &super::TENANT_AUDIT,
            &super::TENANT_EXPORT_CURSORS,
        ]) {
            assert!(reader_sql(spec).is_some(), "{}", spec.name);
        }
    }

    /// The copy keeps the higher of the source's and the target's `min_reader_version`, and
    /// the check after it refuses a target at any other value, above or below.
    #[test]
    fn the_copied_reader_version_is_the_higher_and_checked_exactly() {
        let reader = crate::READER_VERSION;
        let next = crate::TENANCY_READER_VERSION;
        assert_eq!(copied_reader_version(reader, reader), reader);
        assert_eq!(copied_reader_version(next, reader), next);
        assert_eq!(copied_reader_version(reader, next), next);
        assert!(!reader_version_differs(next, next));
        assert!(reader_version_differs(next + 1, next));
        assert!(reader_version_differs(reader, next));
    }

    /// A sealed record is of format 3, so a source below it that holds one is refused before a
    /// row is copied, though the envelope does not read as a record.
    #[test]
    fn a_sealed_row_is_past_the_first_formats() {
        use super::{Value, AUDIT};
        let sealed = r#"{"sealed":"attenuo-sealed-record-v1"}"#;
        let row: Vec<Value> = AUDIT
            .columns
            .iter()
            .map(|(name, _)| match *name {
                "seq" => Value::Int(7),
                "record_json" => Value::Text(sealed.into()),
                _ => Value::Null,
            })
            .collect();
        for min in [1, 2] {
            let err = super::format_check(&row, min).unwrap_err().to_string();
            assert!(err.contains("a record of format 3"), "{err}");
        }
        super::format_check(&row, 3).unwrap();
    }

    /// The import refuses a record holding the escape of U+0000 exactly when the store's own
    /// append would (`log::storable`): every text of up to 8 characters over `\`, `u`, `0`
    /// and `a`, so escaped backslashes, short escapes and longer runs are all there.
    #[test]
    fn the_import_and_the_store_agree_on_the_nul_escape() {
        let alphabet = *b"\\u0a";
        let mut checked = 0usize;
        for len in 0..=8u32 {
            for n in 0..4usize.pow(len) {
                let mut k = n;
                let text: String = (0..len)
                    .map(|_| {
                        let c = alphabet[k % 4];
                        k /= 4;
                        char::from(c)
                    })
                    .collect();
                assert_eq!(
                    holds_nul_escape(&text),
                    super::super::log::storable(&text).is_err(),
                    "{text:?}"
                );
                checked += 1;
            }
        }
        assert!(checked > 80_000);
        assert!(holds_nul_escape(r#"{"a":"\u0000"}"#));
        assert!(!holds_nul_escape(r#"{"a":"\\u0000"}"#));
        assert!(holds_nul_escape(r#"{"a":"\\\u0000"}"#));
    }
}

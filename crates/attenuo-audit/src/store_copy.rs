//! What the two offline imports share, `attenuo store import` (SQLite to Postgres,
//! `postgres/import.rs`) and `attenuo tenant import` ([`crate::tenant_import`], into either
//! store): the tables with their columns and types, the checks of a row beyond its types, the
//! refusals, and the digest of a table's rows ([`digest`]). In every build: an import from
//! one SQLite file into another needs no Postgres.

// `store import`, which uses the rest of it, is in a build with Postgres only.
#![cfg_attr(not(feature = "postgres"), allow(dead_code, unreachable_pub))]

pub(crate) mod digest;

use time::OffsetDateTime;

use crate::delegated_keys::DelegatedKeyRow;
use crate::error::AuditError;
use crate::key_history::StoredRow;
use digest::Value;

/// The `audit_meta` key of the import's marker.
pub const IMPORT_MARKER_KEY: &str = "import_from_sqlite";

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

    pub(crate) fn pg(self) -> &'static str {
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
    pub(crate) overriding: bool,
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
            ("left_out", Bool),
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
            ("index_incomplete", Bool),
            ("args_left_out", Int),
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
        name: "key_history",
        columns: &[
            ("tenant", Text),
            ("n", Int),
            ("event", Text),
            ("kid", Text),
            ("public_key", Blob),
            ("source", Text),
            ("at", Int),
            ("longest", OptInt),
            ("first_known", Bool),
            ("epoch", OptInt),
        ],
        sqlite_order: "tenant, n",
        pg_order: "tenant COLLATE \"C\", n",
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
            ("cancel_counter", Int),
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
        name: "console_used_sign_ins",
        columns: &[("state_sha256", Blob), ("keep_until", Int)],
        sqlite_order: "state_sha256",
        pg_order: "state_sha256",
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
    USER_CONNECTIONS,
];

/// The connections of users, sealed only ([`crate::user_connections`]). A tenant's rows go one
/// after another, in the order of its sign-ins. A build that does not read sealed records refuses
/// a source that holds one (`encryption`).
pub(crate) const USER_CONNECTIONS: TableSpec = TableSpec {
    name: "user_connections",
    columns: &[
        ("id", Text),
        ("tenant", Text),
        ("provider", Text),
        ("user_tag", Text),
        ("user_info", Text),
        ("credential", OptText),
        ("state", Text),
        ("version", Int),
        ("created_at", Text),
        ("updated_at", Text),
        ("position", Int),
    ],
    sqlite_order: "tenant, position",
    pg_order: "tenant COLLATE \"C\", position",
    overriding: true,
};

/// The Postgres tables the import knows that have no SQLite counterpart: those the
/// migration made and leaves as they are. A schema with any other table is refused.
pub(crate) const POSTGRES_ONLY: &[&str] = &[
    "encryption_replaced",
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
    "cluster_in_force_entries",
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
/// the console's sessions (schema 12). A session is a few hours of an
/// operator's sign-in, not history: after an import the operators sign in again. Copying them
/// would also carry sessions from a file that may have been copied or kept elsewhere into the
/// new store. The target must hold none, as every other table.
pub(crate) const NOT_COPIED_TABLES: &[&str] = &["console_sessions"];

/// The tables of customer-held encryption keys that both stores have (schema 21). The target
/// must hold no row of them, as of every other table. A build that does not read sealed
/// records refuses a source that holds one (`encryption`); one that does copies them by
/// [`ENCRYPTION_SPECS`], after the check of `postgres/import/keys.rs`.
pub(crate) const ENCRYPTION_TABLES: &[&str] =
    &["encryption_keys", "encryption_state", "encryption_forget"];

/// The columns of [`ENCRYPTION_TABLES`], in that order. Copied as stored: a wrapped key is
/// never wrapped again on the way, and a time stays the text it is.
pub(crate) const ENCRYPTION_SPECS: &[TableSpec] = &[
    TableSpec {
        name: "encryption_keys",
        columns: &[
            ("tenant", Text),
            ("dek_id", Text),
            ("purpose", Text),
            ("kek_backend", Text),
            ("kek_ref", Text),
            ("kek_version", Int),
            ("wrapped", Blob),
            ("commitment", Text),
            ("state", Text),
            ("claimed_by", OptText),
            ("claimed_epoch", OptInt),
            ("created_at", Text),
            ("retired_at", OptText),
        ],
        sqlite_order: "tenant, dek_id",
        pg_order: "tenant COLLATE \"C\", dek_id COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "encryption_state",
        columns: &[("tenant", Text), ("values_sealed_at", OptText)],
        sqlite_order: "tenant",
        pg_order: "tenant COLLATE \"C\"",
        overriding: false,
    },
    TableSpec {
        name: "encryption_forget",
        columns: &[("tenant", Text), ("generation", Int)],
        sqlite_order: "tenant",
        pg_order: "tenant COLLATE \"C\"",
        overriding: false,
    },
];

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

pub(crate) fn refuse(code: &'static str, detail: impl Into<String>) -> ImportError {
    ImportError::Refused {
        code,
        detail: detail.into(),
    }
}

/// Whether the record text holds the escape of U+0000, which Postgres's `json` functions (the
/// chain trigger's) cannot turn into text: such a record is refused with its seq before the
/// copy starts.
pub(crate) fn holds_nul_escape(record_json: &str) -> bool {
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
        "approvals" => &[("args_left_out", 0, "args_left_out >= 0")],
        "console_accounts" => &[("last_change", 0, "last_change >= 0")],
        "console_scim_state" => &[
            ("id", 1, "id = 1"),
            ("change_counter", 0, "change_counter >= 0"),
            ("unknown_change", 0, "unknown_change >= 0"),
            ("cancel_counter", 0, "cancel_counter >= 0"),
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
    let of_32_bytes = match spec.name {
        "audit_export_cursors" => Some(("blind_key", "length(blind_key) = 32")),
        "console_used_sign_ins" => Some(("state_sha256", "length(state_sha256) = 32")),
        _ => None,
    };
    if let Some((name, rule)) = of_32_bytes {
        if let Some(Value::Blob(b)) = column(name).map(|i| &values[i]) {
            if b.len() != 32 {
                return Err(bad(key(), name, format!("{} bytes long", b.len()), rule));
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
        "key_history" => {
            if let Err(e) = key_history_check(values) {
                return Err(refuse(
                    "bad_value",
                    format!(
                        "key_history row {} of tenant {}: {e}; this store cannot be imported as \
                         it is",
                        int_at("n").unwrap_or_default(),
                        key()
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

/// Whether a row of `key_history`, its values in the order of its spec, is one a store may
/// hold: what every read of the copy would check ([`StoredRow::row`]).
fn key_history_check(values: &[Value]) -> Result<(), AuditError> {
    let wrong = || AuditError::Storage("a value of another type than its column's".into());
    let optional = |v: &Value| match v {
        Value::Null => Ok(None),
        Value::Int(v) => Ok(Some(*v)),
        _ => Err(wrong()),
    };
    let [Value::Text(_), Value::Int(n), Value::Text(event), Value::Text(kid), Value::Blob(public_key), Value::Text(source), Value::Int(at), longest, Value::Int(first_known), epoch] =
        values
    else {
        return Err(wrong());
    };
    StoredRow {
        n: *n,
        event: event.clone(),
        kid: kid.clone(),
        public_key: public_key.clone(),
        source: source.clone(),
        at: *at,
        longest: optional(longest)?,
        first_known: *first_known,
        epoch: optional(epoch)?,
    }
    .row()
    .map(drop)
}

/// Refuses a `key_history` with a gap in the numbers of a tenant, fed with its rows in the
/// order of its spec: no store would add them, and a read of one refuses the history.
#[derive(Debug, Default)]
pub(crate) struct HistoryOrder(Option<(String, i64)>);

impl HistoryOrder {
    pub(crate) fn row(&mut self, spec: &TableSpec, values: &[Value]) -> Result<(), ImportError> {
        let ("key_history", [Value::Text(tenant), Value::Int(n), ..]) = (spec.name, values) else {
            return Ok(());
        };
        let next = match &self.0 {
            Some((t, last)) if t == tenant => last + 1,
            _ => 1,
        };
        if *n != next {
            return Err(refuse(
                "bad_value",
                format!(
                    "key_history of tenant {tenant:?} has no row {next}; this store cannot be \
                     imported as it is"
                ),
            ));
        }
        self.0 = Some((tenant.clone(), *n));
        Ok(())
    }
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

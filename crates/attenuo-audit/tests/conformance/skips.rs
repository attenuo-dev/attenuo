//! The one list of what each backend does not run, and why.
//!
//! [`SKIPS`]: the cases a backend skips because it lacks a capability the case needs. A case
//! is skipped only when it is listed here for that backend (`run` in `main.rs` checks both
//! ways), so the list is always exact.
//!
//! [`NARROWED`]: the cases a backend runs in a narrower form than the plan names, and what it
//! leaves out.

use crate::factory::{Cap, Factory, Memory, Sqlite, SqliteMemory, POSTGRES_CAPS};
use crate::CASES;

/// A case a backend skips.
pub struct Skip {
    pub backend: &'static str,
    pub case: &'static str,
    pub reason: &'static str,
}

const NO_OUTBOX: &str = "MemoryLeaseStore implements no NoticeOutbox (the outbox is only the \
                         server's, on its SQLite file)";
const NO_SIGNED_LOG: &str = "MemoryAudit is an AuditSink only: it signs no checkpoints, keeps \
                             no slack, prunes nothing and exports nothing";
const NO_RAW_EDIT: &str = "MemoryAudit keeps its entries in the process, with no surface to \
                           edit them behind its back; verify_entries, which it verifies with, \
                           is pinned against forged entries in tests/audit.rs \
                           (memory_sink_detects_tamper_too)";
const NO_SECOND_HANDLE: &str = "the memory stores live in one value: there is no second \
                                handle on the same database";
const NO_PENDING_RECORDS: &str = "pending records exist only on Postgres (ADR-0037 section \
                                  5): SQLite writes the effect, then appends its record";

const NOT_ATOMIC: &str = "the lease store and the audit log write through separate connections \
                          (SQLite) or separate locks (memory): a unit applies each write and \
                          appends its records after it (TwoStep), so it is not all or nothing";

const NO_LEASE_TREE: &str = "MemoryLeaseStore implements no LeaseTree (the console's tree \
                             reads are the server's, on its SQLite store)";
const NO_NODE_MARKER: &str = "MemoryLeaseStore implements no NodeMarker (the DPoP restart \
                              fence reads a marker only a database outlives the process with)";
const NO_SECOND_HANDLE_IN_MEMORY: &str = "an in-memory SQLite database belongs to its one \
                                          connection: no second handle reaches it";

/// Every case a backend skips, with the reason.
pub const SKIPS: &[Skip] = &[
    Skip {
        backend: "memory",
        case: "leases_a_second_handle_sees_registrations_and_revocations",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "write_once_across_handles",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "leases_issued_lease_is_seen_whole_from_a_second_handle",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "two_handles_one_after_the_other",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "outbox_insert_once_per_event_id",
        reason: NO_OUTBOX,
    },
    Skip {
        backend: "memory",
        case: "outbox_open_rows_in_order",
        reason: NO_OUTBOX,
    },
    Skip {
        backend: "memory",
        case: "outbox_settle_once",
        reason: NO_OUTBOX,
    },
    Skip {
        backend: "memory",
        case: "outbox_prune_by_age_per_namespace",
        reason: NO_OUTBOX,
    },
    Skip {
        backend: "memory",
        case: "audit_verify_detects_edited_deleted_and_reordered_rows",
        reason: NO_RAW_EDIT,
    },
    Skip {
        backend: "memory",
        case: "audit_checkpoints_at_boundaries",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_signer_down_at_a_boundary",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_slack_only_for_eligible_records",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_prune_and_anchors",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_reads_clamp_to_the_anchor",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_never_passes_the_head",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_filtered_and_indexed_reads",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_issuance_records",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_checkpoints_keys_and_rotation",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_retained_verify_and_anchor_shipping",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_cursor_register",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_cursor_commit_moves_forward_only",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_cursor_prune_hold_and_drops",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_cursor_an_inactive_sink_finds_its_gap",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_export_cursor_a_second_handle_sees_it",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "checkpoint_conflict_same_seq_returns_the_stored_row",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "checkpoint_conflict_across_handles_is_one_row",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "checkpoint_second_handle_trusts_given_keys",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "checkpoint_signer_swap_and_trust_plan_in_steps",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "boundary_batch_only_slack_records_get_through",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "leases_tree_rows_parents_and_subtrees",
        reason: NO_LEASE_TREE,
    },
    Skip {
        backend: "memory",
        case: "node_marker_never_goes_back",
        reason: NO_NODE_MARKER,
    },
    Skip {
        backend: "memory",
        case: "node_marker_a_second_handle_sees_it",
        reason: NO_NODE_MARKER,
    },
    Skip {
        backend: "memory",
        case: "pending_records_drained_and_refused_at_the_bound",
        reason: NO_PENDING_RECORDS,
    },
    Skip {
        backend: "sqlite",
        case: "pending_records_drained_and_refused_at_the_bound",
        reason: NO_PENDING_RECORDS,
    },
    Skip {
        backend: "sqlite-memory",
        case: "leases_a_second_handle_sees_registrations_and_revocations",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "write_once_across_handles",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "leases_issued_lease_is_seen_whole_from_a_second_handle",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "two_handles_one_after_the_other",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "audit_export_cursor_a_second_handle_sees_it",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "checkpoint_conflict_across_handles_is_one_row",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "checkpoint_second_handle_trusts_given_keys",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "checkpoint_signer_swap_and_trust_plan_in_steps",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "node_marker_a_second_handle_sees_it",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "pending_records_drained_and_refused_at_the_bound",
        reason: NO_PENDING_RECORDS,
    },
    Skip {
        backend: "memory",
        case: "recorded_changes_all_or_nothing",
        reason: NOT_ATOMIC,
    },
    Skip {
        backend: "memory",
        case: "recorded_changes_nothing_at_the_bound",
        reason: NOT_ATOMIC,
    },
    Skip {
        backend: "sqlite",
        case: "recorded_changes_all_or_nothing",
        reason: NOT_ATOMIC,
    },
    Skip {
        backend: "sqlite",
        case: "recorded_changes_nothing_at_the_bound",
        reason: NOT_ATOMIC,
    },
    Skip {
        backend: "sqlite-memory",
        case: "recorded_changes_all_or_nothing",
        reason: NOT_ATOMIC,
    },
    Skip {
        backend: "sqlite-memory",
        case: "recorded_changes_nothing_at_the_bound",
        reason: NOT_ATOMIC,
    },
];

/// A case a backend runs in a narrower form.
pub struct Narrowed {
    pub backend: &'static str,
    pub cases: &'static str,
    pub how: &'static str,
}

/// Every case a backend runs in a narrower form, and what it leaves out.
pub const NARROWED: &[Narrowed] = &[
    Narrowed {
        backend: "memory",
        cases: "two_handles_* (but two_handles_one_after_the_other), \
                register_race_concurrent_ends_revoked_or_refused, \
                audit_gap_free_under_concurrent_appends",
        how: "with no second handle, both threads share the one store, so these check the \
              store's own locking, not two handles on one database",
    },
    Narrowed {
        backend: "sqlite-memory",
        cases: "two_handles_* (but two_handles_one_after_the_other), \
                register_race_concurrent_ends_revoked_or_refused, \
                audit_gap_free_under_concurrent_appends",
        how: "with no second handle, both threads share the one connection, so these check \
              the store's own locking, not two handles on one database",
    },
];

/// Why `backend` skips `case`, if it does.
pub fn reason(backend: &str, case: &str) -> Option<&'static str> {
    SKIPS
        .iter()
        .find(|s| s.backend == backend && s.case == case)
        .map(|s| s.reason)
}

/// How many cases each backend skips. A change to the skip list changes these numbers, so it
/// shows in review, not only in the output of a run with `--nocapture`.
#[test]
fn skip_counts_per_backend() {
    let count = |b: &str| SKIPS.iter().filter(|s| s.backend == b).count();
    let counts = [
        ("memory", count("memory")),
        ("sqlite", count("sqlite")),
        ("sqlite-memory", count("sqlite-memory")),
        ("postgres", count("postgres")),
    ];
    assert_eq!(
        counts,
        [
            ("memory", 35),
            ("sqlite", 3),
            ("sqlite-memory", 12),
            ("postgres", 0)
        ],
        "cases run: {} per backend",
        CASES.len()
    );
    assert_eq!(SKIPS.len(), 50);
}

/// The list is exact for every backend, Postgres included in every build (by its
/// capabilities, [`POSTGRES_CAPS`]): a case is listed for a backend exactly when the backend
/// lacks a capability the case needs, and every entry names a case of the suite.
#[test]
fn the_skip_list_is_exact() {
    let of = |f: &dyn Factory| (f.name(), f.caps());
    let backends: [(&str, &[Cap]); 4] = [
        of(&Memory),
        of(&Sqlite),
        of(&SqliteMemory),
        ("postgres", POSTGRES_CAPS),
    ];
    for (name, caps) in backends {
        for case in CASES {
            let lacks = case.needs.iter().any(|c| !caps.contains(c));
            assert_eq!(
                lacks,
                reason(name, case.name).is_some(),
                "{} on {}: needs {:?}",
                case.name,
                name,
                case.needs
            );
        }
    }
    for s in SKIPS {
        assert!(
            CASES.iter().any(|c| c.name == s.case),
            "skips.rs names {}, which is no case",
            s.case
        );
        assert!(
            backends.iter().any(|(name, _)| *name == s.backend),
            "skips.rs names the backend {}, which is not tested here",
            s.backend
        );
    }
    // Every capability is used by some case, so a backend that lacks it is tested for it.
    for cap in Cap::ALL {
        assert!(
            CASES.iter().any(|c| c.needs.contains(&cap)),
            "no case needs {cap:?}"
        );
    }
    for n in NARROWED {
        assert!(
            backends.iter().any(|(name, _)| *name == n.backend),
            "skips.rs narrows the backend {}, which is not tested here",
            n.backend
        );
        assert!(!n.cases.is_empty() && !n.how.is_empty());
    }
}

//! The one list of what each backend does not run, and why.
//!
//! [`SKIPS`]: the cases a backend skips because it lacks a capability the case needs. A case
//! is skipped only when it is listed here for that backend (`run` in `main.rs` checks both
//! ways), so the list is always exact.
//!
//! [`NARROWED`]: the cases a backend runs in a narrower form than the plan names, and what it
//! leaves out.

use crate::factory::{Cap, Factory, Memory, Sqlite};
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
const NO_PENDING_RECORDS: &str = "pending records exist only on Postgres (ADR-0037 section 5), \
                                  from PR 6; no backend has them yet";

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
        case: "checkpoint_conflict_same_seq_returns_the_stored_row",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "boundary_batch_only_slack_records_get_through",
        reason: NO_SIGNED_LOG,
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
];

/// A case a backend runs in a narrower form.
pub struct Narrowed {
    pub backend: &'static str,
    pub cases: &'static str,
    pub how: &'static str,
}

/// Every case a backend runs in a narrower form, and what it leaves out.
pub const NARROWED: &[Narrowed] = &[Narrowed {
    backend: "memory",
    cases: "two_handles_* (but two_handles_one_after_the_other), \
            register_race_concurrent_never_leaves_an_active_chain, \
            audit_gap_free_under_concurrent_appends",
    how: "with no second handle, both threads share the one store, so these check the \
          store's own locking, not two handles on one database",
}];

/// Why `backend` skips `case`, if it does.
pub fn reason(backend: &str, case: &str) -> Option<&'static str> {
    SKIPS
        .iter()
        .find(|s| s.backend == backend && s.case == case)
        .map(|s| s.reason)
}

/// The list is exact for every backend here: a case is listed for a backend exactly when the
/// backend lacks a capability the case needs, and every entry names a case of the suite.
#[test]
fn the_skip_list_is_exact() {
    let backends: [&dyn Factory; 2] = [&Memory, &Sqlite];
    for f in backends {
        for case in CASES {
            let lacks = case.needs.iter().any(|c| !f.has(*c));
            assert_eq!(
                lacks,
                reason(f.name(), case.name).is_some(),
                "{} on {}: needs {:?}",
                case.name,
                f.name(),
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
            backends.iter().any(|f| f.name() == s.backend),
            "skips.rs names the backend {}, which is not tested here",
            s.backend
        );
    }
    // Every capability is used by some case, so a backend that lacks it is tested for it.
    for cap in [
        Cap::SecondHandle,
        Cap::Outbox,
        Cap::SignedLog,
        Cap::RawEdit,
        Cap::PendingRecords,
    ] {
        assert!(
            CASES.iter().any(|c| c.needs.contains(&cap)),
            "no case needs {cap:?}"
        );
    }
    for n in NARROWED {
        assert!(
            backends.iter().any(|f| f.name() == n.backend),
            "skips.rs narrows the backend {}, which is not tested here",
            n.backend
        );
        assert!(!n.cases.is_empty() && !n.how.is_empty());
    }
}

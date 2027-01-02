//! The one list of what each backend does not run, and why.
//!
//! [`SKIPS`]: the cases a backend skips because it lacks a capability the case needs. A case
//! is skipped only when it is listed here for that backend (`run` in `main.rs` checks both
//! ways), so the list is always exact.
//!
//! [`NARROWED`]: the cases a backend runs in a narrower form than the plan names, and what it
//! leaves out.
//!
//! [`TENANT_REFUSED`]: the cases whose second-tenant run (`factory::OtherTenant`) is refused,
//! because they use what a tenant's own audit chain does not serve. None is left: a tenant's
//! chain serves its own signer and trusted keys (multi-tenancy plan PR 7) and its own export
//! cursors (plan PR 12). A case listed there would still run, and must fail on that refusal
//! (`AuditError::ChainNotServed`) and nothing else (`main.rs`), so the list stays exact.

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

const NO_NODE_MARKER: &str = "MemoryLeaseStore implements no NodeMarker (the DPoP restart \
                              fence reads a marker only a database outlives the process with)";
const NO_TENANCY_MARKER: &str = "MemoryAudit keeps no tenancy marker and signs no checkpoints: \
                                 it is never enabled for tenancy, and its enable_mark is \
                                 refused (differences.rs)";
const NO_RAW_KEY_ROWS: &str = "MemoryLeaseStore keeps its key rows in the process, with no \
                               surface to change them behind its back";
const NO_RAW_KEY_ROWS_IN_MEMORY: &str = "an in-memory SQLite lease store is its own database, \
                                         which no other connection reaches to change its rows";
const NO_SECOND_HANDLE_IN_MEMORY: &str = "an in-memory SQLite database belongs to its one \
                                          connection: no second handle reaches it";

const NO_SEALING: &str = "MemoryLeaseStore seals nothing, and a user's connection is stored only \
                          sealed: it keeps none, which \
                          user_connections_a_store_without_keys_keeps_none runs on it";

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
        case: "outbox_two_tenants_keep_their_notices",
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
        case: "audit_prune_of_a_short_log",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "audit_prune_with_a_head_that_is_not_json",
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
        case: "chains_tenant_checkpoints_name_their_chain",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_tenant_chains_are_signed_on_their_own",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_the_heads_of_the_chains_named_are_signed",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_the_platform_chain_is_signed_as_the_others_are",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_the_platform_chains_key_is_never_the_stores_to_keep",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_a_tenants_prune_leaves_the_other_chains",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_a_tenants_export_never_yields_another_tenants_row",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_each_prune_anchor_is_owed_until_it_is_shipped",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_a_delivery_told_to_a_store_without_a_sink_changes_nothing",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_the_newest_checkpoint_is_told_with_whether_it_verifies",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_a_tenants_export_cursors_are_its_own",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_imported_chain_goes_on_as_the_tenants",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_imported_section_is_not_owed_to_the_sink",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_unpruned_import_starts_at_the_genesis",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_import_that_is_not_as_stored_is_refused",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_import_no_key_authenticates_is_refused",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_import_signed_by_a_key_of_the_chain_is_refused",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_an_imported_section_with_no_head_checkpoint_is_never_left_out",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "imported_chains_the_first_own_record_of_an_import_is_its_import_record",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_a_chain_given_its_own_key_is_signed_by_it_alone",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_a_store_signed_checkpoint_stops_counting_under_own_keys",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_own_keys_required_leave_a_keyless_chain_unsigned",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_a_tenant_handle_changes_only_its_own_chain",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_no_key_serves_two_chains",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_chains_given_their_keys_together_end_as_one_by_one",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_a_prune_deletes_nothing_under_an_anchor_no_key_verifies",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "tenancy_the_marker_is_written_once",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_tenant_chain_without_a_marker_is_refused",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_the_step_writes_both_records_once",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_the_default_chains_record_is_written_at_the_bound",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_prune_past_the_records_keeps_the_store_enabled",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_first_record_naming_another_head_is_refused",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_first_record_found_may_name_an_older_head",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_default_row_between_the_records_is_kept",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_records_not_in_the_servers_form_are_refused",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_head_past_the_chain_or_pruned_is_judged_as_found",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "tenancy_the_platform_chain_is_not_pruned",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "names_the_record_of_a_retire_is_written_at_the_bound",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "names_how_far_a_chain_is_signed_is_read_without_its_key",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "names_a_retire_marks_only_its_tenants_cursors_and_counts_its_own_rows",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "tenancy_a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused",
        reason: NO_TENANCY_MARKER,
    },
    Skip {
        backend: "memory",
        case: "chain_keys_the_store_refuses_a_key_shared_with_its_own_chain",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_a_tenants_reads_start_at_its_anchor",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "chains_the_newest_admin_records_start_at_the_anchor",
        reason: NO_SIGNED_LOG,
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
        case: "key_rows_a_second_handle_sees_them",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "key_rows_a_row_not_of_the_stored_form_is_a_store_error",
        reason: NO_RAW_KEY_ROWS,
    },
    Skip {
        backend: "memory",
        case: "delegated_keys_a_second_handle_sees_them",
        reason: NO_SECOND_HANDLE,
    },
    Skip {
        backend: "memory",
        case: "delegated_keys_a_row_that_does_not_check_is_a_store_error",
        reason: NO_RAW_KEY_ROWS,
    },
    Skip {
        backend: "memory",
        case: "key_history_the_log_names_the_keys_of_what_it_retains",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "key_history_the_chains_of_the_tenants_count_as_signing_kids_counts_them",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "key_history_the_edges_of_a_prune_name_their_keys",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "key_history_the_default_answer_takes_a_tenants_anchor_and_not_the_platforms_chain",
        reason: NO_SIGNED_LOG,
    },
    Skip {
        backend: "memory",
        case: "key_history_a_history_past_its_bound_is_an_error",
        reason: NO_RAW_KEY_ROWS,
    },
    Skip {
        backend: "memory",
        case: "key_history_a_history_changed_behind_the_store_is_an_error",
        reason: NO_RAW_KEY_ROWS,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_sign_in_is_kept_and_read_back",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_the_widest_values_are_kept",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_change_takes_the_version",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_nothing_is_changed_once_a_sign_in_is_needed",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_each_tenant_provider_and_user_is_its_own",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_users_connections_are_deleted_at_every_provider",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_providers_connections_are_deleted_in_steps",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_users_own_list_has_each_provider_once",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_list_goes_page_by_page",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_the_platform_and_unknown_forms_are_refused",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_second_handle_sees_them",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_of_two_changes_of_one_version_one_is_made",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_two_sign_ins_at_the_same_time_leave_one",
        reason: NO_SEALING,
    },
    Skip {
        backend: "memory",
        case: "user_connections_a_deletion_beside_sign_ins_leaves_a_whole_one_or_none",
        reason: NO_SEALING,
    },
    Skip {
        backend: "sqlite-memory",
        case: "user_connections_a_second_handle_sees_them",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "user_connections_of_two_changes_of_one_version_one_is_made",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "user_connections_two_sign_ins_at_the_same_time_leave_one",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "user_connections_a_deletion_beside_sign_ins_leaves_a_whole_one_or_none",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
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
        case: "key_rows_a_second_handle_sees_them",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "key_rows_a_row_not_of_the_stored_form_is_a_store_error",
        reason: NO_RAW_KEY_ROWS_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "delegated_keys_a_second_handle_sees_them",
        reason: NO_SECOND_HANDLE_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "delegated_keys_a_row_that_does_not_check_is_a_store_error",
        reason: NO_RAW_KEY_ROWS_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "key_history_a_history_past_its_bound_is_an_error",
        reason: NO_RAW_KEY_ROWS_IN_MEMORY,
    },
    Skip {
        backend: "sqlite-memory",
        case: "key_history_a_history_changed_behind_the_store_is_an_error",
        reason: NO_RAW_KEY_ROWS_IN_MEMORY,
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
        case: "chains_the_platform_chains_key_is_never_the_stores_to_keep",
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

/// A case whose second-tenant run on some backends is refused (see the module docs).
pub struct TenantRefused {
    pub backends: &'static [&'static str],
    pub case: &'static str,
    pub reason: &'static str,
}

/// Every case whose second-tenant run is refused, and where: none since each tenant's chain
/// serves its own export cursors (plan PR 12).
pub const TENANT_REFUSED: &[TenantRefused] = &[];

/// Why the second-tenant run of `case` on `backend` is refused, if it is.
pub fn tenant_reason(backend: &str, case: &str) -> Option<&'static str> {
    TENANT_REFUSED
        .iter()
        .find(|r| r.case == case && r.backends.contains(&backend))
        .map(|r| r.reason)
}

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
            ("memory", 107),
            ("sqlite", 3),
            ("sqlite-memory", 23),
            ("postgres", 0)
        ],
        "cases run: {} per backend",
        CASES.len()
    );
    assert_eq!(SKIPS.len(), 133);
}

/// How many second-tenant runs each backend refuses; every entry names a case, on backends
/// that have what the case needs (else the backend skips it and the entry would never be
/// checked). That each refusal is a refusal of the tenant's chain, and still needed, is
/// checked where the case runs (`main.rs`).
#[test]
fn tenant_refusals_per_backend() {
    let count = |b: &str| {
        TENANT_REFUSED
            .iter()
            .filter(|r| r.backends.contains(&b))
            .count()
    };
    assert_eq!(
        [
            count("memory"),
            count("sqlite"),
            count("sqlite-memory"),
            count("postgres")
        ],
        [0, 0, 0, 0]
    );
    let caps = |b: &str| -> &'static [Cap] {
        match b {
            "memory" => Memory.caps(),
            "sqlite" => Sqlite.caps(),
            "sqlite-memory" => SqliteMemory.caps(),
            "postgres" => POSTGRES_CAPS,
            other => panic!("skips.rs names the backend {other}, which is not tested here"),
        }
    };
    for r in TENANT_REFUSED {
        let case = CASES
            .iter()
            .find(|c| c.name == r.case)
            .unwrap_or_else(|| panic!("skips.rs names {}, which is no case", r.case));
        for b in r.backends {
            assert!(
                case.needs.iter().all(|c| caps(b).contains(c)),
                "{} is refused on {b}, which skips it",
                r.case
            );
        }
        assert!(!r.reason.is_empty());
        assert_eq!(
            TENANT_REFUSED.iter().filter(|o| o.case == r.case).count(),
            1,
            "{} is listed twice",
            r.case
        );
    }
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

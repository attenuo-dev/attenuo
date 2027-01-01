//! One conformance suite for every store backend (ADR-0037, PR 3 of the
//! [Postgres and HA plan](../../../../docs/design/postgres-ha-plan.md)).
//!
//! Every case is a function of a backend factory (`factory.rs`): it opens a fresh database
//! with `open()`, and a second handle on the same database with `open_second()` where it
//! needs one, and asserts what every backend must do, the refusals and their exact error
//! variants included. The cases are listed once, in [`with_cases!`], and run here on the memory
//! stores, on SQLite on a file (so that a second handle opens the same file) and on SQLite in
//! memory (the server's `:memory:`). The Postgres backend runs the same list at run time
//! (`postgres.rs`) once it exists.
//!
//! - A case names the capabilities it needs ([`Cap`]). A backend without one of them skips the
//!   case only when `skips.rs` lists that case for that backend with the reason; a case
//!   skipped without being listed, or listed but not skipped, fails. Nothing is skipped
//!   silently and nothing is `#[ignore]`d.
//! - Where the memory and SQLite stores answer differently, the case avoids the input and
//!   `differences.rs` asserts each backend's answer by name, so that neither changes unnoticed.
//! - Every method of the store traits is called by a case, or listed with the reason it is
//!   not yet (`coverage.rs`), so a method a second backend must implement cannot go untested
//!   unnoticed.
//! - The concurrent cases start their threads on a barrier and assert what must hold whatever
//!   the interleaving; the cross-handle cases fix the order by running one step after the
//!   other. Nothing waits on a sleep or a wall-clock threshold.
//!
//! Plan item to cases: 1 `leases_*`; 2 `register_race_*`; 3 `write_once_*`; 4 `run_state_*`;
//! 5 `approvals_*`; 6 `limits_*`; 7 `replay_*`; 8 `outbox_*`; 9 `audit_*`; 10
//! `checkpoint_conflict_*`; 11 `boundary_batch_*`; 12 `pending_records_*` (Postgres only), 12b `recorded_changes_*`;
//! 13 `two_handles_*`; 14 `retention_*`.

#[path = "../common/mod.rs"]
mod common;
#[path = "../logs/mod.rs"]
mod logs;

mod cases;
mod coverage;
mod differences;
mod factory;
mod harness;
mod postgres;
mod sealing;
mod skips;
mod support;

use factory::{Cap, Factory};

/// One case of the suite: its name, the capabilities it needs, and its body.
pub struct Case {
    pub name: &'static str,
    pub needs: &'static [Cap],
    pub run: fn(&dyn Factory),
}

/// Run `case` on `f`, or skip it as `skips.rs` says. A case that needs a capability `f`
/// lacks must be listed there for `f`; a listed case whose needs `f` meets fails, so the list
/// cannot go stale.
pub fn run(f: &dyn Factory, case: &Case) {
    factory::RUNNING.set(case.name);
    let missing: Vec<Cap> = case.needs.iter().copied().filter(|c| !f.has(*c)).collect();
    if missing.is_empty() && f.tenant_run() {
        if let Some(reason) = skips::tenant_reason(f.name(), case.name) {
            refused_for_the_tenant(f, case, reason);
            return;
        }
    }
    match (missing.is_empty(), skips::reason(f.name(), case.name)) {
        (true, None) => (case.run)(f),
        (true, Some(reason)) => panic!(
            "{} is listed in skips.rs for {} ({reason}), but {} has every capability it \
             needs: take it off the list",
            case.name,
            f.name(),
            f.name()
        ),
        (false, Some(reason)) => {
            eprintln!(
                "conformance: {} skipped on {}: {reason}",
                case.name,
                f.name()
            );
        }
        (false, None) => panic!(
            "{} needs {missing:?}, which {} lacks, and skips.rs does not list it: list it \
             there with the reason",
            case.name,
            f.name()
        ),
    }
}

/// Run `case`, listed in [`skips::TENANT_REFUSED`] for the second tenant on `f`: it must fail,
/// and on a refusal of the tenant's chain ([`attenuo_audit::AuditError::ChainNotServed`]),
/// never pass and never fail for another reason, so that the list cannot go stale and a
/// refusal cannot hide another fault.
fn refused_for_the_tenant(f: &dyn Factory, case: &Case, reason: &str) {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (case.run)(f)));
    let Err(panic) = out else {
        panic!(
            "{} passes on {} for the second tenant, but skips.rs lists it as refused there \
             ({reason}): take it off the list",
            case.name,
            f.name()
        );
    };
    let msg = panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains("ChainNotServed"),
        "{} fails on {} for the second tenant for another reason than a refused tenant \
         chain: {msg}",
        case.name,
        f.name()
    );
    eprintln!(
        "conformance: {} refused on {} for the second tenant: {reason}",
        case.name,
        f.name()
    );
}

/// The one list of cases. Calls `$cb!` with the backend arguments, then every case as
/// `name => function, [capabilities];`.
macro_rules! with_cases {
    ($cb:ident $($arg:tt)*) => {
        $cb! { $($arg)* ;
            // Item 1. Leases.
            leases_register_then_active => cases::leases::register_then_active, [];
            leases_revoke_cascades_to_descendants_only => cases::leases::revoke_cascades_to_descendants_only, [];
            leases_revoke_leaf_does_not_touch_parent => cases::leases::revoke_leaf_does_not_touch_parent, [];
            leases_revoke_unknown_is_an_error => cases::leases::revoke_unknown_is_an_error, [];
            leases_expired_lease_is_inactive => cases::leases::expired_lease_is_inactive, [];
            leases_unknown_lease_is_inactive => cases::leases::unknown_lease_is_inactive, [];
            leases_check_all_reports_mixed_statuses => cases::leases::check_all_reports_mixed_statuses, [];
            leases_reregister_keeps_revocation => cases::leases::reregister_keeps_revocation, [];
            leases_renew_extends_and_revives_an_expired_lease => cases::leases::renew_extends_and_revives_an_expired_lease, [];
            leases_renew_rejects_unknown_and_revoked => cases::leases::renew_rejects_unknown_and_revoked, [];
            leases_revoke_by_user_revokes_the_users_leases_with_the_cascade => cases::leases::revoke_by_user_revokes_the_users_leases_with_the_cascade, [];
            leases_revoke_by_user_skips_revoked_leases_and_lists_each_lease_once => cases::leases::revoke_by_user_skips_revoked_leases_and_lists_each_lease_once, [];
            leases_chain_and_session_previews_equal_their_revocations => cases::selectors::chain_and_session_previews_equal_their_revocations, [];
            leases_a_wide_run_being_deleted_cannot_be_revived => cases::leases::a_wide_run_being_deleted_cannot_be_revived, [];
            leases_a_second_handle_sees_registrations_and_revocations => cases::selectors::a_second_handle_sees_registrations_and_revocations, [SecondHandle];
            leases_subjects_in_one_call => cases::leases::subjects_in_one_call_agree_with_subject_per_lease, [];
            leases_tree_rows_parents_and_subtrees => cases::tree::rows_parents_and_subtrees, [LeaseTree];
            leases_issued_lease_carries_every_record => cases::issued::issued_lease_carries_every_record, [];
            leases_issued_under_a_revoked_ancestor_is_refused => cases::issued::issued_under_a_revoked_ancestor_is_refused_and_writes_nothing, [];
            leases_issued_is_all_or_nothing => cases::issued::issued_is_all_or_nothing, [];
            leases_issued_reissue_is_refused_unless_identical => cases::issued::issued_reissue_is_refused_unless_identical, [];
            leases_issued_lease_is_seen_whole_from_a_second_handle => cases::issued::issued_lease_is_seen_whole_from_a_second_handle, [SecondHandle];
            // Item 2. A register racing a revoke of its parent or grandparent.
            register_race_either_order_ends_revoked_or_refused => cases::race::either_order_ends_revoked_or_refused, [];
            register_race_concurrent_ends_revoked_or_refused => cases::race::concurrent_ends_revoked_or_refused, [];
            // Item 3. Write-once records.
            write_once_bindings => cases::leases::bindings_are_write_once, [];
            leases_check_all_answers_the_bindings => cases::leases::check_all_answers_the_bindings_in_the_order_asked, [];
            leases_a_chain_holds_only_for_the_leases_issued_for_it => cases::leases::a_chain_holds_only_for_the_leases_issued_for_it, [];
            write_once_subjects => cases::leases::subjects_are_write_once_and_only_for_known_leases, [];
            write_once_resources => cases::leases::lease_resources_are_write_once_and_only_for_known_leases, [];
            write_once_cnf => cases::leases::lease_cnf_is_write_once_and_only_for_known_leases, [];
            write_once_originating_users => cases::leases::originating_users_are_write_once_and_need_an_issuer, [];
            write_once_across_handles => cases::selectors::write_once_holds_across_handles, [SecondHandle];
            // Item 4. Run state.
            run_state_sessions_are_write_once_per_server => cases::leases::session_bindings_are_write_once_per_server, [];
            run_state_labels_keep_the_first_per_source => cases::labels::labels_keep_the_first_per_source, [];
            run_state_a_label_without_a_decision_is_kept => cases::labels::a_label_without_a_decision_is_kept_as_written, [];
            run_state_a_label_keeps_saying_what_was_left_out => cases::labels::a_label_that_says_something_was_left_out_keeps_saying_it, [];
            run_state_a_run_says_when_its_index_does_not_hold_all => cases::spans::a_run_says_when_its_index_does_not_hold_all, [];
            run_state_spans_are_found_by_run => cases::spans::spans_are_found_by_run_and_name_their_result, [];
            run_state_a_probe_returns_at_most_the_lowest_seqs => cases::spans::a_probe_returns_at_most_the_lowest_seqs_sr91, [];
            run_state_spans_of_an_unknown_run_are_refused => cases::spans::unknown_run_is_refused, [];
            run_state_spans_evict_the_oldest_past_the_cap => cases::spans::run_is_capped_and_oldest_results_go_first, [];
            run_state_revoking_the_run_ends_its_index => cases::spans::revoking_the_run_ends_its_index_and_a_child_does_not, [];
            run_state_span_counts_match_their_index => cases::spans::span_counts_match_their_index, [];
            run_state_message_spans_evict_nothing => cases::spans::message_spans_evict_nothing_and_keep_to_their_room, [];
            // Item 5. Approvals.
            approvals_granted_then_consumed_once => cases::approvals::approval_is_granted_then_consumed_once, [];
            approvals_declined_cannot_be_used_or_granted => cases::approvals::declined_approval_cannot_be_used_or_granted, [];
            approvals_a_repeated_call_reuses_the_pending_twin => cases::approvals::a_repeated_gated_call_reuses_the_pending_approval, [];
            approvals_expiry_is_capped_by_the_lease => cases::approvals::expiry_is_capped_by_the_lease_and_ends_use, [];
            approvals_a_revoked_lease_kills_them => cases::approvals::revoked_lease_kills_pending_and_granted_approvals, [];
            approvals_unknown_ids_and_leases_are_errors => cases::approvals::unknown_approvals_and_leases_are_errors, [];
            approvals_taken_by_id => cases::approvals::approval_taken_by_id_checks_run_hop_call_and_state, [];
            approvals_per_run_pending_cap => cases::approvals::a_run_has_at_most_max_pending_approvals_sr92, [];
            approvals_pending_oldest_first_and_bounded => cases::approvals::pending_approvals_are_oldest_first_and_bounded, [];
            approvals_holder_fields_are_kept => cases::approvals::holder_fields_are_kept, [];
            approvals_for_call_reads_one_call_in_one_state => cases::approvals::approvals_for_call_reads_one_call_in_one_state, [];
            // Item 6. Run limits and windows.
            limits_all_or_none_over_hops => cases::limits::call_is_charged_to_every_ancestor_hop_all_or_nothing, [];
            limits_calls_per => cases::limits::calls_per_counts_each_value_separately_and_a_call_cannot_double_count, [];
            limits_refund_once => cases::limits::refund_restores_what_one_decision_charged_once, [];
            limits_distinct => cases::limits::distinct_counts_new_values_once_and_refunds_them, [];
            limits_distinct_refund_keeps_shared_values => cases::limits::a_distinct_refund_keeps_a_value_a_later_call_used_sr62, [];
            limits_windows_refund_once => cases::windows::a_refund_returns_window_charges_once_to_their_window, [];
            limits_windows_outlive_a_revocation => cases::windows::revoking_a_run_does_not_reset_the_window, [];
            limits_console_hop_limits_and_summaries => cases::limits::hop_limits_and_counter_summaries_for_the_console, [];
            limits_a_deferred_sync_charges_as_charge_does => cases::limits::a_deferred_sync_charges_as_charge_does, [];
            limits_the_sink_names_the_file_its_store_does => cases::limits::the_sink_names_the_file_its_store_does, [];
            // Item 7. Replay markers.
            replay_first_use_then_refused_until_expiry => cases::replay::first_use_then_refused_until_expiry, [];
            replay_duplicates_and_all_or_none => cases::replay::duplicates_and_all_or_none, [];
            replay_full_is_refused => cases::replay::full_is_refused, [];
            replay_a_tenants_calls_share_the_markers => cases::replay::a_tenants_calls_share_the_markers, [];
            replay_each_tenant_reads_back_its_live_markers => cases::replay::each_tenant_reads_back_its_live_markers, [];
            // Item 8. Outbox.
            outbox_insert_once_per_event_id => cases::outbox::insert_once_per_event_id, [Outbox];
            outbox_open_rows_in_order => cases::outbox::open_rows_in_order, [Outbox];
            outbox_settle_once => cases::outbox::settle_once, [Outbox];
            outbox_prune_by_age_per_namespace => cases::outbox::prune_by_age_per_namespace, [Outbox];
            outbox_two_tenants_keep_their_notices => cases::outbox::two_tenants_keep_their_notices, [Outbox];
            // Item 9. The audit log.
            audit_empty_log => cases::audit_chain::empty_log_verifies_and_checkpoints_at_genesis, [];
            audit_append_and_read_back => cases::audit_chain::append_links_entries_and_verifies, [];
            audit_head_and_range => cases::audit_chain::head_and_range, [];
            audit_v2_member_refused_below_reader_version_2 => cases::audit_chain::a_v2_member_is_refused_below_reader_version_2, [];
            audit_gap_free_under_concurrent_appends => cases::two_handles::concurrent_appends_make_one_chain, [];
            audit_verify_detects_edited_deleted_and_reordered_rows => cases::signed_log::verify_detects_edited_deleted_and_reordered_rows, [RawEdit];
            audit_checkpoints_at_boundaries => cases::signed_log::checkpoints_at_boundaries, [SignedLog];
            audit_signer_down_at_a_boundary => cases::signed_log::signer_down_at_a_boundary, [SignedLog];
            audit_slack_only_for_eligible_records => cases::signed_log::slack_only_for_eligible_records, [SignedLog];
            audit_prune_of_a_short_log => cases::signed_log::prune_of_a_short_log, [SignedLog];
            audit_prune_with_a_head_that_is_not_json => cases::signed_log::prune_with_a_head_that_is_not_json, [SignedLog, RawEdit];
            audit_prune_and_anchors => cases::signed_log::prune_and_anchors, [SignedLog];
            audit_reads_clamp_to_the_anchor => cases::signed_log::reads_clamp_to_the_anchor, [SignedLog];
            audit_export_never_passes_the_head => cases::signed_log::export_never_passes_the_head, [SignedLog];
            audit_filtered_and_indexed_reads => cases::audit_reads::filtered_and_indexed_reads, [SignedLog];
            audit_issuance_records => cases::audit_reads::issuance_records_name_each_leases_record, [SignedLog];
            audit_checkpoints_keys_and_rotation => cases::audit_reads::checkpoints_keys_and_rotation, [SignedLog];
            audit_retained_verify_and_anchor_shipping => cases::audit_reads::retained_verify_and_anchor_shipping, [SignedLog];
            audit_export_cursor_register => cases::export::register_places_new_rows_and_deactivates_the_rest, [SignedLog];
            audit_export_cursor_commit_moves_forward_only => cases::export::commit_moves_the_cursor_forward_only, [SignedLog];
            audit_export_cursor_prune_hold_and_drops => cases::export::prune_hold_and_drops, [SignedLog];
            audit_export_cursor_an_inactive_sink_finds_its_gap => cases::export::an_inactive_sink_finds_its_gap, [SignedLog];
            audit_export_cursor_a_second_handle_sees_it => cases::export::a_second_handle_sees_the_cursors, [SignedLog, SecondHandle];
            // Item 10. Checkpoint insert conflict.
            checkpoint_conflict_same_seq_returns_the_stored_row => cases::signed_log::a_second_checkpoint_at_a_seq_is_the_stored_one, [SignedLog, RawEdit];
            checkpoint_conflict_across_handles_is_one_row => cases::signed_log::a_checkpoint_at_a_seq_is_one_row_across_handles, [SignedLog, SecondHandle];
            checkpoint_second_handle_trusts_given_keys => cases::signed_log::a_second_handle_signs_on_with_the_keys_it_is_given, [SignedLog, SecondHandle];
            checkpoint_signer_swap_and_trust_plan_in_steps => cases::signed_log::the_signer_swap_and_the_trust_plan_go_in_steps, [SignedLog, SecondHandle];
            // Item 11. A batch at a boundary the signer cannot sign.
            boundary_batch_only_slack_records_get_through => cases::signed_log::a_batch_at_an_unsignable_boundary, [SignedLog];
            // One audit chain per tenant (multi-tenancy plan PR 5, part 5a).
            chains_each_tenant_has_its_own_chain => cases::chains::each_tenant_has_its_own_chain, [];
            chains_a_chain_at_its_share_refuses_alone => cases::chains::a_chain_at_its_share_refuses_alone, [];
            chains_tenant_checkpoints_name_their_chain => cases::chains::tenant_checkpoints_name_their_chain, [SignedLog];
            chains_tenant_chains_are_signed_on_their_own => cases::chains::tenant_chains_are_signed_on_their_own, [SignedLog];
            chains_the_heads_of_the_chains_named_are_signed => cases::chains::the_heads_of_the_chains_named_are_signed, [SignedLog];
            chains_the_platform_chain_is_signed_as_the_others_are => cases::chains::the_platform_chain_is_signed_as_the_others_are, [SignedLog];
            chains_the_platform_chains_key_is_never_the_stores_to_keep => cases::chains::the_platform_chains_key_is_never_the_stores_to_keep, [SignedLog, SecondHandle];
            chains_a_tenants_prune_leaves_the_other_chains => cases::chains::a_tenants_prune_leaves_the_other_chains, [SignedLog];
            chains_each_prune_anchor_is_owed_until_it_is_shipped => cases::chains::each_prune_anchor_is_owed_until_it_is_shipped, [SignedLog];
            chains_a_delivery_told_to_a_store_without_a_sink_changes_nothing => cases::chains::a_delivery_told_to_a_store_without_a_sink_changes_nothing, [SignedLog];
            chains_the_newest_checkpoint_is_told_with_whether_it_verifies => cases::chains::the_newest_checkpoint_is_told_with_whether_it_verifies, [SignedLog];
            chains_a_tenants_export_never_yields_another_tenants_row => cases::chains::a_tenants_export_never_yields_another_tenants_row, [SignedLog];
            chains_a_tenants_export_cursors_are_its_own => cases::chains::a_tenants_export_cursors_are_its_own, [SignedLog];
            // The keys of the tenants' chains (multi-tenancy plan PR 7).
            chain_keys_are_kept_per_chain => cases::chain_keys::chain_keys_are_kept_per_chain, [];
            chain_keys_a_chain_given_its_own_key_is_signed_by_it_alone => cases::chain_keys::a_chain_given_its_own_key_is_signed_by_it_alone, [SignedLog];
            chain_keys_a_store_signed_checkpoint_stops_counting_under_own_keys => cases::chain_keys::a_store_signed_checkpoint_stops_counting_under_own_keys, [SignedLog];
            chain_keys_own_keys_required_leave_a_keyless_chain_unsigned => cases::chain_keys::own_keys_required_leave_a_keyless_chain_unsigned, [SignedLog];
            chain_keys_a_tenant_handle_changes_only_its_own_chain => cases::chain_keys::a_tenant_handle_changes_only_its_own_chain, [SignedLog];
            chain_keys_chains_given_their_keys_together_end_as_one_by_one => cases::chain_keys::chains_given_their_keys_together_end_as_one_by_one, [SignedLog];
            chain_keys_no_key_serves_two_chains => cases::chain_keys::no_key_serves_two_chains, [SignedLog];
            chain_keys_a_tenant_chain_refuses_a_key_of_another_tenant_chain => cases::chain_keys::a_tenant_chain_refuses_a_key_of_another_tenant_chain, [];
            chain_keys_the_store_refuses_a_key_shared_with_its_own_chain => cases::chain_keys::the_store_refuses_a_key_shared_with_its_own_chain, [SignedLog];
            chain_keys_a_prune_deletes_nothing_under_an_anchor_no_key_verifies => cases::chain_keys::a_prune_deletes_nothing_under_an_anchor_no_key_verifies, [SignedLog];
            chains_the_newest_admin_records_of_many_chains_are_those_of_each => cases::chains::the_newest_admin_records_of_many_chains_are_those_of_each, [];
            chains_the_newest_admin_records_start_at_the_anchor => cases::chains::the_newest_admin_records_start_at_the_anchor, [SignedLog];
            chains_a_tenants_reads_never_yield_another_chains_row => cases::chains::a_tenants_reads_never_yield_another_chains_row, [];
            chains_a_tenants_reads_never_yield_a_platform_row => cases::chains::a_tenants_reads_never_yield_a_platform_row, [];
            chains_a_tenants_reads_start_at_its_anchor => cases::chains::a_tenants_reads_start_at_its_anchor, [SignedLog];
            // A tenant's chain imported from a single-tenant store.
            imported_chains_the_form_of_a_chain_is_answered => cases::imported_chains::the_form_of_a_chain_is_answered, [];
            imported_chains_an_imported_chain_goes_on_as_the_tenants => cases::imported_chains::an_imported_chain_goes_on_as_the_tenants, [SignedLog, RawEdit];
            imported_chains_an_imported_section_is_not_owed_to_the_sink => cases::imported_chains::an_imported_section_is_not_owed_to_the_sink, [SignedLog, RawEdit];
            imported_chains_an_unpruned_import_starts_at_the_genesis => cases::imported_chains::an_unpruned_import_starts_at_the_genesis, [SignedLog, RawEdit];
            imported_chains_an_import_that_is_not_as_stored_is_refused => cases::imported_chains::an_import_that_is_not_as_stored_is_refused, [SignedLog];
            imported_chains_an_import_no_key_authenticates_is_refused => cases::imported_chains::an_import_no_key_authenticates_is_refused, [SignedLog];
            imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out => cases::imported_chains::an_imported_section_the_store_cannot_check_is_never_left_out, [SignedLog, RawEdit];
            imported_chains_an_import_signed_by_a_key_of_the_chain_is_refused => cases::imported_chains::an_import_signed_by_a_key_of_the_chain_is_refused, [SignedLog];
            imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows => cases::imported_chains::a_source_key_never_vouches_for_the_tenants_own_rows, [SignedLog];
            imported_chains_an_imported_section_with_no_head_checkpoint_is_never_left_out => cases::imported_chains::an_imported_section_with_no_head_checkpoint_is_never_left_out, [SignedLog, RawEdit];
            imported_chains_the_first_own_record_of_an_import_is_its_import_record => cases::imported_chains::the_first_own_record_of_an_import_is_its_import_record, [SignedLog, RawEdit];
            // Item 12. Pending records (Postgres only, PR 6).
            pending_records_drained_and_refused_at_the_bound => cases::pending_records::drained_and_refused_at_the_bound, [PendingRecords];
            // Item 12b. Recorded changes: a change and its records in one unit (PR 7b-2c).
            recorded_changes_commit_with_their_records => cases::recorded::commit_with_their_records, [];
            recorded_changes_all_or_nothing => cases::recorded::all_or_nothing, [AtomicRecords, SecondHandle];
            recorded_changes_nothing_at_the_bound => cases::recorded::nothing_at_the_bound, [AtomicRecords, SignedLog];
            // Item 13. Concurrency, with two handles where the backend has them.
            two_handles_charges_never_pass_the_limit => cases::two_handles::charges_never_pass_the_limit, [];
            two_handles_decides_have_one_winner => cases::two_handles::decides_have_one_winner, [];
            two_handles_creates_make_one_approval => cases::two_handles::creates_make_one_approval, [];
            two_handles_takes_have_one_winner => cases::two_handles::takes_have_one_winner, [];
            two_handles_use_all_once_records_one => cases::two_handles::use_all_once_records_one, [];
            two_handles_one_after_the_other => cases::two_handles::one_after_the_other, [SecondHandle];
            // Item 14. Retention passes.
            retention_sessions_only_once_their_chain_is_over => cases::leases::session_bindings_are_pruned_only_once_their_chain_is_over, [];
            retention_session_passes_are_bounded => cases::leases::session_prune_passes_are_bounded_and_resume, [];
            retention_lease_passes_are_bounded => cases::leases::lease_prune_passes_are_bounded_and_resume, [];
            retention_run_state_of_a_registered_run_is_kept => cases::run_state::state_of_a_run_still_in_the_registry_is_kept_whatever_its_age, [];
            retention_run_state_passes_are_bounded => cases::run_state::run_state_passes_are_bounded_and_resume, [];
            retention_user_windows_by_their_end => cases::windows::windows_are_pruned_by_their_end_never_while_open, [];
            retention_a_child_ended_within_the_grace_keeps_its_run => cases::leases::a_child_ended_within_the_grace_keeps_its_run, [];
            // Two tenants of one store (multi-tenancy plan PR 3): every method keeps to its
            // tenant (on Postgres: a tenant other than the default one is refused).
            tenants_each_method_keeps_to_its_tenant => cases::tenants::each_method_keeps_to_its_tenant, [];
            // Each tenant's quotas of live leases and pending approvals (schema 16).
            quotas_live_leases_are_counted_from_the_rows => cases::quotas::live_leases_are_counted_from_the_rows, [];
            quotas_an_expiry_in_another_offset_is_compared_as_a_time => cases::quotas::an_expiry_in_another_offset_is_compared_as_a_time, [];
            quotas_a_renewal_that_revives_a_lease_is_counted => cases::quotas::a_renewal_that_revives_a_lease_is_counted, [];
            quotas_pending_approvals_are_counted_from_the_rows => cases::quotas::pending_approvals_are_counted_from_the_rows, [];
            quotas_a_unit_keeps_the_quota => cases::quotas::a_unit_keeps_the_quota, [];
            quotas_concurrent_writes_keep_the_cap => cases::quotas::concurrent_writes_keep_the_cap, [];
            quotas_the_check_before_a_write_reads_the_same_count => cases::quotas::the_check_before_a_write_reads_the_same_count, [];
            // The console's sessions, and what ends a sign-in in progress (multi-tenancy plan PR 14,
            // schema 12): platform rows, the same on every tenant's run.
            console_sessions_end_by_idle_absolute_and_a_clock_step => cases::console::sessions_end_by_idle_absolute_and_a_clock_step, [];
            console_a_peek_writes_nothing => cases::console::a_peek_writes_nothing, [];
            console_account_and_total_caps => cases::console::the_account_cap_ends_the_least_recently_used_and_the_total_cap_refuses, [];
            console_the_prune_is_bounded => cases::console::the_prune_is_bounded, [];
            console_two_callbacks_with_one_state_have_one_winner => cases::console::two_callbacks_with_one_state_have_one_winner, [];
            console_parallel_creates_keep_the_caps => cases::console::parallel_creates_keep_the_account_cap, [];
            console_a_touch_racing_a_delete_leaves_no_session => cases::console::a_touch_racing_a_delete_leaves_no_session, [];
            // Step-up and session revocation (multi-tenancy plan PR 15).
            console_a_step_up_raises_only_its_own_accounts_session => cases::console::a_step_up_raises_only_its_own_accounts_session, [];
            console_revoking_an_account_ends_all_its_sessions_and_only_them => cases::console::revoking_an_account_ends_all_its_sessions_and_only_them, [];
            console_a_step_up_racing_a_revocation_leaves_no_session => cases::console::a_step_up_racing_a_revocation_leaves_no_session, [];
            // A step-up takes the role of its ID token; a revocation cancels the sign-ins in
            // progress, so a callback held back from before it makes no session.
            console_a_step_up_takes_the_new_claims_and_no_role_ends_the_session => cases::console::a_step_up_takes_the_new_claims_and_no_role_ends_the_session, [];
            console_a_callback_finishes_a_sign_in_once => cases::console::a_callback_finishes_a_sign_in_once, [];
            console_what_cancels_the_sign_ins_in_progress => cases::console::what_cancels_the_sign_ins_in_progress, [];
            console_a_callback_racing_a_revocation_leaves_no_session => cases::console::a_callback_racing_a_revocation_leaves_no_session, [];
            console_a_step_up_replaces_an_auth_time_ahead_of_the_clock => cases::console::a_step_up_replaces_an_auth_time_ahead_of_the_clock, [];
            console_a_step_up_is_undone_only_while_the_session_holds_it => cases::console::a_step_up_is_undone_only_while_the_session_holds_it, [];
            // The accounts and groups of console operators (ADR-0045).
            console_accounts_a_block_ends_every_session_of_the_account_and_no_other => cases::console_accounts::a_block_ends_every_session_of_the_account_and_no_other, [];
            console_accounts_an_account_of_another_issuer_keeps_its_sessions => cases::console_accounts::an_account_of_another_issuer_keeps_its_sessions, [];
            console_accounts_a_name_the_cap_and_a_sign_out_stay_with_one_issuer => cases::console_accounts::a_name_the_cap_and_a_sign_out_stay_with_one_issuer, [];
            console_accounts_a_deleted_account_stays_blocked_until_it_is_created_again => cases::console_accounts::a_deleted_account_stays_blocked_until_it_is_created_again, [];
            console_accounts_an_account_is_created_once_and_a_create_can_block => cases::console_accounts::an_account_is_created_once_and_a_create_can_block, [];
            console_accounts_the_account_cap_refuses_a_create_and_never_a_block => cases::console_accounts::the_account_cap_refuses_a_create_and_never_a_block, [];
            console_accounts_a_create_that_is_not_stored_still_ends_the_access => cases::console_accounts::a_create_that_is_not_stored_still_ends_the_access, [];
            console_accounts_a_refused_create_stores_nothing_and_still_ends_the_access => cases::console_accounts::a_refused_create_stores_nothing_and_still_ends_the_access, [];
            console_accounts_a_text_that_cannot_be_stored_does_not_undo_a_block => cases::console_accounts::a_text_that_cannot_be_stored_does_not_undo_a_block, [];
            console_accounts_a_text_that_cannot_be_stored_does_not_undo_a_removal => cases::console_accounts::a_text_that_cannot_be_stored_does_not_undo_a_removal, [];
            console_accounts_a_text_that_cannot_be_stored_finds_nothing => cases::console_accounts::a_text_that_cannot_be_stored_finds_nothing, [];
            console_accounts_the_longest_texts_are_stored_and_found => cases::console_accounts::the_longest_texts_are_stored_and_found, [];
            console_accounts_an_external_id_that_cannot_be_stored_gets_no_session => cases::console_accounts::an_external_id_that_cannot_be_stored_gets_no_session, [];
            console_accounts_a_false_ends_the_sessions_whatever_comes_after_it => cases::console_accounts::a_false_ends_the_sessions_whatever_comes_after_it, [];
            console_accounts_a_held_account_is_blocked_until_an_accepted_call_says_otherwise => cases::console_accounts::a_held_account_is_blocked_until_an_accepted_call_says_otherwise, [];
            console_accounts_a_mark_alone_does_not_change_the_time_of_the_last_change => cases::console_accounts::a_mark_alone_does_not_change_the_time_of_the_last_change, [];
            console_accounts_a_refused_update_blocks_and_gives_nothing => cases::console_accounts::a_refused_update_blocks_and_gives_nothing, [];
            console_accounts_names_are_compared_without_case_and_external_ids_are_not => cases::console_accounts::names_are_compared_without_case_and_external_ids_are_not, [];
            console_accounts_a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out => cases::console_accounts::a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out, [];
            console_accounts_unknown_members_do_not_hide_the_known_ones => cases::console_accounts::unknown_members_do_not_hide_the_known_ones, [];
            console_accounts_a_member_that_did_not_fit_is_signed_out_by_the_next_whole_list => cases::console_accounts::a_member_that_did_not_fit_is_signed_out_by_the_next_whole_list, [];
            console_accounts_a_group_created_again_signs_out_who_is_not_on_its_list => cases::console_accounts::a_group_created_again_signs_out_who_is_not_on_its_list, [];
            console_accounts_a_refused_call_marks_a_group_only_for_a_missing_member => cases::console_accounts::a_refused_call_marks_a_group_only_for_a_missing_member, [];
            console_accounts_a_whole_list_in_a_refused_call_counts_for_what_it_stores => cases::console_accounts::a_whole_list_in_a_refused_call_counts_for_what_it_stores, [];
            console_accounts_an_incomplete_group_signs_everyone_out_when_it_cannot_say_who_left => cases::console_accounts::an_incomplete_group_signs_everyone_out_when_it_cannot_say_who_left, [];
            console_accounts_a_refused_patch_of_a_group_stores_nothing_and_signs_out => cases::console_accounts::a_refused_patch_of_a_group_stores_nothing_and_signs_out, [];
            console_accounts_a_group_name_or_external_id_in_use_is_refused => cases::console_accounts::a_group_name_or_external_id_in_use_is_refused, [];
            console_accounts_a_sign_in_started_before_a_change_makes_no_session => cases::console_accounts::a_sign_in_started_before_a_change_makes_no_session, [];
            console_accounts_a_sign_in_and_a_step_up_check_the_account => cases::console_accounts::a_sign_in_and_a_step_up_check_the_account, [];
            console_accounts_new_join_settings_end_every_session_and_mark_every_group => cases::console_accounts::new_join_settings_end_every_session_and_mark_every_group, [];
            console_accounts_revoking_everyone_ends_everything_and_marks_every_group => cases::console_accounts::revoking_everyone_ends_everything_and_marks_every_group, [];
            console_accounts_a_change_after_the_look_gives_no_access => cases::console_accounts::a_change_after_the_look_gives_no_access, [];
            console_accounts_a_row_is_found_whatever_its_state => cases::console_accounts::a_row_is_found_whatever_its_state, [];
            console_accounts_accounts_are_counted_by_what_they_may_do => cases::console_accounts::accounts_are_counted_by_what_they_may_do, [];
            console_accounts_lists_are_paged_in_one_order => cases::console_accounts::lists_are_paged_in_one_order, [];
            console_accounts_groups_and_members_are_counted_and_listed_for_many => cases::console_accounts::groups_and_members_are_counted_and_listed_for_many, [];
            console_accounts_a_callback_racing_a_change_leaves_no_session => cases::console_accounts::a_callback_racing_a_change_leaves_no_session, [];
            console_accounts_a_step_up_racing_a_change_leaves_no_session => cases::console_accounts::a_step_up_racing_a_change_leaves_no_session, [];
            console_accounts_a_revocation_racing_a_change_leaves_no_session => cases::console_accounts::a_revocation_racing_a_change_leaves_no_session, [];
            // The store's tenancy state and the marker of `attenuo store enable-tenancy`
            // (ADR-0039 section 7).
            tenancy_a_new_store_is_not_enabled => cases::tenancy::a_new_store_is_not_enabled, [];
            tenancy_a_store_shows_a_secret_file_its_own_way => cases::tenancy::a_store_shows_a_secret_file_its_own_way, [];
            tenancy_the_marker_is_written_once => cases::tenancy::the_marker_is_written_once, [SignedLog];
            tenancy_a_tenant_chain_without_a_marker_is_refused => cases::tenancy::a_tenant_chain_without_a_marker_is_refused, [SignedLog];
            tenancy_the_step_writes_both_records_once => cases::tenancy::the_step_writes_both_records_once, [SignedLog];
            tenancy_the_default_chains_record_is_written_at_the_bound => cases::tenancy::the_default_chains_record_is_written_at_the_bound, [SignedLog];
            tenancy_a_prune_past_the_records_keeps_the_store_enabled => cases::tenancy::a_prune_past_the_records_keeps_the_store_enabled, [SignedLog];
            tenancy_a_first_record_naming_another_head_is_refused => cases::tenancy::a_first_record_naming_another_head_is_refused, [SignedLog];
            tenancy_a_first_record_found_may_name_an_older_head => cases::tenancy::a_first_record_found_may_name_an_older_head, [SignedLog];
            tenancy_a_default_row_between_the_records_is_kept => cases::tenancy::a_default_row_between_the_records_is_kept, [SignedLog];
            tenancy_records_not_in_the_servers_form_are_refused => cases::tenancy::records_not_in_the_servers_form_are_refused, [SignedLog];
            tenancy_a_head_past_the_chain_or_pruned_is_judged_as_found => cases::tenancy::a_head_past_the_chain_or_pruned_is_judged_as_found, [SignedLog];
            tenancy_the_platform_chain_is_not_pruned => cases::tenancy::the_platform_chain_is_not_pruned, [SignedLog];
            tenancy_a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused => cases::tenancy::a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused, [SignedLog];
            // The names tenants were served under (ADR-0039 section 12): served once,
            // retired only from served, served again where the store may.
            names_a_name_is_served_once_and_retired_only_from_served => cases::names::a_name_is_served_once_and_retired_only_from_served, [];
            names_a_retired_name_is_served_again_only_where_the_store_may => cases::names::a_retired_name_is_served_again_only_where_the_store_may, [];
            names_a_retire_marks_only_its_tenants_cursors_and_counts_its_own_rows => cases::names::a_retire_marks_only_its_tenants_cursors_and_counts_its_own_rows, [SignedLog];
            names_the_record_of_a_retire_is_written_at_the_bound => cases::names::the_record_of_a_retire_is_written_at_the_bound, [SignedLog];
            names_how_far_a_chain_is_signed_is_read_without_its_key => cases::names::how_far_a_chain_is_signed_is_read_without_its_key, [SignedLog];
            // The key rows of customer-held encryption keys (ADR-0040 plan PR 4, schema 21).
            key_rows_insert_and_read_back => cases::key_rows::insert_and_read_back, [];
            key_rows_a_spare_moves_only_for_its_claim => cases::key_rows::a_spare_moves_only_for_its_claim, [];
            key_rows_a_row_is_retired_once => cases::key_rows::a_row_is_retired_once, [];
            key_rows_a_spare_only_retire_leaves_other_rows => cases::key_rows::a_spare_only_retire_leaves_other_rows, [];
            key_rows_a_wrapped_key_is_replaced_over_the_bytes_that_were_read => cases::key_rows::a_wrapped_key_is_replaced_over_the_bytes_that_were_read, [];
            key_rows_run_limit_keys_are_sealed_again_only_when_sealed => cases::key_rows::run_limit_keys_are_sealed_again_only_when_sealed, [];
            key_rows_each_tenant_keeps_its_rows => cases::key_rows::each_tenant_keeps_its_rows, [];
            key_rows_a_second_handle_sees_them => cases::key_rows::a_second_handle_sees_them, [SecondHandle];
            key_rows_the_sealing_time_of_values_is_each_tenants_own => cases::key_rows::the_sealing_time_of_values_is_each_tenants_own, [];
            key_rows_a_row_not_of_the_stored_form_is_a_store_error => cases::key_rows::a_row_not_of_the_stored_form_is_a_store_error, [RawKeyRows];
            // The delegated token keys (ADR-0041 section 2).
            delegated_keys_insert_and_read_back => cases::delegated_keys::insert_and_read_back, [];
            delegated_keys_the_rows_in_force_by_time_and_in_order => cases::delegated_keys::the_rows_in_force_by_time_and_in_order, [];
            delegated_keys_a_withdrawal_takes_every_row_in_force_once => cases::delegated_keys::a_withdrawal_takes_every_row_in_force_once, [];
            delegated_keys_each_tenant_keeps_its_rows => cases::delegated_keys::each_tenant_keeps_its_rows, [];
            delegated_keys_a_retired_name_keeps_none_in_force => cases::delegated_keys::a_retired_name_keeps_none_in_force, [];
            delegated_keys_a_second_handle_sees_them => cases::delegated_keys::a_second_handle_sees_them, [SecondHandle];
            delegated_keys_a_row_that_does_not_check_is_a_store_error => cases::delegated_keys::a_row_that_does_not_check_is_a_store_error, [RawKeyRows];
            // The key history (`docs/design/kms-signer-plan.md`, PR 4a).
            key_history_add_and_read_back => cases::key_history::add_and_read_back, [];
            key_history_each_tenant_keeps_its_rows => cases::key_history::each_tenant_keeps_its_rows, [];
            key_history_two_writers_at_once_leave_no_gap => cases::key_history::two_writers_at_once_leave_no_gap, [];
            key_history_a_history_past_its_bound_is_an_error => cases::key_history::a_history_past_its_bound_is_an_error, [RawKeyRows];
            key_history_a_history_changed_behind_the_store_is_an_error => cases::key_history::a_history_changed_behind_the_store_is_an_error, [RawKeyRows];
            key_history_the_log_names_the_keys_of_what_it_retains => cases::key_history::the_log_names_the_keys_of_what_it_retains, [SignedLog];
            key_history_the_edges_of_a_prune_name_their_keys => cases::key_history::the_edges_of_a_prune_name_their_keys, [SignedLog];
            key_history_the_chains_of_the_tenants_count_as_signing_kids_counts_them => cases::key_history::the_chains_of_the_tenants_count_as_signing_kids_counts_them, [SignedLog];
            key_history_the_default_answer_takes_a_tenants_anchor_and_not_the_platforms_chain => cases::key_history::the_default_answer_takes_a_tenants_anchor_and_not_the_platforms_chain, [SignedLog];
            // The connections of users at tools (ADR-0046 section 8).
            user_connections_a_store_without_keys_keeps_none => cases::user_connections::a_store_without_keys_keeps_none, [];
            user_connections_a_sign_in_is_kept_and_read_back => cases::user_connections::a_sign_in_is_kept_and_read_back, [Sealing];
            user_connections_the_widest_values_are_kept => cases::user_connections::the_widest_values_are_kept, [Sealing];
            user_connections_a_change_takes_the_version => cases::user_connections::a_change_takes_the_version, [Sealing];
            user_connections_nothing_is_changed_once_a_sign_in_is_needed => cases::user_connections::nothing_is_changed_once_a_sign_in_is_needed, [Sealing];
            user_connections_each_tenant_provider_and_user_is_its_own => cases::user_connections::each_tenant_provider_and_user_is_its_own, [Sealing];
            user_connections_a_users_connections_are_deleted_at_every_provider => cases::user_connections::a_users_connections_are_deleted_at_every_provider, [Sealing];
            user_connections_a_providers_connections_are_deleted_in_steps => cases::user_connections::a_providers_connections_are_deleted_in_steps, [Sealing];
            user_connections_a_users_own_list_has_each_provider_once => cases::user_connections::a_users_own_list_has_each_provider_once, [Sealing];
            user_connections_a_list_goes_page_by_page => cases::user_connections::a_list_goes_page_by_page, [Sealing];
            user_connections_the_platform_and_unknown_forms_are_refused => cases::user_connections::the_platform_and_unknown_forms_are_refused, [Sealing];
            user_connections_a_second_handle_sees_them => cases::user_connections::a_second_handle_sees_them, [Sealing, SecondHandle];
            user_connections_of_two_changes_of_one_version_one_is_made => cases::user_connections::of_two_changes_of_one_version_one_is_made, [Sealing, SecondHandle];
            user_connections_two_sign_ins_at_the_same_time_leave_one => cases::user_connections::two_sign_ins_at_the_same_time_leave_one, [Sealing, SecondHandle];
            user_connections_a_deletion_beside_sign_ins_leaves_a_whole_one_or_none => cases::user_connections::a_deletion_beside_sign_ins_leaves_a_whole_one_or_none, [Sealing, SecondHandle];
            // The DPoP restart fence's node marker (beside the plan's items: a trait method of
            // every server store).
            node_marker_never_goes_back => cases::node_marker::never_goes_back, [NodeMarker];
            node_marker_a_second_handle_sees_it => cases::node_marker::a_second_handle_sees_it, [NodeMarker, SecondHandle];
        }
    };
}

/// One `#[test]` per case for a backend.
macro_rules! backend_tests {
    ($module:ident, $factory:expr ; $($name:ident => $f:path, [$($cap:ident),*];)*) => {
        mod $module {
            use super::*;
            $(
                #[test]
                fn $name() {
                    run(
                        &$factory,
                        &Case { name: stringify!($name), needs: &[$(Cap::$cap),*], run: $f },
                    );
                }
            )*
        }
    };
}

/// Every case, for the run-time loop of the Postgres backend and for the check of the skip
/// list.
macro_rules! case_table {
    ( ; $($name:ident => $f:path, [$($cap:ident),*];)*) => {
        pub const CASES: &[Case] = &[
            $( Case { name: stringify!($name), needs: &[$(Cap::$cap),*], run: $f }, )*
        ];
    };
}

with_cases!(backend_tests memory, factory::Memory);
with_cases!(backend_tests sqlite, factory::Sqlite);
with_cases!(backend_tests sqlite_memory, factory::SqliteMemory);
// Every case again for a second tenant, on a database whose default tenant holds rows of its
// own (multi-tenancy plan, PR 3). The Postgres backend makes the same second run
// (`postgres.rs`).
with_cases!(backend_tests memory_other_tenant, factory::OtherTenant(factory::Memory));
with_cases!(backend_tests sqlite_other_tenant, factory::OtherTenant(factory::Sqlite));
with_cases!(backend_tests sqlite_memory_other_tenant, factory::OtherTenant(factory::SqliteMemory));
// And again, both runs, with every value of both tenants sealed under customer-held keys
// (ADR-0040 section 6). The Postgres backend makes the same runs.
with_cases!(backend_tests sqlite_sealed, factory::Sealed(factory::Sqlite));
with_cases!(backend_tests sqlite_memory_sealed, factory::Sealed(factory::SqliteMemory));
with_cases!(backend_tests sqlite_sealed_other_tenant, factory::OtherTenant(factory::Sealed(factory::Sqlite)));
with_cases!(backend_tests sqlite_memory_sealed_other_tenant, factory::OtherTenant(factory::Sealed(factory::SqliteMemory)));
with_cases!(case_table);

/// `run` runs the case it is given: a case that fails fails through `run`, on every backend
/// here, and a listed skip does not run its body. Without this, a `run` that ran nothing would
/// pass every case.
#[test]
fn run_executes_the_case() {
    fn canary(_: &dyn Factory) {
        panic!("canary ran");
    }
    let factories: [&dyn Factory; 4] = [
        &factory::Memory,
        &factory::Sqlite,
        &factory::SqliteMemory,
        &factory::OtherTenant(factory::Sqlite),
    ];
    for f in factories {
        let case = Case {
            name: "canary",
            needs: &[],
            run: canary,
        };
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(f, &case)));
        let msg = out.expect_err("the canary must run and fail");
        assert_eq!(
            msg.downcast_ref::<&str>(),
            Some(&"canary ran"),
            "{}",
            f.name()
        );
    }
    // A case listed as skipped on memory, given the canary's body: it is not run.
    let listed = Case {
        name: "pending_records_drained_and_refused_at_the_bound",
        needs: &[Cap::PendingRecords],
        run: canary,
    };
    run(&factory::Memory, &listed);
    // The same needs, unlisted: refused, not skipped quietly.
    let unlisted = Case {
        name: "canary",
        needs: &[Cap::PendingRecords],
        run: canary,
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(&factory::Memory, &unlisted)
    }));
    let msg = out.expect_err("an unlisted skip must fail");
    let msg = msg.downcast_ref::<String>().expect("a formatted message");
    assert!(msg.contains("skips.rs does not list it"), "{msg}");
}

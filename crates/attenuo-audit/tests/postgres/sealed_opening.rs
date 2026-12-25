//! The Postgres store's signer, and its prune, open the sealed entries a checkpoint would cover
//! (ADR-0040 section 2): the checks every store passes (`common/opening.rs`,
//! `common/pruning.rs`). So are its archives (`common/archives.rs`).

use std::sync::Arc;

use attenuo_audit::{AuditError, ChainRef, KeyRowsIn, PostgresAudit};
use attenuo_token::Issuer;

use crate::audit::{issuer, log, signed, sql};
use crate::common::archives::{
    a_copy_of_an_archived_record_is_found, a_lowered_reader_version_writes_no_archive,
    an_archive_has_the_format_of_its_rows,
};
use crate::common::imported::{
    a_changed_form_is_not_followed, a_store_judges_the_golden_file, an_imported_chain_is_pruned,
    an_imported_chain_starts_its_own_encryption, another_record_after_the_source_latches, Rows,
    WHOLE,
};
use crate::common::opening::{
    a_checkpoint_waits_for_the_keys, a_clear_entry_after_encryption_began_is_found,
    a_foreign_entry_latches_the_signer, a_sealed_chain_grows_past_its_bound,
    a_signer_waits_for_its_sealing, beginnings, sealed_entries_are_opened_and_signed, Foreign,
};
use crate::common::pruning::{
    a_prune_after_encryption_began_latches, a_prune_below_the_keys_copies_nothing,
    a_prune_not_made_writes_nothing, a_prune_opens_what_came_since,
    a_prune_over_a_foreign_entry_latches, a_prune_the_guards_answer_asks_for_no_key,
    a_sealed_chain_is_pruned, a_sealed_chain_is_pruned_under_load,
    a_signer_goes_on_after_the_prune_of_another_handle, prunes_on_a_chain_with_no_signer,
    the_record_of_a_rewrap_vouches_for_no_key, the_records_of_an_outage_vouch_for_no_key,
};
use crate::common::sealed::{encrypted, sealing_of, Sealed};

use crate::customer_keys::{entry_row, lit, EPOCH};
use crate::sealed_writer::raise_gate;
use crate::tenant_chain::ready;
use crate::Schema;

/// Run `f` on a schema whose default chain and tenant `acme` are encrypted, with a checkpoint
/// every `every` entries (0: when asked for only).
fn check(test: &str, every: u64, f: impl FnOnce(&Schema, &Issuer, &Sealed<PostgresAudit>)) {
    let Some(schema) = ready(test) else {
        return;
    };
    raise_gate(&schema);
    let issuer = issuer();
    let log = Arc::new(signed(&schema, &issuer, every));
    let sealing = sealing_of(&log, &schema.admin as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    f(&schema, &issuer, &Sealed { log, sealing });
}

#[test]
fn sealed_entries_are_opened_once_and_signed() {
    let test = "sealed_entries_are_opened_once_and_signed";
    check(test, 0, |schema, issuer, s| {
        sealed_entries_are_opened_and_signed(s, || signed(schema, issuer, 0));
    });
}

#[test]
fn a_checkpoint_waits_for_keys_that_cannot_be_had() {
    let test = "a_checkpoint_waits_for_keys_that_cannot_be_had";
    check(test, 0, |_, _, s| a_checkpoint_waits_for_the_keys(s));
}

#[test]
fn a_sealed_chain_grows_past_its_bound_of_unsigned_entries() {
    let test = "a_sealed_chain_grows_past_its_bound_of_unsigned_entries";
    check(test, 5, |_, _, s| a_sealed_chain_grows_past_its_bound(s, 5));
}

#[test]
fn an_entry_of_another_writer_latches_the_signer() {
    let test = "an_entry_of_another_writer_latches_the_signer";
    for t in encrypted() {
        for foreign in [Foreign::Forged, Foreign::Clear, Foreign::Keys] {
            check(test, 0, |schema, issuer, s| {
                let next = || signed(schema, issuer, 0);
                a_foreign_entry_latches_the_signer(s, &t, foreign, || log(schema), next);
            });
        }
    }
}

#[test]
fn a_clear_entry_after_encryption_began_is_a_break() {
    let test = "a_clear_entry_after_encryption_began_is_a_break";
    for (t, begins, from_checkpoint) in beginnings() {
        check(test, 0, |schema, issuer, s| {
            a_clear_entry_after_encryption_began_is_found(
                s,
                &t,
                begins,
                from_checkpoint,
                || log(schema),
                || signed(schema, issuer, 0),
            );
        });
    }
}

#[test]
fn a_prune_after_encryption_began_is_not_made() {
    let test = "a_prune_after_encryption_began_is_not_made";
    for (t, begins, from_checkpoint) in beginnings() {
        if from_checkpoint {
            check(test, 0, |schema, _, s| {
                a_prune_after_encryption_began_latches(s, &t, begins, || log(schema));
            });
        }
    }
}

#[test]
fn a_signer_waits_for_the_sealing_of_its_log() {
    let test = "a_signer_waits_for_the_sealing_of_its_log";
    check(test, 0, |schema, issuer, s| {
        a_signer_waits_for_its_sealing(s, || signed(schema, issuer, 4));
    });
}

#[test]
fn a_sealed_chain_is_pruned_and_goes_on() {
    let test = "a_sealed_chain_is_pruned_and_goes_on";
    check(test, 0, |schema, issuer, s| {
        a_sealed_chain_is_pruned(s, || signed(schema, issuer, 0));
    });
}

#[test]
fn a_prune_below_the_records_of_the_keys_copies_nothing() {
    let test = "a_prune_below_the_records_of_the_keys_copies_nothing";
    check(test, 0, |schema, issuer, s| {
        a_clear_start(s, schema, issuer);
        a_prune_below_the_keys_copies_nothing(s);
    });
}

/// Four clear entries of each encrypted chain, the last one signed, by a handle with no keys.
fn a_clear_start(
    s: &Sealed<PostgresAudit>,
    schema: &Schema,
    issuer: &Issuer,
) -> Sealed<PostgresAudit> {
    let clear = Sealed {
        log: Arc::new(signed(schema, issuer, 0)),
        sealing: s.sealing.clone(),
    };
    for t in encrypted() {
        clear.append_all(&t, 0..4);
        clear.checkpoint(&t).unwrap();
    }
    clear
}

#[test]
fn an_archive_has_the_format_of_its_rows_and_is_made_again_the_same() {
    let test = "an_archive_has_the_format_of_its_rows_and_is_made_again_the_same";
    check(test, 0, |schema, issuer, s| {
        let clear = a_clear_start(s, schema, issuer);
        an_archive_has_the_format_of_its_rows(s, &clear, issuer);
    });
}

#[test]
fn a_copy_of_an_archived_record_is_found_with_the_archive() {
    let test = "a_copy_of_an_archived_record_is_found_with_the_archive";
    check(test, 0, |schema, issuer, s| {
        a_copy_of_an_archived_record_is_found(s, issuer, |text| {
            // A row at the end of a chain comes with the chain's head.
            let head = match text.contains("INSERT INTO tenant_audit") {
                true => {
                    "; UPDATE tenant_audit_heads h SET (seq, entry_hash) = (SELECT seq, \
                     entry_hash FROM tenant_audit WHERE tenant = h.tenant \
                     ORDER BY seq DESC LIMIT 1) WHERE tenant = 'acme'"
                }
                false if text.contains("INSERT INTO audit") => {
                    "; UPDATE audit_head SET (seq, entry_hash) = (SELECT seq, entry_hash \
                     FROM audit ORDER BY seq DESC LIMIT 1)"
                }
                false => "",
            };
            sql(schema, &format!("{text}{head}")).unwrap();
        });
    });
}

#[test]
fn no_archive_is_written_with_a_lowered_reader_version() {
    let test = "no_archive_is_written_with_a_lowered_reader_version";
    check(test, 0, |schema, _, s| {
        a_lowered_reader_version_writes_no_archive(s, || {
            let lowered = "ALTER TABLE audit_meta DISABLE TRIGGER USER; \
                 UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'";
            sql(schema, lowered).unwrap();
        });
    });
}

#[test]
fn the_record_of_a_rewrap_is_read_apart() {
    let test = "the_record_of_a_rewrap_is_read_apart";
    check(test, 0, |_, _, s| {
        the_record_of_a_rewrap_vouches_for_no_key(s)
    });
}

#[test]
fn records_of_an_outage_vouch_for_no_key() {
    let test = "records_of_an_outage_vouch_for_no_key";
    check(test, 0, |_, _, s| {
        the_records_of_an_outage_vouch_for_no_key(s)
    });
}

#[test]
fn a_prune_that_is_not_made_writes_nothing() {
    let test = "a_prune_that_is_not_made_writes_nothing";
    check(test, 0, |_, _, s| a_prune_not_made_writes_nothing(s));
}

#[test]
fn a_prune_over_an_entry_of_another_writer_latches() {
    let test = "a_prune_over_an_entry_of_another_writer_latches";
    for t in encrypted() {
        for foreign in [Foreign::Forged, Foreign::Clear, Foreign::Keys] {
            check(test, 0, |schema, _, s| {
                a_prune_over_a_foreign_entry_latches(s, &t, foreign, || log(schema));
            });
        }
    }
}

#[test]
fn a_signer_goes_on_after_another_handles_prune() {
    let test = "a_signer_goes_on_after_another_handles_prune";
    check(test, 0, |schema, issuer, s| {
        a_signer_goes_on_after_the_prune_of_another_handle(s, || signed(schema, issuer, 0));
    });
}

#[test]
fn a_prune_that_a_guard_refuses_asks_for_no_key() {
    let test = "a_prune_that_a_guard_refuses_asks_for_no_key";
    check(test, 0, |schema, issuer, s| {
        a_prune_the_guards_answer_asks_for_no_key(s, || signed(schema, issuer, 0));
    });
}

/// The guards answer first where nothing signs too. Here that is the anchor made with the store's
/// key, which the handle does not trust for a chain that must have a key of its own.
#[test]
fn a_chain_with_no_signer_gets_the_guards_answer() {
    let test = "a_chain_with_no_signer_gets_the_guards_answer";
    check(test, 0, |_, _, s| {
        for made in prunes_on_a_chain_with_no_signer(s).into_iter().flatten() {
            let Err(AuditError::Storage(why)) = &made else {
                panic!("{made:?}");
            };
            assert!(why.contains("does not verify"), "{why}");
        }
    });
}

#[test]
fn a_prune_opens_what_came_since_its_last_look() {
    let test = "a_prune_opens_what_came_since_its_last_look";
    for t in encrypted() {
        check(test, 0, |schema, _, s| {
            a_prune_opens_what_came_since(s, &t, Some(log(schema)));
        });
        check(test, 0, |_, _, s| {
            a_prune_opens_what_came_since(s, &t, None)
        });
    }
}

#[test]
fn a_sealed_chain_is_pruned_while_it_grows() {
    let test = "a_sealed_chain_is_pruned_while_it_grows";
    check(test, 0, |_, _, s| a_sealed_chain_is_pruned_under_load(s));
}

/// Put the rows of an imported chain into the schema, past its triggers, which refuse a sealed
/// row whose key it does not hold.
fn plant(schema: &Schema, rows: &Rows) {
    let meta = rows.chain.meta();
    let head = rows.entries.last().unwrap();
    let mut stmts = vec![
        "SET LOCAL session_replication_role = replica".to_owned(),
        format!(
            "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
             VALUES ('acme', {}, {}, {})",
            meta.genesis_version(),
            meta.v2_from_seq(),
            meta.base_seq()
        ),
        format!(
            "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
             VALUES ('acme', {}, {}, {EPOCH})",
            head.seq,
            lit(&head.entry_hash)
        ),
        format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', {})",
            lit(&rows.marker)
        ),
    ];
    stmts.extend(rows.entries.iter().map(|e| entry_row(Some("acme"), e)));
    stmts.extend(rows.anchor.iter().map(|a| {
        format!(
            "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, archive_sha256, at, kid, signature, state) \
             VALUES ('acme', {}, {}, {}, {}, {}, {}, {}, {}, 'done')",
            a.through_seq,
            lit(&a.through_hash),
            a.prune_seq,
            lit(&a.prune_entry_hash),
            lit(a.archive_sha256.as_ref().unwrap()),
            lit(&a.at),
            lit(&a.kid),
            lit(&a.signature)
        )
    }));
    stmts.extend(rows.checkpoints.iter().map(|cp| {
        format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('acme', {}, {}, {}, {}, {})",
            cp.seq,
            lit(&cp.head_hash),
            lit(&cp.at),
            lit(&cp.kid),
            lit(&cp.signature)
        )
    }));
    stmts.push("SET LOCAL session_replication_role = origin".into());
    sql(schema, &stmts.join("; ")).unwrap();
}

/// Write the `chain_meta` row of `acme` for `chain`, and the marker of an import, over what the
/// schema has, past its triggers, as only its owner can.
fn write_form(schema: &Schema, chain: &ChainRef, marker: &str) {
    let meta = chain.meta();
    let stmts = [
        "SET LOCAL session_replication_role = replica".to_owned(),
        format!(
            "UPDATE chain_meta SET genesis_version = {}, v2_from_seq = {}, base_seq = {} \
             WHERE tenant = 'acme'",
            meta.genesis_version(),
            meta.v2_from_seq(),
            meta.base_seq()
        ),
        "DELETE FROM audit_meta WHERE key = 'tenant_import:acme'".into(),
        format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', {})",
            lit(marker)
        ),
        "SET LOCAL session_replication_role = origin".into(),
    ];
    sql(schema, &stmts.join("; ")).unwrap();
}

#[test]
fn a_chain_whose_stored_form_was_changed_is_not_signed() {
    let test = "a_chain_whose_stored_form_was_changed_is_not_signed";
    check(test, 0, |schema, issuer, s| {
        a_changed_form_is_not_followed(
            s,
            |chain, marker| write_form(schema, chain, marker),
            || log(schema),
            || signed(schema, issuer, 0),
        );
    });
}

/// Every whole golden file of an imported chain, walked in a store as it is in a file.
#[test]
fn the_golden_imported_chains_are_judged_in_a_store() {
    let test = "the_golden_imported_chains_are_judged_in_a_store";
    for case in WHOLE {
        check(test, 0, |schema, _, s| {
            a_store_judges_the_golden_file(s, case, |rows| plant(schema, rows));
        });
    }
}

#[test]
fn an_imported_chain_of_an_encrypted_source_goes_on() {
    let test = "an_imported_chain_of_an_encrypted_source_goes_on";
    for source in ["imported-sealed.jsonl", "imported-pruned-source.jsonl"] {
        for from_checkpoint in [false, true] {
            check(test, 0, |schema, issuer, s| {
                an_imported_chain_starts_its_own_encryption(
                    s,
                    source,
                    from_checkpoint,
                    |rows| plant(schema, rows),
                    || log(schema),
                    || signed(schema, issuer, 0),
                );
            });
        }
    }
}

#[test]
fn another_record_after_an_encrypted_source_latches_the_signer() {
    let test = "another_record_after_an_encrypted_source_latches_the_signer";
    check(test, 0, |schema, _, s| {
        another_record_after_the_source_latches(s, |rows| plant(schema, rows));
    });
}

#[test]
fn an_imported_chain_of_an_encrypted_source_is_pruned() {
    let test = "an_imported_chain_of_an_encrypted_source_is_pruned";
    check(test, 0, |schema, issuer, s| {
        an_imported_chain_is_pruned(
            s,
            |rows| plant(schema, rows),
            || log(schema),
            || signed(schema, issuer, 0),
        );
    });
}

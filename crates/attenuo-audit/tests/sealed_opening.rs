//! The SQLite store's signer, and its prune, open the sealed entries a checkpoint would cover
//! (ADR-0040 section 2): the shared checks of `common/opening.rs` and `common/pruning.rs`, and
//! what a writer of the file can change. So are its archives (`common/archives.rs`).

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_audit::record_seal::testing::TestRecordSealing;
use attenuo_audit::record_seal::{RecordSealer, RecordSealing};
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, ChainRef, CommitFault, KeyRowsIn, SqliteAudit,
    SqliteLeaseStore,
};
use attenuo_core::TenantId;
use attenuo_token::{Issuer, IssuerConfig};
use common::archives::{
    a_copy_of_an_archived_record_is_found, a_lowered_reader_version_writes_no_archive,
    an_archive_has_the_format_of_its_rows,
};
use common::imported::{
    a_changed_form_is_not_followed, a_store_judges_the_golden_file, an_imported_chain_is_pruned,
    an_imported_chain_starts_its_own_encryption, another_record_after_the_source_latches, Rows,
    WHOLE,
};
use common::opening::{
    a_caller_is_answered_when_its_part_is_signed, a_checkpoint_waits_for_the_keys,
    a_clear_entry_after_encryption_began_is_found, a_foreign_entry_latches_the_signer,
    a_key_service_that_hangs_holds_up_its_own_chain, a_log_that_closes_waits_for_keys_for_a_while,
    a_sealed_chain_grows_past_its_bound, a_signer_waits_for_its_sealing, beginnings,
    many_encrypted, more_chains_wait_than_there_are_threads, other_keys, reopened,
    sealed_entries_are_opened_and_signed, Foreign,
};
use common::pruning::{
    a_prune_after_encryption_began_latches, a_prune_below_the_keys_copies_nothing,
    a_prune_not_made_writes_nothing, a_prune_opens_what_came_since,
    a_prune_over_a_foreign_entry_latches, a_prune_the_guards_answer_asks_for_no_key,
    a_sealed_chain_is_pruned, a_sealed_chain_is_pruned_under_load,
    a_signer_goes_on_after_the_prune_of_another_handle, prunes_on_a_chain_with_no_signer,
    the_record_of_a_rewrap_vouches_for_no_key, the_records_of_an_outage_vouch_for_no_key,
};
use common::record;
use common::sealed::{encrypted, sealing_for, Sealed, PLAIN};
use rusqlite::{params, Connection};

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

/// A handle on the file whose checkpoints are signed when asked for only.
fn signed(path: &Path, issuer: &Issuer) -> SqliteAudit {
    let log = SqliteAudit::open(path).unwrap();
    log.with_checkpointing(issuer.detached_signer(), 0)
}

/// Run `check` on a store file whose default chain and tenant `acme` are encrypted.
fn on_file(check: impl FnOnce(&Sealed<SqliteAudit>, &Path, &Issuer)) {
    on_file_every(0, check);
}

/// As [`on_file`], with a checkpoint every `every` entries too.
fn on_file_every(every: u64, check: impl FnOnce(&Sealed<SqliteAudit>, &Path, &Issuer)) {
    on_file_of(&encrypted(), every, |s, path, issuer| {
        check(&s, path, issuer)
    });
}

/// As [`on_file_every`], with the chains of `tenants` encrypted.
fn on_file_of(
    tenants: &[TenantId],
    every: u64,
    check: impl FnOnce(Sealed<SqliteAudit>, &Path, &Issuer),
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let issuer = issuer();
    let log = SqliteAudit::open(&path).unwrap();
    let log = Arc::new(log.with_checkpointing(issuer.detached_signer(), every));
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let sealing = sealing_for(tenants, &log, &rows as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    check(Sealed { log, sealing }, &path, &issuer);
}

#[test]
fn sealed_entries_are_opened_once_and_signed() {
    on_file(|s, path, issuer| sealed_entries_are_opened_and_signed(s, || signed(path, issuer)));
}

#[test]
fn a_checkpoint_waits_for_keys_that_cannot_be_had() {
    on_file(|s, _, _| a_checkpoint_waits_for_the_keys(s));
}

#[test]
fn a_key_service_that_hangs_holds_up_no_other_chain() {
    on_file(|s, _, _| {
        a_key_service_that_hangs_holds_up_its_own_chain(s, |log| log.signer_stats().failing);
    });
}

#[test]
fn a_chain_waits_for_a_thread_when_more_key_services_hang() {
    on_file_of(&many_encrypted(), 5, |s, _, _| {
        more_chains_wait_than_there_are_threads(&s, 5);
    });
}

#[test]
fn a_log_that_closes_signs_what_has_its_keys_in_time() {
    on_file_of(&encrypted(), 5, |s, path, issuer| {
        a_log_that_closes_waits_for_keys_for_a_while(s, 5, || {
            let log = SqliteAudit::open(path).unwrap();
            log.with_checkpointing(issuer.detached_signer(), 5)
        });
    });
}

#[test]
fn an_entry_of_another_writer_latches_the_signer() {
    for t in encrypted() {
        for foreign in [Foreign::Forged, Foreign::Clear, Foreign::Keys] {
            on_file(|s, path, issuer| {
                let open = || SqliteAudit::open(path).unwrap();
                a_foreign_entry_latches_the_signer(s, &t, foreign, open, || signed(path, issuer));
            });
        }
    }
}

#[test]
fn a_sealed_chain_grows_past_its_bound_of_unsigned_entries() {
    on_file_every(5, |s, _, _| a_sealed_chain_grows_past_its_bound(s, 5));
}

#[test]
fn a_caller_is_answered_when_what_it_asked_for_is_signed() {
    on_file_every(2, |s, _, _| a_caller_is_answered_when_its_part_is_signed(s));
}

#[test]
fn a_signer_waits_for_the_sealing_of_its_log() {
    on_file(|s, path, issuer| {
        a_signer_waits_for_its_sealing(s, || {
            let log = SqliteAudit::open(path).unwrap();
            log.with_checkpointing(issuer.detached_signer(), 4)
        });
    });
}

#[test]
fn a_sealed_chain_is_pruned_and_goes_on() {
    on_file(|s, path, issuer| a_sealed_chain_is_pruned(s, || signed(path, issuer)));
}

#[test]
fn a_prune_below_the_records_of_the_keys_copies_nothing() {
    on_file(|s, path, issuer| {
        a_clear_start(s, path, issuer);
        a_prune_below_the_keys_copies_nothing(s);
    });
}

/// Four clear entries of each encrypted chain, the last one signed, by a handle with no keys.
fn a_clear_start(s: &Sealed<SqliteAudit>, path: &Path, issuer: &Issuer) -> Sealed<SqliteAudit> {
    let clear = Sealed {
        log: Arc::new(signed(path, issuer)),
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
    on_file(|s, path, issuer| {
        let clear = a_clear_start(s, path, issuer);
        an_archive_has_the_format_of_its_rows(s, &clear, issuer);
    });
}

#[test]
fn a_copy_of_an_archived_record_is_found_with_the_archive() {
    on_file(|s, path, issuer| {
        let conn = Connection::open(path).unwrap();
        a_copy_of_an_archived_record_is_found(s, issuer, |sql| conn.execute_batch(sql).unwrap());
    });
}

#[test]
fn no_archive_is_written_with_a_lowered_reader_version() {
    on_file(|s, path, _| {
        a_lowered_reader_version_writes_no_archive(s, || {
            let conn = Connection::open(path).unwrap();
            drop_triggers(&conn);
            let sql = "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'";
            conn.execute_batch(sql).unwrap();
        });
    });
}

#[test]
fn a_clear_entry_after_encryption_began_is_a_break() {
    for (t, begins, from_checkpoint) in beginnings() {
        on_file(|s, path, issuer| {
            a_clear_entry_after_encryption_began_is_found(
                s,
                &t,
                begins,
                from_checkpoint,
                || SqliteAudit::open(path).unwrap(),
                || signed(path, issuer),
            );
        });
    }
}

#[test]
fn a_prune_after_encryption_began_is_not_made() {
    for (t, begins, from_checkpoint) in beginnings() {
        if from_checkpoint {
            on_file(|s, path, _| {
                a_prune_after_encryption_began_latches(s, &t, begins, || {
                    SqliteAudit::open(path).unwrap()
                });
            });
        }
    }
}

/// A sealed entry a long way back in the range is found too, and none before the range is.
#[test]
fn a_sealed_entry_under_many_clear_ones_is_found() {
    const MANY: usize = 10_100;
    on_file(|s, path, _| {
        for t in encrypted() {
            s.append(&t, record(0), PLAIN).unwrap();
            let clear = Sealed {
                log: Arc::new(SqliteAudit::open(path).unwrap()),
                sealing: s.sealing.clone(),
            };
            clear.append_all(&t, 0..MANY);
            let head = MANY as u64 + 3;
            let holds = |from, to| match t.is_default() {
                true => clear.log.holds_sealed(from, to).unwrap(),
                false => clear.log.chain_holds_sealed(&t, from, to).unwrap(),
            };
            assert!(
                holds(1, head) && holds(3, head) && holds(3, u64::MAX),
                "{t}"
            );
            assert!(!holds(4, head) && !holds(1, 2) && !holds(4, 20), "{t}");
        }
    });
}

#[test]
fn the_record_of_a_rewrap_is_read_apart() {
    on_file(|s, _, _| the_record_of_a_rewrap_vouches_for_no_key(s));
}

#[test]
fn records_of_an_outage_vouch_for_no_key() {
    on_file(|s, _, _| the_records_of_an_outage_vouch_for_no_key(s));
}

#[test]
fn a_prune_that_is_not_made_writes_nothing() {
    on_file(|s, _, _| a_prune_not_made_writes_nothing(s));
}

#[test]
fn a_prune_over_an_entry_of_another_writer_latches() {
    for t in encrypted() {
        for foreign in [Foreign::Forged, Foreign::Clear, Foreign::Keys] {
            on_file(|s, path, _| {
                a_prune_over_a_foreign_entry_latches(s, &t, foreign, || {
                    SqliteAudit::open(path).unwrap()
                });
            });
        }
    }
}

#[test]
fn a_signer_goes_on_after_another_handles_prune() {
    on_file(|s, path, issuer| {
        a_signer_goes_on_after_the_prune_of_another_handle(s, || signed(path, issuer));
    });
}

#[test]
fn a_prune_that_a_guard_refuses_asks_for_no_key() {
    on_file(|s, path, issuer| {
        a_prune_the_guards_answer_asks_for_no_key(s, || signed(path, issuer));
    });
}

/// The guards answer first where nothing signs too: a prune made already is told, and the reason
/// of a refusal.
#[test]
fn a_chain_with_no_signer_gets_the_guards_answer() {
    on_file(|s, _, _| {
        for [again, below, new] in prunes_on_a_chain_with_no_signer(s) {
            assert!(again.unwrap().already);
            assert!(
                matches!(below, Err(AuditError::PruneRefused { .. })),
                "{below:?}"
            );
            assert!(
                matches!(new, Err(AuditError::NoCheckpointSigner)),
                "{new:?}"
            );
        }
    });
}

/// A record in the clear after a signed sealed one latches the next handle too, whatever the
/// file says its reader version is.
#[test]
fn a_lowered_reader_version_hides_no_sealed_entry_from_the_signer() {
    for t in encrypted() {
        on_file(|s, path, issuer| {
            s.append_all(&t, 0..3);
            let opened = s.checkpoint(&t).unwrap().seq;
            let clear = Sealed {
                log: Arc::new(SqliteAudit::open(path).unwrap()),
                sealing: s.sealing.clone(),
            };
            clear.append(&t, record(10), PLAIN).unwrap();
            let conn = Connection::open(path).unwrap();
            drop_triggers(&conn);
            let next = reopened(signed(path, issuer), &s.sealing);
            conn.execute_batch(
                "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
            )
            .unwrap();
            let e = next.checkpoint(&t).unwrap_err();
            assert!(
                matches!(e, AuditError::SignerLatched { seq } if seq == opened + 1),
                "{t}: {e}"
            );
        });
    }
}

/// Put the rows of an imported chain into the file. Its triggers refuse a sealed row whose key it
/// does not hold, so they are off meanwhile.
fn plant(path: &Path, rows: &Rows) {
    let conn = Connection::open(path).unwrap();
    let triggers: Vec<String> = conn
        .prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    drop_triggers(&conn);
    let meta = rows.chain.meta();
    conn.execute(
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash, base_seq) \
         VALUES ('acme', ?1, ?2, ?3, ?4)",
        params![
            meta.genesis_version(),
            meta.v2_from_seq() as i64,
            rows.chain.genesis_hash(),
            meta.base_seq() as i64
        ],
    )
    .unwrap();
    for e in &rows.entries {
        common::rows::insert(&conn, Some("acme"), e).unwrap();
    }
    if let Some(a) = &rows.anchor {
        conn.execute(
            "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, archive_sha256, at, kid, signature, state) \
             VALUES ('acme', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'done')",
            params![
                a.through_seq as i64,
                a.through_hash,
                a.prune_seq as i64,
                a.prune_entry_hash,
                a.archive_sha256,
                a.at,
                a.kid,
                a.signature
            ],
        )
        .unwrap();
    }
    for cp in &rows.checkpoints {
        conn.execute(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('acme', ?1, ?2, ?3, ?4, ?5)",
            params![cp.seq as i64, cp.head_hash, cp.at, cp.kid, cp.signature],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', ?1)",
        [&rows.marker],
    )
    .unwrap();
    for sql in triggers {
        conn.execute_batch(&sql).unwrap();
    }
}

/// Write the `chain_meta` row of `acme` for `chain`, and the marker of an import, over what the file
/// has, as someone who can write it could. Its triggers stay off.
fn write_form(path: &Path, chain: &ChainRef, marker: &str) {
    let conn = Connection::open(path).unwrap();
    drop_triggers(&conn);
    let meta = chain.meta();
    let changed = conn
        .execute(
            "UPDATE chain_meta SET genesis_version = ?1, v2_from_seq = ?2, genesis_hash = ?3, \
             base_seq = ?4 WHERE tenant = 'acme'",
            params![
                meta.genesis_version(),
                meta.v2_from_seq() as i64,
                chain.genesis_hash(),
                meta.base_seq() as i64
            ],
        )
        .unwrap();
    assert_eq!(changed, 1);
    conn.execute(
        "INSERT OR REPLACE INTO audit_meta (key, value) VALUES ('tenant_import:acme', ?1)",
        [marker],
    )
    .unwrap();
}

#[test]
fn a_chain_whose_stored_form_was_changed_is_not_signed() {
    on_file(|s, path, issuer| {
        a_changed_form_is_not_followed(
            s,
            |chain, marker| write_form(path, chain, marker),
            || SqliteAudit::open(path).unwrap(),
            || signed(path, issuer),
        );
    });
}

/// Every whole golden file of an imported chain, walked in a store as it is in a file.
#[test]
fn the_golden_imported_chains_are_judged_in_a_store() {
    for case in WHOLE {
        on_file(|s, path, _| a_store_judges_the_golden_file(s, case, |rows| plant(path, rows)));
    }
}

#[test]
fn an_imported_chain_of_an_encrypted_source_goes_on() {
    for source in ["imported-sealed.jsonl", "imported-pruned-source.jsonl"] {
        for from_checkpoint in [false, true] {
            on_file(|s, path, issuer| {
                an_imported_chain_starts_its_own_encryption(
                    s,
                    source,
                    from_checkpoint,
                    |rows| plant(path, rows),
                    || SqliteAudit::open(path).unwrap(),
                    || signed(path, issuer),
                );
            });
        }
    }
}

#[test]
fn another_record_after_an_encrypted_source_latches_the_signer() {
    on_file(|s, path, _| another_record_after_the_source_latches(s, |rows| plant(path, rows)));
}

#[test]
fn an_imported_chain_of_an_encrypted_source_is_pruned() {
    on_file(|s, path, issuer| {
        an_imported_chain_is_pruned(
            s,
            |rows| plant(path, rows),
            || SqliteAudit::open(path).unwrap(),
            || signed(path, issuer),
        );
    });
}

/// Drop every trigger of the file, as someone who can write it could.
fn drop_triggers(conn: &Connection) {
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for name in names {
        conn.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
    }
}

/// The row a checkpoint names, gone or damaged, hides no sealed one before it: a clear entry
/// after it still latches the signer. Nor does an anchor nobody signed, at a clear entry.
#[test]
fn a_damaged_row_under_a_checkpoint_hides_no_sealed_entry() {
    let changes = [
        "DELETE FROM {table} WHERE {row}",
        "UPDATE {table} SET tool = 'x' WHERE {row}",
        "UPDATE {table} SET tool = x'00' WHERE {row}",
        "DELETE FROM {checkpoints}; INSERT INTO {anchors}",
    ];
    for t in encrypted() {
        for change in changes {
            on_file(|s, path, issuer| {
                s.append_all(&t, 0..3);
                let opened = s.checkpoint(&t).unwrap().seq;
                let clear = Sealed {
                    log: Arc::new(SqliteAudit::open(path).unwrap()),
                    sealing: s.sealing.clone(),
                };
                clear.append_all(&t, 10..14);
                let (table, chain) = rows_of(&t, "tenant_", "audit");
                let planted = change.contains("{anchors}");
                let tenant = if t.is_default() { "" } else { "tenant, " };
                let prefix = if t.is_default() { "" } else { "tenant_" };
                // The anchor names the first clear entry, and the one after it as its record.
                let anchor = format!(
                    "{prefix}audit_anchors ({tenant}through_seq, through_hash, prune_seq, \
                     prune_entry_hash, state, at, kid, signature) \
                     SELECT {tenant}{0}, entry_hash, {1}, (SELECT entry_hash FROM {table} \
                     WHERE {chain} AND seq = {1}), 'done', '2026-12-10T09:00:00Z', 'k', 's' \
                     FROM {table} WHERE {chain} AND seq = {0}",
                    opened + 1,
                    opened + 2
                );
                let sql = change
                    .replace("{table}", &table)
                    .replace("{row}", &format!("{chain} AND seq = {opened}"))
                    .replace("{checkpoints}", &format!("{prefix}checkpoints"))
                    .replace("{anchors}", &anchor);
                let conn = Connection::open(path).unwrap();
                drop_triggers(&conn);
                conn.execute_batch(&sql).unwrap();
                let next = reopened(signed(path, issuer), &s.sealing);
                let e = next.checkpoint(&t).unwrap_err();
                let first = opened + if planted { 2 } else { 1 };
                assert!(
                    matches!(e, AuditError::SignerLatched { seq } if seq == first),
                    "{t} {change}: {e}"
                );
            });
        }
    }
}

/// A sealing that has the tenants' sealers for its first `answers` answers only.
struct Leaves {
    sealing: Arc<TestRecordSealing>,
    answers: usize,
    asked: AtomicUsize,
}

impl RecordSealing for Leaves {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        let left = self.asked.fetch_add(1, Ordering::SeqCst) < self.answers;
        left.then(|| self.sealing.tenant(tenant)).flatten()
    }
}

/// A sealer that goes away while a checkpoint is made leaves nothing signed unopened.
#[test]
fn nothing_is_signed_unopened_when_the_sealer_goes() {
    for t in encrypted() {
        on_file(|s, path, issuer| {
            s.append_all(&t, 0..2);
            let forged = other_keys(SqliteAudit::open(path).unwrap(), false);
            forged.append(&t, record(10), PLAIN).unwrap();
            for answers in 0..6 {
                let log = signed(path, issuer);
                let leaves = Leaves {
                    sealing: s.sealing.clone(),
                    answers,
                    asked: AtomicUsize::default(),
                };
                log.set_record_sealing(Arc::new(leaves)).unwrap();
                let next = Sealed {
                    log: Arc::new(log),
                    sealing: s.sealing.clone(),
                };
                let made = next.checkpoint(&t);
                assert!(made.is_err(), "{t} {answers}: {made:?}");
                assert!(s.checkpoints(&t).is_empty(), "{t} {answers}");
            }
        });
    }
}

#[test]
fn a_prune_opens_what_came_since_its_last_look() {
    for t in encrypted() {
        on_file(|s, path, _| {
            let other = SqliteAudit::open(path).unwrap();
            a_prune_opens_what_came_since(s, &t, Some(other));
        });
        on_file(|s, _, _| a_prune_opens_what_came_since(s, &t, None));
    }
}

/// When it is not known whether the copy of a key's record was written, the prune was not made,
/// and says so.
#[test]
fn a_copy_whose_commit_is_unknown_is_not_an_unknown_prune() {
    for t in encrypted() {
        on_file(|s, _, _| {
            s.append(&t, record(0), PLAIN).unwrap();
            let through = s.checkpoint(&t).unwrap().seq;
            s.append(&t, record(1), PLAIN).unwrap();
            s.log.fail_next_commit(CommitFault::ErrorAfterCommit, true);
            let e = s.prune(&t, through).unwrap_err();
            assert!(matches!(e, AuditError::Storage(_)), "{t}: {e}");
            s.prune(&t, through).unwrap();
            s.verifies(&t);
        });
    }
}

#[test]
fn a_sealed_chain_is_pruned_while_it_grows() {
    on_file(|s, _, _| a_sealed_chain_is_pruned_under_load(s));
}

/// The table and the `WHERE` of `t`'s chain.
fn rows_of(t: &attenuo_core::TenantId, prefix: &str, table: &str) -> (String, String) {
    match t.is_default() {
        true => (table.to_string(), "1".into()),
        false => (format!("{prefix}{table}"), format!("tenant = '{t}'")),
    }
}

/// With the index that keeps record ids unique gone from the file, the copy of an entry is
/// found when it is opened.
#[test]
fn a_copied_entry_latches_the_signer() {
    for t in encrypted() {
        on_file(|s, path, _| {
            let first = s.append(&t, record(0), PLAIN).unwrap();
            let mut twice = record(1);
            twice.id = first.record.id;
            assert!(s.append(&t, twice.clone(), PLAIN).is_err(), "{t}: unique");
            let conn = Connection::open(path).unwrap();
            conn.execute_batch(
                "DROP INDEX audit_record_id_idx; DROP INDEX tenant_audit_record_id_idx;",
            )
            .unwrap();
            s.append(&t, record(2), PLAIN).unwrap();
            let copy = s.append(&t, twice, PLAIN).unwrap();
            let e = s.checkpoint(&t).unwrap_err();
            // The first of the two is found first.
            assert!(
                matches!(e, AuditError::SignerLatched { seq } if seq == first.seq),
                "{t}: {e}, the copy is at {}",
                copy.seq
            );
        });
    }
}

/// A checkpoint row nobody signed covers nothing: the entries under it are opened all the same,
/// by the next handle, which has opened nothing yet.
#[test]
fn a_checkpoint_nobody_signed_covers_nothing() {
    for t in encrypted() {
        on_file(|s, path, issuer| {
            s.append(&t, record(0), PLAIN).unwrap();
            let own = s.checkpoint(&t).unwrap();
            let open = SqliteAudit::open(path).unwrap();
            let planted = other_keys(open, false)
                .append(&t, record(1), PLAIN)
                .unwrap();
            let (table, chain) = rows_of(&t, "tenant_", "checkpoints");
            let tenant = if t.is_default() { "" } else { "tenant, " };
            let conn = Connection::open(path).unwrap();
            conn.execute(
                &format!(
                    "INSERT INTO {table} ({tenant}seq, head_hash, at, kid, signature) \
                     SELECT {tenant}?1, ?2, at, kid, signature FROM {table} \
                     WHERE {chain} AND seq = ?3"
                ),
                rusqlite::params![planted.seq as i64, planted.entry_hash, own.seq as i64],
            )
            .unwrap();
            let next = reopened(signed(path, issuer), &s.sealing);
            next.append(&t, record(2), PLAIN).unwrap();
            let e = next.checkpoint(&t).unwrap_err();
            assert!(
                matches!(e, AuditError::SignerLatched { seq } if seq == planted.seq),
                "{t}: {e}"
            );
        });
    }
}

/// An entry below the head that no longer hashes or links is not signed over, and a file put
/// back as it was is signed again.
#[test]
fn a_changed_entry_under_the_head_is_not_signed_over() {
    for t in encrypted() {
        on_file(|s, path, _| {
            for i in 0..5 {
                s.append(&t, record(i), PLAIN).unwrap();
            }
            let (table, chain) = rows_of(&t, "tenant_", "audit");
            let conn = Connection::open(path).unwrap();
            conn.execute_batch(
                "DROP TRIGGER IF EXISTS audit_no_update; \
                 DROP TRIGGER IF EXISTS tenant_audit_no_update;",
            )
            .unwrap();
            for column in ["prev_hash", "entry_hash"] {
                let at = |sql: &str| sql.replace("{c}", column);
                let was: String = conn
                    .query_row(
                        &at(&format!(
                            "SELECT {{c}} FROM {table} WHERE {chain} AND seq = 4"
                        )),
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let set = |value: &str| {
                    let sql = at(&format!(
                        "UPDATE {table} SET {{c}} = ?1 WHERE {chain} AND seq = 4"
                    ));
                    assert_eq!(conn.execute(&sql, [value]).unwrap(), 1);
                };
                set(&"ab".repeat(32));
                let e = s.checkpoint(&t).unwrap_err();
                assert!(e.to_string().contains("seq 4"), "{t} {column}: {e}");
                assert!(s.checkpoints(&t).is_empty(), "{t} {column}");
                set(&was);
            }
            s.checkpoint(&t).unwrap();
        });
    }
}

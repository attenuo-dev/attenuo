//! The SQLite store writes the records of an encrypted tenant sealed (ADR-0040 sections 2 and
//! 3): the shared checks of `common/sealed.rs`, on a file and in memory, and what is the
//! file's own.

mod common;

use std::path::Path;
use std::sync::Arc;

use attenuo_audit::record_seal::testing::unavailable;
use attenuo_audit::{
    ordinary_tail_limit, single_writer_latch, slack_tail_limit, Acknowledged, AuditChainsIn,
    AuditError, AuditSink, KeyRowsIn, SingleWriterAck, SqliteAudit, SqliteLeaseStore,
    ACKNOWLEDGE_TOOL,
};
use attenuo_core::TenantId;
use common::sealed::{
    a_failed_commit_of_a_sealed_record_is_told_apart,
    a_record_that_cannot_be_sealed_is_not_written,
    a_slow_key_service_holds_no_place_of_other_tenants, acme, an_entry_gives_its_record,
    an_outage_is_recorded_in_the_clear, chains_link_under_load,
    denials_and_revocations_are_recorded_without_keys, encrypted, globex,
    records_are_sealed_after_their_keys, revocation, sealing_of,
    the_key_records_of_a_chain_are_read_back, Sealed, PLAIN, SLACK,
};
use common::searching::{
    a_sealed_chain_is_searched_as_a_clear_one, a_search_without_its_keys_fails,
    the_newest_admin_records_of_sealed_chains_are_found,
};
use common::{dt, record};
use rusqlite::Connection;

/// Raise the file's `min_reader_version` to 3, as turning encryption on does.
fn raise_gate(path: &Path) {
    Connection::open(path)
        .unwrap()
        .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
}

/// A store file whose default chain and tenant `acme` are encrypted.
fn sealed(path: &Path) -> Sealed<SqliteAudit> {
    sealed_as(path, |log| log)
}

/// As [`sealed`], its log opened `with` something more.
fn sealed_as(path: &Path, with: impl FnOnce(SqliteAudit) -> SqliteAudit) -> Sealed<SqliteAudit> {
    drop(SqliteAudit::open(path).unwrap());
    raise_gate(path);
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let log = Arc::new(with(SqliteAudit::open(path).unwrap()));
    let rows = SqliteLeaseStore::open(path).unwrap();
    let sealing = sealing_of(&log, &rows as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    Sealed { log, sealing }
}

fn on_file(check: impl FnOnce(&Sealed<SqliteAudit>)) {
    let dir = tempfile::tempdir().unwrap();
    check(&sealed(&dir.path().join("audit.sqlite")));
}

#[test]
fn records_of_an_encrypted_tenant_are_sealed_after_its_key_records() {
    on_file(records_are_sealed_after_their_keys);
}

#[test]
fn denials_and_revocations_are_written_while_the_keys_cannot_be_used() {
    on_file(denials_and_revocations_are_recorded_without_keys);
}

#[test]
fn nothing_is_written_for_a_record_that_cannot_be_sealed() {
    on_file(a_record_that_cannot_be_sealed_is_not_written);
}

#[test]
fn a_slow_key_service_leaves_the_others_their_places() {
    on_file(a_slow_key_service_holds_no_place_of_other_tenants);
}

#[test]
fn each_chain_links_under_load() {
    on_file(chains_link_under_load);
}

/// The search by subject that only this store has, too.
#[test]
fn a_sealed_log_is_searched_as_a_clear_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    raise_gate(&path);
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let log = Arc::new(SqliteAudit::open(&path).unwrap());
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let s = a_sealed_chain_is_searched_as_a_clear_one(log, &rows, |log, sealing| {
        log.set_record_sealing(sealing).unwrap();
    });
    for limit in [1000, 40, 7] {
        let seqs = |subject: &str| {
            let found = s.log.by_subject(subject, limit).unwrap();
            found.iter().map(|e| e.seq).collect::<Vec<_>>()
        };
        let (alice, other) = (seqs("user:alice"), seqs("user:a%"));
        assert_eq!((alice.len(), other.len()), (limit.min(27), limit.min(27)));
        for found in [&alice, &other] {
            assert!(found.windows(2).all(|w| w[0] > w[1]), "{found:?}");
        }
        // The newest record is of the second subject, the one before it of the first.
        assert_eq!((alice[0], other[0]), (55, 56));
        assert!(alice.iter().all(|seq| !other.contains(seq)));
    }
    let sealer = s.sealing.sealer(&dt());
    sealer.fail_tags(unavailable());
    let e = s.log.by_subject("user:alice", 1).unwrap_err();
    assert!(matches!(e, AuditError::Sealing { .. }), "{e:?}");
}

#[test]
fn a_search_fails_without_its_keys() {
    on_file(a_search_without_its_keys_fails);
}

#[test]
fn an_outage_is_recorded_while_the_keys_are_out() {
    on_file(an_outage_is_recorded_in_the_clear);
}

#[test]
fn newest_admin_records_of_sealed_chains() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    raise_gate(&path);
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let log = Arc::new(SqliteAudit::open(&path).unwrap());
    let rows = SqliteLeaseStore::open(&path).unwrap();
    the_newest_admin_records_of_sealed_chains_are_found(log, &rows, |log, sealing| {
        log.set_record_sealing(sealing).unwrap();
    });
}

#[test]
fn a_sealed_entry_gives_its_record() {
    on_file(an_entry_gives_its_record);
}

#[test]
fn key_records_are_read_back() {
    on_file(the_key_records_of_a_chain_are_read_back);
}

#[test]
fn a_failed_commit_is_told_apart() {
    use attenuo_audit::CommitFault;
    on_file(|s| {
        a_failed_commit_of_a_sealed_record_is_told_apart(
            s,
            |_| s.log.fail_next_commit(CommitFault::BusyLeftOpen, true),
            |_| s.log.fail_next_commit(CommitFault::ErrorAfterCommit, true),
        );
    });
}

/// An acknowledgement that accepts more rows than the bound of unsigned entries is written,
/// with the records of its keys before it: nothing is signed until it is, so neither may wait
/// for the signer.
#[test]
fn an_acknowledgement_of_a_long_range_is_sealed() {
    const EVERY: u64 = 5;
    const FOREIGN: usize = 40;
    assert!(FOREIGN as u64 > slack_tail_limit(EVERY));
    let issuer = attenuo_token::Issuer::generate(issuer_config());
    for t in encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        let clear = SqliteAudit::open(&path).unwrap();
        for i in 0..FOREIGN {
            match t.is_default() {
                true => clear.append(record(i)).unwrap(),
                false => clear.chain_append(&t, record(i), PLAIN).unwrap(),
            };
        }
        drop(clear);
        plant_latch(&path, &t);
        let head = u64::try_from(FOREIGN).unwrap();
        single_writer_latch(&path, SingleWriterAck::Head(head)).unwrap();
        let s = sealed_as(&path, |log| {
            log.with_checkpointing(issuer.detached_signer(), EVERY)
                .with_single_writer()
                .unwrap()
        });
        // The record itself is held to the bound, and may have to wait for the signer.
        let _ = s.append(&t, record(80), PLAIN);
        let r = single_writer_latch(&path, SingleWriterAck::Show).unwrap();
        assert_eq!(r.pending_acknowledgements, 0, "{t}");
        assert_eq!(s.opened(&t, FOREIGN + 2)[0].tool, ACKNOWLEDGE_TOOL, "{t}");
        s.verifies(&t);
    }
}

/// A signer that never answers, so that a chain grows to its bound of unsigned entries.
struct Down;

impl attenuo_token::ExternalSigner for Down {
    fn backend(&self) -> &'static str {
        "down"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        // The public key of RFC 8032's first test, which nothing here verifies with.
        let hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        attenuo_token::VerifyingKey::from_ed25519(std::array::from_fn(|i| {
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
        }))
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        Err(attenuo_token::SignerError::new(
            "down",
            attenuo_token::SignerErrorKind::Unavailable,
            "switched off",
        ))
    }
}

fn issuer_config() -> attenuo_token::IssuerConfig {
    attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    }
}

/// At the bound of unsigned entries a revocation still gets in, sealed, and so do the records
/// of the keys it needs, whichever record asked for them; another record does not, sealed or
/// not, and past the slack nothing does.
#[test]
fn a_sealed_revocation_uses_the_slack_and_no_other_record_does() {
    const EVERY: u64 = 5;
    let issuer =
        attenuo_token::Issuer::with_external_signer(issuer_config(), Arc::new(Down)).unwrap();
    let bound = usize::try_from(ordinary_tail_limit(EVERY)).unwrap() - 1;
    let slack = usize::try_from(slack_tail_limit(EVERY)).unwrap() - 1;
    let dir = tempfile::tempdir().unwrap();
    let s = sealed_as(&dir.path().join("audit.sqlite"), |log| {
        let log = log.with_checkpointing(issuer.detached_signer(), EVERY);
        for i in 0..bound {
            log.append(record(i)).unwrap();
            log.chain_append(&acme(), record(i), PLAIN).unwrap();
        }
        log
    });
    for t in encrypted() {
        assert!(s.append(&t, record(80), PLAIN).is_err());
        assert_eq!(s.entries(&t).len(), bound + 2, "the key records went in");
        assert!(s.append(&t, record(81), SLACK).is_err(), "not a revocation");
        for n in bound + 3..=slack {
            assert!(s.append(&t, revocation(n), SLACK).unwrap().is_sealed());
            assert_eq!(s.entries(&t).len(), n);
        }
        assert!(s.append(&t, revocation(82), SLACK).is_err());
        assert_eq!(s.entries(&t).len(), slack, "{t}");
        s.verifies(&t);
    }
}

/// The sealing is given once: a second one would seal the same chain under other keys.
#[test]
fn the_record_sealing_is_given_once() {
    on_file(|s| {
        let e = s.log.set_record_sealing(s.sealing.clone()).unwrap_err();
        assert!(matches!(e, AuditError::Storage(_)), "{e}");
    });
}

/// A store whose `min_reader_version` says that older readers read it takes neither a key
/// record nor a sealed one.
#[test]
fn a_store_older_readers_read_takes_no_sealed_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let log = Arc::new(SqliteAudit::open(&path).unwrap());
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let sealing = sealing_of(&log, &rows as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    let s = Sealed { log, sealing };
    for skip_records in [false, true] {
        for t in encrypted() {
            let skip = &s.sealing.sealer(&t).skip_records;
            skip.store(skip_records, std::sync::atomic::Ordering::SeqCst);
            let e = s.append(&t, record(0), PLAIN).unwrap_err();
            assert!(matches!(e, AuditError::FormatGate { needed: 3, .. }), "{e}");
            assert!(s.entries(&t).is_empty());
        }
    }
}

/// A key record whose row was changed in the file is not given to the key ring.
#[test]
fn a_changed_key_record_is_not_read_back() {
    use attenuo_audit::record_seal::ChainKeyRecords;
    use attenuo_audit::sealed_log::DEK_CREATED_TOOL;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let s = sealed(&path);
    for (t, table) in [(dt(), "audit"), (acme(), "tenant_audit")] {
        s.append(&t, record(0), PLAIN).unwrap();
        assert_eq!(s.log.key_records(&t, DEK_CREATED_TOOL).unwrap().len(), 1);
        let c = Connection::open(&path).unwrap();
        let triggers: Vec<String> = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?1")
            .unwrap()
            .query_map([table], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in triggers {
            c.execute_batch(&format!("DROP TRIGGER \"{name}\""))
                .unwrap();
        }
        let n = c
            .execute(
                &format!(
                    "UPDATE {table} SET record_json = replace(record_json, ?1, ?2), \
                     originating_subject = replace(originating_subject, ?1, ?2) WHERE seq = 2"
                ),
                ["admin:key-ring", "admin:key-rang"],
            )
            .unwrap();
        assert_eq!(n, 1);
        let e = s.log.key_records(&t, DEK_CREATED_TOOL).unwrap_err();
        assert!(
            matches!(&e, AuditError::Corrupt { seq: 2, detail } if detail.contains("entry hash")),
            "{t}: {e}"
        );
    }
}

/// The platform's own chain is a tenant's like any other: with no sealer it is written clear.
#[test]
fn the_platform_chain_is_sealed_only_with_a_sealer_of_its_own() {
    on_file(|s| {
        let platform = TenantId::platform();
        assert!(!s.append(&platform, record(0), PLAIN).unwrap().is_sealed());
        assert!(s.log.head().unwrap().is_none());
    });
}

/// Write the latch another process's row in `t`'s chain closed into the file.
fn plant_latch(path: &Path, t: &TenantId) {
    let marker = serde_json::json!({
        "expected_seq": 0, "expected_hash": "00".repeat(32), "found_seq": 1,
        "found_hash": "00".repeat(32), "at": "2026-12-01T00:00:00Z",
        "chain": (!t.is_default()).then_some(t.as_str()),
    });
    Connection::open(path)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', ?1)",
            [marker.to_string()],
        )
        .unwrap();
}

/// The acknowledgement of a single-writer latch, in a store of sealed records: opened, the
/// store waits, because the keys come later; the next append of any chain writes it first,
/// sealed, after the records of its keys. A tenant whose keys cannot be had keeps its
/// acknowledgement and takes no record, and the other tenants go on; with the default
/// chain's it is every chain that waits, as ever.
#[test]
fn an_acknowledgement_is_sealed_with_the_next_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let chains = [dt(), acme(), globex()];
    {
        let clear = SqliteAudit::open(&path).unwrap();
        for t in &chains {
            match t.is_default() {
                true => clear.append(record(0)).unwrap(),
                false => clear.chain_append(t, record(0), PLAIN).unwrap(),
            };
        }
    }
    for t in &chains {
        plant_latch(&path, t);
        let r = single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
        assert_eq!(r.outcome, Acknowledged::Acknowledged, "{t}");
    }
    let pending = || {
        let r = single_writer_latch(&path, SingleWriterAck::Show).unwrap();
        r.pending_acknowledgements
    };
    let s = sealed_as(&path, |log| log.with_single_writer().unwrap());
    let len = |t: &TenantId| s.entries(t).len();
    assert_eq!(chains.each_ref().map(len), [1; 3], "nothing at open");
    assert_eq!(pending(), 3);

    let keys_gone = |r: Result<_, AuditError>| {
        let e = r.map(|e: attenuo_audit::AuditEntry| e.seq).unwrap_err();
        assert!(matches!(e, AuditError::Sealing { .. }), "{e:?}");
    };
    s.sealing.sealer(&dt()).fail_prepare(unavailable());
    keys_gone(s.append(&globex(), record(1), PLAIN));
    assert_eq!(chains.each_ref().map(len), [1, 3, 1], "acme's keys only");

    s.sealing.sealer(&acme()).fail_prepare(unavailable());
    s.append(&globex(), record(2), PLAIN).unwrap();
    assert_eq!(chains.each_ref().map(len), [4, 3, 3]);
    assert_eq!(pending(), 1);
    s.sealing.sealer(&acme()).fail_prepare(unavailable());
    keys_gone(s.append(&acme(), record(3), PLAIN));
    assert_eq!(len(&acme()), 3);
    s.append(&dt(), record(4), PLAIN).unwrap();
    s.append(&acme(), record(5), PLAIN).unwrap();
    assert_eq!(pending(), 0);

    for (t, last) in [(dt(), record(4)), (acme(), record(5))] {
        let opened = s.opened(&t, 3);
        assert_eq!(opened.len(), 2, "{t}");
        assert_eq!(opened[0].tool, ACKNOWLEDGE_TOOL);
        assert_eq!(opened[1].arguments_digest, last.arguments_digest);
    }
    let of_globex = s.entries(&globex());
    assert!(of_globex.iter().all(|e| !e.is_sealed()));
    assert_eq!(of_globex[1].record.tool, ACKNOWLEDGE_TOOL);
    for t in &chains {
        s.verifies(t);
    }
}

/// The append that writes the waiting acknowledgements gets their chains' keys ready, a tenant's
/// whose own records are in the clear too: it holds no place of the tenants' total meanwhile.
#[test]
fn an_append_that_waits_for_the_keys_of_acknowledgements_leaves_the_others_their_places() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let chains = [dt(), acme()];
    {
        let clear = SqliteAudit::open(&path).unwrap();
        clear.append(record(0)).unwrap();
        clear.chain_append(&acme(), record(0), PLAIN).unwrap();
    }
    for t in &chains {
        plant_latch(&path, t);
        single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
    }
    let s = sealed_as(&path, |log| log.with_single_writer().unwrap());
    let shares = s.log.chain_shares();
    shares.set(&globex(), 1);
    shares.set_tenants_total(1);
    let (tell, told) = std::sync::mpsc::channel();
    let log = Arc::downgrade(&s.log);
    s.sealing.sealer(&acme()).within_prepare(move || {
        let log = log.upgrade().unwrap();
        let shares = log.chain_shares();
        let own = shares.get(&globex()).unwrap().held();
        tell.send((own, shares.tenants_held())).unwrap();
    });
    s.append(&globex(), record(1), PLAIN).unwrap();
    assert_eq!(told.try_recv(), Ok((1, 0)));
    assert_eq!(shares.tenants_held(), 0);
}

/// A chain whose acknowledgement waits takes no header-only record either: the acknowledgement
/// goes first and is a whole record. So a denial is refused until the keys are back, and is
/// then written after it.
#[test]
fn a_denial_waits_with_the_acknowledgement_of_its_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    SqliteAudit::open(&path).unwrap().append(record(0)).unwrap();
    plant_latch(&path, &dt());
    let r = single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
    assert_eq!(r.outcome, Acknowledged::Acknowledged);
    let s = sealed_as(&path, |log| log.with_single_writer().unwrap());
    let denied = record(1);
    assert_eq!(denied.decision, attenuo_core::Decision::Deny);

    let sealer = s.sealing.sealer(&dt());
    sealer.go_down(Some(attenuo_audit::SealingFault::Unavailable));
    let e = s.append(&dt(), denied.clone(), PLAIN).unwrap_err();
    assert!(e.is_key_unusable(), "{e:?}");
    assert_eq!(s.entries(&dt()).len(), 1);

    sealer.go_down(None);
    s.append(&dt(), denied, PLAIN).unwrap();
    let opened = s.opened(&dt(), 3);
    assert_eq!(opened[0].tool, ACKNOWLEDGE_TOOL);
    // With nothing left to go before it, the next one is written with its header only.
    sealer.go_down(Some(attenuo_audit::SealingFault::Unavailable));
    let e = s.append(&dt(), record(3), PLAIN).unwrap();
    assert!(e.is_header_only());
    s.verifies(&dt());
}

/// What goes before an acknowledgement is handed to the signer too, and is still checked when
/// the acknowledgement's record is the next boundary.
#[test]
fn a_changed_key_record_before_an_acknowledgement_latches_the_signer() {
    let issuer =
        attenuo_token::Issuer::with_external_signer(issuer_config(), Arc::new(Down)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    {
        let clear = SqliteAudit::open(&path).unwrap();
        clear.append(record(0)).unwrap();
        clear.chain_append(&acme(), record(0), PLAIN).unwrap();
    }
    for t in encrypted() {
        plant_latch(&path, &t);
        single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
    }
    let s = sealed_as(&path, |log| {
        log.with_checkpointing(issuer.detached_signer(), 2)
            .with_single_writer()
            .unwrap()
    });
    // The records of acme's keys go in, at 2 and 3; its acknowledgement waits with the default
    // chain's, whose keys cannot be had.
    s.sealing.sealer(&dt()).fail_prepare(unavailable());
    s.append(&acme(), record(1), PLAIN).unwrap_err();
    assert_eq!(s.entries(&acme()).len(), 3);
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("DROP TRIGGER tenant_audit_no_update")
        .unwrap();
    let changed = "UPDATE tenant_audit SET entry_hash = ?1 WHERE tenant = 'acme' AND seq = 2";
    assert_eq!(conn.execute(changed, ["ab".repeat(32)]).unwrap(), 1);
    let e = s.append(&acme(), record(2), PLAIN).unwrap_err();
    assert!(matches!(e, AuditError::SignerLatched { seq: 2 }), "{e}");
}

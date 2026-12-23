//! The SQLite store writes the records of an encrypted tenant sealed (ADR-0040 sections 2 and
//! 3): the shared checks of `common/sealed.rs`, on a file and in memory, and what is the
//! file's own.

mod common;

use std::path::Path;
use std::sync::Arc;

use attenuo_audit::record_seal::testing::unavailable;
use attenuo_audit::{
    single_writer_latch, Acknowledged, AuditChainsIn, AuditError, AuditSink, KeyRowsIn,
    SingleWriterAck, SqliteAudit, SqliteLeaseStore, ACKNOWLEDGE_TOOL,
};
use attenuo_core::TenantId;
use common::sealed::{
    a_failed_commit_of_a_sealed_record_is_told_apart,
    a_record_that_cannot_be_sealed_is_not_written, acme, chains_link_under_load, encrypted, globex,
    records_are_sealed_after_their_keys, sealing_of, the_key_records_of_a_chain_are_read_back,
    Sealed, PLAIN,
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
fn nothing_is_written_for_a_record_that_cannot_be_sealed() {
    on_file(a_record_that_cannot_be_sealed_is_not_written);
}

#[test]
fn each_chain_links_under_load() {
    on_file(chains_link_under_load);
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
        let marker = serde_json::json!({
            "expected_seq": 0, "expected_hash": "00".repeat(32), "found_seq": 1,
            "found_hash": "00".repeat(32), "at": "2026-12-01T00:00:00Z",
            "chain": (!t.is_default()).then_some(t.as_str()),
        });
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', ?1)",
                [marker.to_string()],
            )
            .unwrap();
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

//! The span index of a run (ADR-0009 phase 2) in the SQLite file: no fingerprint stored in the
//! clear, and the index added to a store from before it. The behaviour every backend shares
//! (spans found by run, the per-run cap with oldest-first eviction, the index ending with a
//! revoked run, an unknown run refused) is in the conformance suite (`tests/conformance/`).

mod common;

use attenuo_audit::{RunState, SqliteLeaseStore};
use attenuo_core::fingerprint::{fingerprints, Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use common::t0;
use common::TestStore;
use serde_json::json;
use time::Duration;

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

fn run(store: &dyn TestStore, id: &str) -> LeaseId {
    let lease = LeaseId::new(id);
    store
        .register(&lease, None, t0() + Duration::hours(1))
        .unwrap();
    lease
}

#[test]
fn sqlite_rows_hold_keyed_hashes_only() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let r = run(&store, "run-k");
    let result =
        json!({"content": [{"type": "text", "text": "Pay XX00EVIL00000000000666 now please"}]});
    let fps = fingerprints(&result).list;
    store.add_spans(&r, 4, &fps).unwrap();
    let rows: Vec<Vec<u8>> = store
        .with_connection(|c| {
            let mut stmt = c.prepare("SELECT hash FROM run_spans")?;
            let rows = stmt
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(rows.len(), fps.len());
    for row in &rows {
        assert_eq!(row.len(), 32);
        assert!(
            fps.iter().all(|f| f.digest[..] != row[..]),
            "a stored hash equals an unkeyed fingerprint"
        );
        assert!(!String::from_utf8_lossy(row).contains("xx00evil"));
    }
    // A second store has its own key: the same fingerprint is stored differently.
    let other = SqliteLeaseStore::open_in_memory().unwrap();
    let r2 = run(&other, "run-k");
    other.add_spans(&r2, 4, &fps[..1]).unwrap();
    let theirs: Vec<u8> = other
        .with_connection(|c| Ok(c.query_row("SELECT hash FROM run_spans", [], |r| r.get(0))?))
        .unwrap();
    assert!(!rows.contains(&theirs));
}

#[test]
fn a_store_from_before_phase_2_gains_the_index_and_the_approval_column() {
    // The lease tables as they were before phase 2: no `run_spans`, no `span_key`, and an
    // `approvals` table without `jkt` or `untrusted_args`.
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE leases (id TEXT PRIMARY KEY, parent TEXT NULL, expires_at TEXT NOT NULL, \
           revoked_at TEXT NULL, revoke_reason TEXT NULL);
         CREATE TABLE approvals (id TEXT PRIMARY KEY, chain_id TEXT NOT NULL, \
           lease TEXT NOT NULL, call_hash TEXT NOT NULL, server TEXT NOT NULL, \
           tool TEXT NOT NULL, arguments TEXT NOT NULL, labels TEXT NOT NULL, \
           decision_id TEXT NOT NULL, chain TEXT NOT NULL, created_at TEXT NOT NULL, \
           expires_at TEXT NOT NULL, state TEXT NOT NULL, approver_subject TEXT NULL, \
           approver_method TEXT NULL, decided_at TEXT NULL, consumed_by TEXT NULL);",
    )
    .unwrap();
    let store = SqliteLeaseStore::from_connection(conn).unwrap();
    let cols: Vec<String> = store
        .with_connection(|c| {
            let mut stmt = c.prepare("SELECT name FROM pragma_table_info('approvals')")?;
            let cols = stmt
                .query_map([], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(cols)
        })
        .unwrap();
    assert!(cols.iter().any(|c| c == "jkt"));
    assert!(cols.iter().any(|c| c == "untrusted_args"));
    let r = run(&store, "old-run");
    store.add_spans(&r, 1, &[fp("after the upgrade")]).unwrap();
    assert_eq!(
        store
            .find_spans(&r, &[fp("after the upgrade")])
            .unwrap()
            .len(),
        1
    );
}

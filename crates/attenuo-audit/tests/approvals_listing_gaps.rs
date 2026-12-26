//! The walk of the approvals listing on SQLite leaves the store's connection to a thread that
//! waits for it between two slices. The one test of its file, so that no other test of the
//! process runs beside it: other threads change who gets a lock that is not fair.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{ApprovalStoreIn, SqliteLeaseStore};
use attenuo_core::TenantId;

/// Rows of the table, and the slices of 1,000 the walk reads them in.
const ROWS: usize = 40_000;
const SLICES: usize = ROWS / 1_000;

/// After each slice but the first, add to `served` whether `got` has grown since the slice
/// before it.
fn count_gaps_served(
    store: &Arc<SqliteLeaseStore>,
    got: &Arc<AtomicUsize>,
    served: &Arc<AtomicUsize>,
    last: usize,
) {
    let (own, got, served) = (Arc::clone(store), Arc::clone(got), Arc::clone(served));
    store.after_next_listing_slice(move || {
        let now = got.load(SeqCst);
        served.fetch_add(usize::from(now > last), SeqCst);
        count_gaps_served(&own, &got, &served, now);
    });
}

/// A thread that waits for the connection gets it in the gaps, and not only once the listing
/// is over: the lock is not fair, so releasing it is not enough (`LISTING_SLICE_PAUSE`). Who
/// runs when is up to the machine, so a round in which the other thread got the connection in
/// less than three quarters of the gaps is tried again; with no pause it gets it in a few.
#[test]
fn a_waiting_thread_gets_the_connection_between_slices() {
    let store = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    store
        .with_connection(|c| {
            // No row is read whole: the listing is of a tenant that has none.
            c.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
                 INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
                 labels, decision_id, chain, created_at, expires_at, state) \
                 SELECT 'a' || i, 'l1', 'l1', 'h', 'github', 'delete_repo', '{}', '[]', 'd', \
                 '{}', '2026-10-23T12:00:00Z', '2026-10-23T12:10:00Z', 'granted' FROM n",
                [i64::try_from(ROWS).unwrap()],
            )?;
            Ok(())
        })
        .unwrap();
    let tenant = TenantId::parse("alpha").unwrap();
    let enough = SLICES * 3 / 4;
    let (over, got) = (AtomicBool::new(false), Arc::new(AtomicUsize::new(0)));
    let mut rounds = Vec::new();
    std::thread::scope(|s| {
        s.spawn(|| {
            while !over.load(SeqCst) {
                store.with_connection(|_| Ok(())).unwrap();
                got.fetch_add(1, SeqCst);
                std::thread::sleep(Duration::from_micros(50));
            }
        });
        while rounds.len() < 20 && rounds.last().is_none_or(|n| *n < enough) {
            let served = Arc::new(AtomicUsize::new(0));
            count_gaps_served(&store, &got, &served, got.load(SeqCst));
            let page = ApprovalStoreIn::approvals(&*store, &tenant, None, None, None, 50).unwrap();
            assert!(page.is_empty());
            rounds.push(served.load(SeqCst));
        }
        over.store(true, SeqCst);
    });
    // Drop the hook, which holds the store.
    store.after_next_listing_slice(|| {});
    assert!(
        rounds.last().is_some_and(|n| *n >= enough),
        "the other thread got the connection in {rounds:?} gaps, not {enough} in any round"
    );
}

//! The two lock facts the fence rests on (ADR-0037, "Facts used from memory, not verified",
//! 1 and 3; plan PR 10, fault 17), checked on the server the tests run against. Fact 3 is
//! false as the ADR states it; the last test checks the takeover does not depend on it. Each
//! interleaving is made deterministic with a transaction held open (`hold`) and a wait on
//! `pg_locks` (`wait_blocked`).

use attenuo_audit::{AuditError, Fence, LeaderRole};

use crate::cluster::Bare;
use crate::{base, eventually, hold, wait_blocked, Schema};

fn setup(test: &str) -> Option<Schema> {
    let schema = Schema::new(base(test)?);
    schema
        .admin
        .execute_batch(
            "CREATE TABLE fact_row (id int PRIMARY KEY, v int NOT NULL); \
                        INSERT INTO fact_row VALUES (1, 1);",
        )
        .unwrap();
    Some(schema)
}

fn v(schema: &Schema) -> i64 {
    schema
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT v::bigint FROM fact_row WHERE id = 1"))
        .unwrap()
}

/// Fact 1: under READ COMMITTED, an `UPDATE ... WHERE` that waited for a row lock evaluates
/// its `WHERE` again on the newest version of the row. A takeover's
/// `UPDATE ... WHERE epoch = <seen>` that waited behind another takeover therefore changes
/// nothing once the epoch moved.
#[test]
fn an_update_that_waited_for_a_row_lock_checks_its_where_on_the_newest_row() {
    let Some(schema) = setup("an_update_that_waited_for_a_row_lock") else {
        return;
    };
    let (a, b, w) = (
        schema.open(|_| {}),
        schema.open(|_| {}),
        schema.open(|_| {}),
    );
    std::thread::scope(|scope| {
        let first = hold(
            scope,
            &a,
            "UPDATE fact_row SET v = 2 WHERE id = 1".into(),
            true,
        );
        let second = scope.spawn(|| {
            b.with_write_tx(|_, tx| {
                tx.batch("UPDATE fact_row SET v = v + 10 WHERE id = 1 AND v = 1")
            })
        });
        assert!(
            wait_blocked(&w, first.pid, 1, || second.is_finished()),
            "the second update did not wait"
        );
        first.finish();
        second.join().unwrap().unwrap();
    });
    // Evaluated on the old row, the second update would have made 12.
    assert_eq!(v(&schema), 2);
}

/// Fact 3, as it is: the ADR assumed that share lockers arriving after a waiting `UPDATE`
/// queue behind it. They do not: a `FOR SHARE` lock on a row that only share lockers hold is
/// granted at once, ahead of the waiting `UPDATE`. So a stream of overlapping share lockers
/// can hold an `UPDATE` off for as long as it lasts. (The takeover does not rely on this any
/// more: see `a_takeover_is_not_starved_by_writes_that_arrive_after_it`.)
#[test]
fn a_later_share_locker_goes_ahead_of_a_waiting_update() {
    let Some(schema) = setup("a_later_share_locker_goes_ahead") else {
        return;
    };
    let (s1, u, s2, w) = (
        schema.open(|_| {}),
        schema.open(|_| {}),
        schema.open(|_| {}),
        schema.open(|_| {}),
    );
    std::thread::scope(|scope| {
        let first = hold(
            scope,
            &s1,
            "SELECT v FROM fact_row WHERE id = 1 FOR SHARE".into(),
            true,
        );
        let update = scope
            .spawn(|| u.with_write_tx(|_, tx| tx.batch("UPDATE fact_row SET v = 2 WHERE id = 1")));
        assert!(
            wait_blocked(&w, first.pid, 1, || update.is_finished()),
            "the update did not wait for the share lock"
        );
        // A later share locker is granted at once, while the update still waits.
        let later = s2
            .with_write_tx(|_, tx| {
                tx.value_i64("SELECT v::bigint FROM fact_row WHERE id = 1 FOR SHARE")
            })
            .unwrap();
        assert_eq!(later, 1);
        assert!(!update.is_finished());
        first.finish();
        update.join().unwrap().unwrap();
        assert!(eventually(|| v(&schema) == 2));
    });
}

/// The takeover waits for every write of the old epoch in flight, and a write that arrives
/// while it waits queues behind it: so a stream of overlapping writes of a deposed node
/// cannot hold the takeover off (plan PR 10, fault 17). The later write then finds the epoch
/// moved and is refused.
#[test]
fn a_takeover_is_not_starved_by_writes_that_arrive_after_it() {
    let Some(db) = Bare::new("a_takeover_is_not_starved") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    // The old leader's writes, its fence pinned at epoch 1 (a node that has not noticed).
    let fence = Bare::pinned(1);
    let (w1, w2, watcher) = (db.store(&fence), db.store(&fence), db.store(&Fence::new()));
    db.run_out();
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    std::thread::scope(|scope| {
        let first = hold(scope, &w1, "SELECT 1".into(), true);
        let takeover = scope.spawn(move || b.tick());
        assert!(
            wait_blocked(&watcher, first.pid, 1, || takeover.is_finished()),
            "the takeover did not wait for the write in flight"
        );
        let later = scope.spawn(|| w2.with_write_tx(|_, tx| tx.batch("SELECT 1")));
        assert!(
            wait_blocked(&watcher, first.pid, 2, || later.is_finished()),
            "a write that came after the takeover went ahead of it"
        );
        first.finish();
        assert_eq!(
            takeover.join().unwrap().unwrap(),
            LeaderRole::Leader { epoch: 2 }
        );
        let refused = later.join().unwrap();
        assert!(
            matches!(refused, Err(AuditError::LeaderFenced { .. })),
            "the later write answered {refused:?}"
        );
    });
}

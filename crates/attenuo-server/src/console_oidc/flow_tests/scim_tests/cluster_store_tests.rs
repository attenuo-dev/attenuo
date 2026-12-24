//! How many calls of the provider are inside the store of a node that leads, when each of them is
//! slow (ADR-0045 section 8). What makes them slow is the lock that every write of the console's
//! tables takes: the test holds it.

use super::cluster_tests::lead;
use super::provider_tests::group_tests::group;
use super::provider_tests::store_place_tests::{
    at_one_moment, at_the_store, no_call_undoes_a_later_block, the_gateway_answers, until, HeldAt,
};
use super::provider_tests::{is, log_length, state_of, user, Provider, USERS};
use super::*;
use crate::config::StoreBackend;
use crate::join_settings::cluster_tests::Db;
use crate::scim::limits::Step;

/// With more calls than the pool has connections, all of which wait for the console's lock, the
/// provider holds a quarter of the pool. The gateway answers. Neither a call that takes nothing away
/// nor a long list ever has the last place, so the delete of a person is in front of all that wait
/// for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_wait_for_a_lock_leave_the_pool_to_the_gateway() {
    let test = "calls_that_wait_for_a_lock_leave_the_pool_to_the_gateway";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    // Nothing gives up while the test looks.
    let long = Duration::from_secs(50);
    let settings = db.settings();
    settings.lock_timeout = long;
    settings.statement_timeout = long;
    settings.transaction_timeout = long;
    settings.io_timeout = long;
    let pool = settings.pool_size;
    let (_node, h) = lead(&db, |c| {
        c.store.backend = StoreBackend::Postgres;
        c.store.pool_size = pool;
    })
    .await;
    let p = Arc::new(Provider::of(&h).await);
    let alice = p.made(ALICE).await;
    let bob = p.made("bob").await;
    let id = p.made_group("Slow", None, &[&alice]).await;

    let lock = tokio::task::block_in_place(|| db.hold_console_lock());
    let waiting = |n| {
        let lock = &lock;
        async move {
            until(&format!("{n} wait for the lock"), || {
                let now = tokio::task::block_in_place(|| lock.waiting());
                assert!(now <= n, "{now}");
                now == n
            })
            .await;
        }
    };
    let creates = at_one_moment(pool, |i| {
        let p = p.clone();
        let new = user(&format!("new-{i}"), &format!("new-{i}"));
        async move { p.post(&new).await }
    });
    // One of the four is left for a short call that takes access away.
    waiting(3).await;
    at_the_store(&h, 3, pool - 3).await;
    the_gateway_answers(&h).await;
    let puts = at_one_moment(pool, |_| {
        let (p, id, alice) = (p.clone(), id.clone(), alice.clone());
        async move { p.put_group(&id, &group("Slow", None, &[&alice])).await }
    });
    at_the_store(&h, 3, 2 * pool - 3).await;
    the_gateway_answers(&h).await;
    let delete = at_one_moment(1, |_| {
        let (p, bob) = (p.clone(), bob.clone());
        async move { p.delete(&bob).await }
    });
    waiting(4).await;
    at_the_store(&h, 4, 2 * pool - 3).await;
    the_gateway_answers(&h).await;
    tokio::task::block_in_place(|| drop(lock));

    for a in creates.join_all().await {
        assert_eq!(a.status, 201, "{a:?}");
    }
    for a in puts.join_all().await {
        assert_eq!(a.status, 200, "{a:?}");
    }
    assert_eq!(delete.join_all().await[0].status, 204);
    assert_eq!(p.get(&format!("{USERS}/{bob}")).await.status, 404);
    at_the_store(&h, 0, 0).await;
}

/// [`no_call_undoes_a_later_block`] on Postgres, with a pool that leaves one place for the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_waits_does_not_undo_a_later_block_on_the_leader() {
    let test = "a_call_that_waits_does_not_undo_a_later_block_on_the_leader";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let pool = 7;
    db.settings().pool_size = pool;
    let (_node, h) = lead(&db, |c| {
        c.store.backend = StoreBackend::Postgres;
        c.store.pool_size = pool;
    })
    .await;
    let p = Provider::of(&h).await;
    no_call_undoes_a_later_block(&h, p).await;
}

/// With more than one place a block can be made as a whole while a call that gives access is inside
/// already and has not looked at the account yet. The look then finds the account as the block left
/// it, so only the order in which the two arrived tells that the block is the later word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_beside_a_call_that_is_inside_is_not_undone() {
    let test = "a_block_beside_a_call_that_is_inside_is_not_undone";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let pool = db.settings().pool_size;
    let (_node, h) = lead(&db, |c| {
        c.store.backend = StoreBackend::Postgres;
        c.store.pool_size = pool;
    })
    .await;
    let p = Arc::new(Provider::of(&h).await);
    let alice = p.made(ALICE).await;
    let bob = p.made("bob").await;

    let looks = HeldAt::new(&h, Step::Look);
    let lifts = at_one_moment(1, |_| {
        let (p, alice) = (p.clone(), alice.clone());
        async move { p.set(&alice, true).await }
    });
    assert!(looks.is_there().await);
    // The block is stored, and its call is not over yet.
    let blocked = HeldAt::new(&h, Step::Changed);
    let block = at_one_moment(1, |_| {
        let (p, alice) = (p.clone(), alice.clone());
        async move { p.set(&alice, false).await }
    });
    assert!(blocked.is_there().await);
    drop(looks);
    let answers = lifts.join_all().await;
    assert_eq!(answers[0].refusal(), (409, None), "{answers:?}");
    drop(blocked);
    assert_eq!(block.join_all().await[0].status, 200);
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));

    let looks = HeldAt::new(&h, Step::Look);
    let creates = at_one_moment(1, |_| {
        let p = p.clone();
        async move { p.post(&user("bob", "bob-again")).await }
    });
    assert!(looks.is_there().await);
    assert_eq!(p.delete(&bob).await.status, 204);
    drop(looks);
    let answers = creates.join_all().await;
    assert_eq!(answers[0].refusal(), (409, None), "{answers:?}");
    assert_eq!(state_of(&h, "bob").await, is("deleted", false));
}

/// A change that waits for the console's lock longer than `lock_timeout_ms`, or than
/// `statement_timeout_ms` when that is over first, is not made: the provider is told to try again
/// in a second, the operator reads why, and no record is written.
#[tokio::test]
async fn a_change_that_waits_too_long_for_the_others_is_to_be_sent_again() {
    let (short, long) = (Duration::from_millis(300), Duration::from_secs(20));
    for (name, lock_timeout, statement_timeout) in
        [("busy_lock", short, long), ("busy_statement", long, short)]
    {
        let Some(mut db) = Db::new(name).await else {
            return;
        };
        db.settings().lock_timeout = lock_timeout;
        db.settings().statement_timeout = statement_timeout;
        let (_node, h) = lead(&db, |_| {}).await;
        let p = Provider::of(&h).await;
        let alice = p.made(ALICE).await;
        let id = p.made_group("Slow", None, &[&alice]).await;
        let session = h.sign_in().await;
        let records = log_length(&h).await;
        let (_guard, log) = crate::scim::listener_tests::debug_lines();
        let lock = db.hold_console_lock();
        for a in [
            p.put_group(&id, &group("Slow", None, &[])).await,
            p.delete_group(&id).await,
            p.set(&alice, false).await,
            p.delete(&alice).await,
        ] {
            assert_eq!(a.status, 503, "{name}: {a:?}");
            assert_eq!(a.headers["retry-after"], "1", "{name}");
            let detail = a.body["detail"].as_str().unwrap();
            assert!(detail.starts_with("overloaded: "), "{name}: {detail}");
        }
        drop(lock);
        let log = log();
        let said = log.lines().filter(|l| {
            l.contains("WARN") && l.contains("[store] lock_timeout_ms or statement_timeout_ms")
        });
        assert_eq!(said.count(), 4, "{name}: {log}");
        assert!(!log.contains("internal error"), "{name}: {log}");
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
        db.assert("(SELECT count(*) FROM console_group_members) = 1");
        db.assert("(SELECT state = 'active' AND NOT held FROM console_accounts)");
        assert_eq!(log_length(&h).await, records);
        assert_eq!(p.delete(&alice).await.status, 204);
        assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    }
}

/// A change that takes longer than `statement_timeout_ms` is not made at all: the provider gets a
/// 500, nobody is signed out, and the log says what stopped it. The same call does its work once the
/// database is faster.
#[tokio::test]
async fn a_change_that_passes_a_timeout_of_the_store_is_not_made() {
    let test = "a_change_that_passes_a_timeout_of_the_store_is_not_made";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    db.settings().statement_timeout = Duration::from_secs(1);
    let (_node, h) = lead(&db, |_| {}).await;
    let p = Provider::of(&h).await;
    let alice = p.made(ALICE).await;
    let id = p.made_group("Slow", None, &[&alice]).await;
    let session = h.sign_in().await;
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let empty = group("Slow", None, &[]);
    let stopped = || {
        let said = [
            "ERROR",
            "internal error",
            "canceling statement due to statement timeout",
        ];
        let log = log();
        let lines = log.lines().filter(|l| said.iter().all(|s| l.contains(s)));
        lines.count()
    };
    let is_as_before = async || {
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
        db.assert("(SELECT count(*) FROM console_group_members) = 1");
        db.assert("(SELECT state = 'active' AND NOT held FROM console_accounts)");
    };
    // The store of the test opens before the trigger is there: it refuses to with one.
    db.run(
        "CREATE FUNCTION test_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         PERFORM pg_catalog.pg_sleep(20); RETURN OLD; END $$; \
         CREATE TRIGGER test_slow BEFORE DELETE ON console_sessions \
         FOR EACH ROW EXECUTE FUNCTION test_slow()",
    );
    for a in [p.put_group(&id, &empty).await, p.set(&alice, false).await] {
        assert_eq!(a.status, 500, "{a:?}");
    }
    is_as_before().await;
    assert_eq!(stopped(), 2, "{}", log());

    db.run("DROP TRIGGER test_slow ON console_sessions; DROP FUNCTION test_slow()");
    assert_eq!(p.put_group(&id, &empty).await.status, 200);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
}

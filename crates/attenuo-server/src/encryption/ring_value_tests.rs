//! Tests of the ring's part in sealed column values: keys got ready and used from memory, and
//! the tags of a lookup. The fixtures are those of `ring_tests.rs`.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use attenuo_audit::seal::{SealError, TagField, MAX_SEALS_PER_DEK};
use attenuo_audit::{KeyRowPurpose, KeyRowState, KeyRowsIn};
use attenuo_kms::{CacheConfig, KeyPurpose, KeyWrapper, WrapContext, WrapErrorKind, RETRY_PAUSE};

use super::ring::{KeyEvent, KeyRing, ReadyKeys, RingConfig, RingError, MAX_INDEX_CANDIDATES};
use super::ring_tests::{
    cell, is_row_refused, node, past_cache, planted_row, record, swap_wrapped, tenant, Fx, ACME,
    GLOBEX,
};

/// Keys got ready, with their records written as a recorder writes them.
fn ready(fx: &Fx, ring: &KeyRing) -> ReadyKeys {
    let (keys, records) = ring.prepare_values().unwrap();
    fx.chain.write(&records);
    ring.confirm_recorded(&records);
    keys
}

/// Past the index key's age, so that the next one is made.
fn next_epoch(fx: &Fx) {
    fx.clock.advance(RingConfig::default().index_key_max_age);
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// The tags of `value` under each of `ids`.
fn tags_of(ring: &KeyRing, ids: &[&str], value: &str) -> Vec<String> {
    sorted(
        ids.iter()
            .map(|ix| ring.tag_under(ix, TagField::Subject, value).unwrap())
            .collect(),
    )
}

fn lookup(ring: &KeyRing, value: &str, fresh: bool) -> Vec<String> {
    sorted(ring.lookup_tags(TagField::Subject, value, fresh).unwrap())
}

#[test]
fn ready_keys_come_with_their_records_until_these_are_confirmed() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let (keys, records) = ring.prepare_values().unwrap();
    let events: Vec<KeyEvent> = records.iter().map(|r| r.event).collect();
    assert_eq!(events, [KeyEvent::IndexKeyCreated, KeyEvent::DekCreated]);
    assert_eq!(records[0].key_id, keys.index_key_id());
    assert_eq!(records[1].key_id, keys.dek_id());
    let (_, again) = ring.prepare_values().unwrap();
    assert_eq!(again, records, "not confirmed: handed out again");
    fx.chain.write(&records);
    ring.confirm_recorded(&records);
    let (last, none) = ring.prepare_values().unwrap();
    assert!(none.is_empty());
    assert_eq!(last.dek_id(), keys.dek_id());
    assert_eq!(last.index_key_id(), keys.index_key_id());

    let sealed = ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
    assert_eq!(sealed.dek(), keys.dek_id());
    assert_eq!(
        *ring.open_value(&cell(ACME), &sealed).unwrap(),
        b"value".to_vec()
    );
    let tag = ring.tag_ready(&keys, TagField::Subject, "alice").unwrap();
    assert_eq!(
        tag,
        ring.tag_under(keys.index_key_id(), TagField::Subject, "alice")
            .unwrap()
    );
    assert_ne!(
        tag,
        ring.tag_ready(&keys, TagField::CallHash, "alice").unwrap()
    );
    assert!(matches!(
        ring.seal_value_ready(&keys, &cell(GLOBEX), b"value"),
        Err(RingError::Seal(SealError::WrongTenant))
    ));
}

/// The store is called for nothing, the KEK for nothing, and a key being made is not waited
/// for, also once the cache would ask the KEK again (`cache_seconds` passed).
#[test]
fn ready_use_makes_no_call_and_waits_for_no_lock() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let keys = ready(&fx, &ring);
    past_cache(&fx);
    let counts = || {
        (
            fx.wrapper.calls(),
            fx.rows.calls.load(Ordering::SeqCst),
            fx.chain.lookups.load(Ordering::SeqCst),
            fx.chain.lists.load(Ordering::SeqCst),
        )
    };
    let before = counts();
    let making = ring.hold_making_for_tests();
    let (done, wait) = mpsc::channel();
    let user = {
        let ring = ring.clone();
        std::thread::spawn(move || {
            ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
            ring.tag_ready(&keys, TagField::Subject, "alice").unwrap();
            done.send(()).unwrap();
        })
    };
    wait.recv_timeout(Duration::from_secs(20))
        .expect("the use of ready keys waited for a key being made");
    drop(making);
    user.join().unwrap();
    assert_eq!(counts(), before);
}

/// How the keys go away, and the error of each use after it.
#[test]
fn ready_keys_are_not_used_once_they_were_dropped_or_withdrawn() {
    type Case = (
        &'static str,
        Box<dyn Fn(&Fx, &KeyRing)>,
        fn(&RingError) -> bool,
    );
    let cases: Vec<Case> = vec![
        ("a forget", Box::new(|_, ring| ring.forget()), |e| {
            matches!(e, RingError::Dropped)
        }),
        (
            // The keys are still in the cache: only the ring's generation says so.
            "a drop of the ring's keys alone",
            Box::new(|_, ring| ring.drop_all_for_tests()),
            |e| matches!(e, RingError::Dropped),
        ),
        (
            "a key pushed out of the cache",
            Box::new(|fx, _| {
                fx.cache.forget_tenant(ACME);
            }),
            |e| matches!(e, RingError::NotKept),
        ),
        (
            "a withdrawal",
            Box::new(|fx, ring| {
                fx.wrapper
                    .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
                past_cache(fx);
                ring.seal_record(&record(ACME)).unwrap_err();
            }),
            // The next call that asks the KEK finds the withdrawal.
            |e| matches!(e, RingError::Dropped | RingError::NotKept),
        ),
        (
            "an outage past the cache's bound",
            Box::new(|fx, ring| {
                fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
                fx.clock.advance(CacheConfig::default().max_unavailable());
                ring.seal_record(&record(ACME)).unwrap_err();
            }),
            |e| matches!(e, RingError::Unavailable(_)),
        ),
    ];
    for (name, go, expected) in cases {
        let fx = Fx::new();
        let ring = fx.ring(ACME);
        let keys = ready(&fx, &ring);
        ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
        go(&fx, &ring);
        let calls = (fx.wrapper.calls(), fx.rows.calls.load(Ordering::SeqCst));
        let sealed = ring
            .seal_value_ready(&keys, &cell(ACME), b"value")
            .unwrap_err();
        assert!(expected(&sealed), "{name}: a seal gave {sealed:?}");
        let tagged = ring
            .tag_ready(&keys, TagField::Subject, "alice")
            .unwrap_err();
        assert!(expected(&tagged), "{name}: a tag gave {tagged:?}");
        assert_eq!(
            (fx.wrapper.calls(), fx.rows.calls.load(Ordering::SeqCst)),
            calls,
            "{name}: a failed use asks for nothing"
        );
        // Got ready again once the key service answers and the cache asks it again.
        fx.wrapper.fail_all(None);
        fx.wrapper.fail_tenant(ACME, None);
        fx.clock.advance(RETRY_PAUSE);
        let again = ready(&fx, &ring);
        ring.seal_value_ready(&again, &cell(ACME), b"value")
            .unwrap();
        ring.tag_ready(&again, TagField::Subject, "alice").unwrap();
    }
}

/// The key service gave the same keys back under new handles while an operation ran: its
/// ready keys are those keys, so it goes on.
#[test]
fn ready_keys_the_ring_asked_for_again_are_still_ready() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let keys = ready(&fx, &ring);
    fx.cache.forget_tenant(ACME);
    let (again, _) = ring.prepare_values().unwrap();
    assert_eq!(again.dek_id(), keys.dek_id());
    ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
    ring.tag_ready(&keys, TagField::Subject, "alice").unwrap();
}

#[test]
fn keys_that_leave_the_cache_as_they_are_got_ready_are_asked_for_again() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = ready(&fx, &ring);
    let cache = fx.cache.clone();
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        cache.forget_tenant(ACME);
    }));
    let keys = ready(&fx, &ring);
    assert!(ring.hooks.before_use.lock().unwrap().is_none());
    assert_eq!(keys.dek_id(), first.dek_id());
    ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
    assert_eq!(fx.rows.all(ACME).len(), 2, "no key made");
}

#[test]
fn a_forget_as_the_keys_are_got_ready_gives_none() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    ready(&fx, &ring);
    // The keys alone, which leaves them in the cache, and a whole forget.
    for drop_keys in [KeyRing::drop_all_for_tests, KeyRing::forget] {
        let weak = Arc::downgrade(&ring);
        *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
            drop_keys(&weak.upgrade().unwrap());
        }));
        assert!(matches!(ring.prepare_values(), Err(RingError::Dropped)));
        ready(&fx, &ring);
    }
}

/// The operation the keys were got ready for goes on past the DEK's age, and stops only at
/// the DEK's own limit of encryptions; the next one gets another DEK.
#[test]
fn ready_keys_serve_their_operation_up_to_the_deks_own_limit() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let keys = ready(&fx, &ring);
    ring.set_active_seals_used_for_tests(MAX_SEALS_PER_DEK - 1);
    ring.seal_value_ready(&keys, &cell(ACME), b"last").unwrap();
    assert!(matches!(
        ring.seal_value_ready(&keys, &cell(ACME), b"one more"),
        Err(RingError::Seal(SealError::UseLimitReached))
    ));
    assert_eq!(
        fx.rows.row(ACME, keys.dek_id()).state,
        KeyRowState::Active,
        "a ready use writes nothing"
    );
    let next = ready(&fx, &ring);
    assert_ne!(next.dek_id(), keys.dek_id());
    ring.seal_value_ready(&next, &cell(ACME), b"one more")
        .unwrap();
    assert_eq!(fx.rows.row(ACME, keys.dek_id()).state, KeyRowState::Retired);

    // Past its age, its row retired by the timer: the operation still ends with its key.
    while ring.active_dek().as_deref() == Some(next.dek_id()) {
        fx.clock.advance(Duration::from_secs(200));
        ring.maintain().unwrap();
    }
    assert_eq!(fx.rows.row(ACME, next.dek_id()).state, KeyRowState::Retired);
    ring.seal_value_ready(&next, &cell(ACME), b"value").unwrap();
    assert_ne!(ready(&fx, &ring).dek_id(), next.dek_id());
}

#[test]
fn a_lookup_covers_the_index_keys_of_every_epoch() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let mut ids = Vec::new();
    for _ in 0..MAX_INDEX_CANDIDATES + 2 {
        ids.push(ready(&fx, &ring).index_key_id().to_owned());
        next_epoch(&fx);
    }
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
    let want = tags_of(&ring, &ids, "alice");
    for fresh in [false, true] {
        assert_eq!(lookup(&ring, "alice", fresh), want, "fresh: {fresh}");
    }
    // Another process, which made none of them.
    let mut fx = fx;
    fx.restart();
    let other = fx.ring(ACME);
    for fresh in [false, true] {
        assert_eq!(lookup(&other, "alice", fresh), want, "fresh: {fresh}");
    }
    // A tenant with no index key has no stored tag.
    assert!(lookup(&fx.ring(GLOBEX), "alice", false).is_empty());
}

/// Nothing shortens the kept list: not a forget, not a chain that could not be read the
/// first time, and not a list that leaves out a key read before.
#[test]
fn the_kept_list_of_index_keys_is_never_shorter() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = ready(&fx, &ring).index_key_id().to_owned();
    next_epoch(&fx);
    ready(&fx, &ring);
    let want = lookup(&ring, "alice", true);
    assert_eq!(want.len(), 2);
    ring.forget();
    assert_eq!(lookup(&ring, "alice", false), want, "after a forget");

    fx.restart();
    let ring = fx.ring(ACME);
    fx.chain.fail_list.store(true, Ordering::SeqCst);
    assert!(matches!(
        ring.lookup_tags(TagField::Subject, "alice", false),
        Err(RingError::Store(_))
    ));
    assert_eq!(lookup(&ring, "alice", false), want, "after a failed read");

    *fx.chain.left_out.lock().unwrap() = Some(first);
    assert_eq!(lookup(&ring, "alice", true), want, "a key left out");
}

/// A key that leaves the cache before it can be used fails the lookup, too.
#[test]
fn a_lookup_fails_when_an_index_key_leaves_the_cache() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    ready(&fx, &ring);
    next_epoch(&fx);
    ready(&fx, &ring);
    drop(ring);
    fx.restart();
    let ring = fx.ring(ACME);
    let cache = fx.cache.clone();
    *ring.hooks.before_build.lock().unwrap() = Some(Box::new(move || {
        cache.forget_tenant(ACME);
    }));
    assert!(matches!(
        ring.lookup_tags(TagField::Subject, "alice", false),
        Err(RingError::NotKept)
    ));
    assert_eq!(lookup(&ring, "alice", false).len(), 2);
}

/// Two index keys, then a process that holds neither, whose first key is damaged by `harm`.
fn lookups_after(harm: impl FnOnce(&Fx, &str, &str)) -> [RingError; 2] {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = ready(&fx, &ring).index_key_id().to_owned();
    next_epoch(&fx);
    let second = ready(&fx, &ring).index_key_id().to_owned();
    assert_eq!(lookup(&ring, "alice", true).len(), 2);
    drop(ring);
    fx.restart();
    harm(&fx, &first, &second);
    let ring = fx.ring(ACME);
    [false, true].map(|fresh| {
        ring.lookup_tags(TagField::Subject, "alice", fresh)
            .expect_err("a shorter list")
    })
}

#[test]
fn a_lookup_fails_when_one_vouched_index_key_cannot_be_used() {
    for e in lookups_after(|fx, first, _| {
        fx.rows.gone.lock().unwrap().insert(first.to_owned());
    }) {
        assert!(matches!(e, RingError::UnknownKey(_)), "row gone: {e:?}");
    }
    for e in lookups_after(|fx, first, _| {
        let mut row = fx.rows.row(ACME, first);
        row.commitment = "0".repeat(64);
        fx.rows.change(ACME, row);
    }) {
        assert!(
            matches!(e, RingError::CommitmentMismatch(_)),
            "commitment: {e:?}"
        );
    }
    for e in lookups_after(|fx, first, _| {
        let ctx = WrapContext::new(ACME, first, KeyPurpose::Index).unwrap();
        let mut other = [0u8; 32];
        other[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        other[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut row = fx.rows.row(ACME, first);
        row.wrapped = fx
            .wrapper
            .wrap(&other, &ctx, deadline)
            .unwrap()
            .as_bytes()
            .to_vec();
        fx.rows.change(ACME, row);
    }) {
        assert!(
            matches!(e, RingError::CommitmentMismatch(_)),
            "another key: {e:?}"
        );
    }
    for e in lookups_after(swap_wrapped) {
        assert!(matches!(e, RingError::RowRefused { .. }), "refused: {e:?}");
    }
    for e in lookups_after(|fx, _, _| fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable))) {
        assert!(matches!(e, RingError::Unavailable(_)), "outage: {e:?}");
    }
}

/// Asked key by key, a lookup says which index key cannot be used and why, and still has the tag
/// under each other one: when a row is refused, when nothing is answered, and when the keys were
/// all let go of in the middle of it. A chain that cannot be read is an error, never a list.
#[test]
fn a_lookup_key_by_key_goes_on_past_a_key_that_cannot_be_used() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = ready(&fx, &ring).index_key_id().to_owned();
    next_epoch(&fx);
    let second = ready(&fx, &ring).index_key_id().to_owned();
    let each = |ring: &KeyRing| {
        let found = ring.lookup_each(TagField::Subject, "alice").unwrap();
        let mut found: Vec<_> = found.into_iter().collect();
        found.sort_by_key(|(ix, _)| *ix != first);
        let [(a, one), (b, two)] = <[_; 2]>::try_from(found).unwrap();
        assert_eq!((a, b), (first.clone(), second.clone()));
        [one, two]
    };
    let tag = |ring: &KeyRing, ix: &str| ring.tag_under(ix, TagField::Subject, "alice").unwrap();
    let (one, two) = (tag(&ring, &first), tag(&ring, &second));
    assert_eq!(each(&ring).map(|t| t.unwrap()), [one, two.clone()]);

    let weak = Arc::new(fx.ring(ACME));
    ready(&fx, &weak);
    let ring = weak.clone();
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || weak.drop_all_for_tests()));
    let mut met = each(&ring);
    // The keys are asked for in the order of their ids, which says nothing of their age.
    met.sort_by_key(Result::is_ok);
    let [lost, other] = met;
    assert!(matches!(lost, Err(RingError::Dropped)), "{lost:?}");
    other.unwrap();

    fx.chain.fail_list.store(true, Ordering::SeqCst);
    let unread = ring.lookup_each(TagField::Subject, "alice");
    assert!(matches!(unread, Err(RingError::Store(_))), "{unread:?}");
    drop(ring);

    let good = fx.rows.row(ACME, &first);
    fx.restart();
    let mut row = good.clone();
    row.commitment = "0".repeat(64);
    fx.rows.change(ACME, row);
    let [a, b] = each(&fx.ring(ACME));
    assert!(matches!(a, Err(RingError::CommitmentMismatch(_))), "{a:?}");
    assert_eq!(b.unwrap(), two);
    fx.rows.change(ACME, good);

    fx.restart();
    swap_wrapped(&fx, &first, &second);
    let [a, b] = each(&fx.ring(ACME));
    is_row_refused(a, &first);
    assert_eq!(b.unwrap(), two);

    fx.restart();
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    for tag in each(&fx.ring(ACME)) {
        assert!(matches!(tag, Err(RingError::Unavailable(_))), "{tag:?}");
    }
}

#[test]
fn a_lookup_ignores_an_index_row_no_chain_record_vouches_for() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let id = ready(&fx, &ring).index_key_id().to_owned();
    let planted = planted_row(KeyRowPurpose::Index, &node(), fx.now());
    assert!(fx.rows.insert_key_row(&tenant(ACME), &planted).unwrap());
    // Nor a key this ring made whose record is not written: nothing is stored under it.
    next_epoch(&fx);
    let (unwritten, _) = ring.prepare_values().unwrap();
    assert_ne!(unwritten.index_key_id(), id);
    let want = tags_of(&ring, &[&id], "alice");
    for fresh in [true, false] {
        assert_eq!(lookup(&ring, "alice", fresh), want, "fresh: {fresh}");
    }
}

#[test]
fn a_fresh_lookup_sees_a_key_another_process_recorded_since() {
    let mut fx = Fx::new();
    let ours = fx.ring(ACME);
    let first = ready(&fx, &ours).index_key_id().to_owned();
    assert_eq!(lookup(&ours, "alice", false).len(), 1);
    next_epoch(&fx);
    fx.restart();
    let theirs = fx.ring(ACME);
    let second = ready(&fx, &theirs).index_key_id().to_owned();
    assert_ne!(first, second);
    let lists = || fx.chain.lists.load(Ordering::SeqCst);
    let read = lists();
    assert_eq!(
        lookup(&ours, "alice", false),
        tags_of(&ours, &[&first], "alice"),
        "the kept list"
    );
    assert_eq!(lists(), read, "the chain is not read");
    let both = tags_of(&ours, &[&first, &second], "alice");
    assert_eq!(lookup(&ours, "alice", true), both);
    assert_eq!(lists(), read + 1);
    assert_eq!(lookup(&ours, "alice", false), both, "kept from now on");
    assert_eq!(lists(), read + 1);
}

#[test]
fn a_lookup_with_the_kept_list_sees_every_key_this_ring_sealed_values_with() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    assert!(
        lookup(&ring, "alice", false).is_empty(),
        "the list is read, and kept"
    );
    // Its own first key; its record is confirmed only after the ring went on to the next.
    let (first, records) = ring.prepare_values().unwrap();
    fx.chain.write(&records);
    next_epoch(&fx);
    let second = ready(&fx, &ring);
    ring.confirm_recorded(&records);
    let read = fx.chain.lists.load(Ordering::SeqCst);
    assert_eq!(
        lookup(&ring, "alice", false),
        tags_of(
            &ring,
            &[first.index_key_id(), second.index_key_id()],
            "alice"
        )
    );
    assert_eq!(fx.chain.lists.load(Ordering::SeqCst), read);

    // A key read back from its row to seal with, which another process made since.
    fx.restart();
    let reader = fx.ring(GLOBEX);
    assert!(lookup(&reader, "alice", false).is_empty());
    let maker = fx.ring(GLOBEX);
    let made = ready(&fx, &maker).index_key_id().to_owned();
    assert_eq!(ready(&fx, &reader).index_key_id(), made);
    assert_eq!(
        lookup(&reader, "alice", false),
        tags_of(&reader, &[&made], "alice")
    );
}

/// A forget while a lookup runs ends it: no tag under a key that was dropped.
#[test]
fn a_forget_stops_a_lookup_and_a_tag() {
    type Use = fn(&KeyRing, &str) -> Result<(), RingError>;
    let uses: [(&str, Use); 2] = [
        ("lookup", |r, _| {
            r.lookup_tags(TagField::Subject, "alice", true).map(drop)
        }),
        ("tag", |r, ix| {
            r.tag_under(ix, TagField::Subject, "alice").map(drop)
        }),
    ];
    for (name, used) in uses {
        let fx = Fx::new();
        let ring = Arc::new(fx.ring(ACME));
        let ix = ready(&fx, &ring).index_key_id().to_owned();
        let weak = Arc::downgrade(&ring);
        *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
            weak.upgrade().unwrap().drop_all_for_tests();
        }));
        let e = used(&ring, &ix).unwrap_err();
        assert!(matches!(e, RingError::Dropped), "{name}: {e:?}");
        used(&ring, &ix).unwrap();
    }
}

/// One damaged index row makes the KEK refuse a key, and the cache then drops every key of
/// the tenant. That is no withdrawal: the ring asks for its own keys again at once, and the
/// keys another operation got ready still work.
#[test]
fn a_lookup_that_meets_a_damaged_row_withdraws_no_ready_key() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let keys = ready(&fx, &first);
    let old = keys.index_key_id().to_owned();
    drop((keys, first));
    fx.clock
        .advance(RingConfig::default().index_key_max_age + Duration::from_secs(1));
    fx.restart();
    let ring = fx.ring(ACME);
    let keys = ready(&fx, &ring);
    assert_ne!(keys.index_key_id(), old);
    swap_wrapped(&fx, &old, keys.index_key_id());

    ring.lookup_tags(TagField::Subject, "alice", true)
        .unwrap_err();
    ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
    ring.tag_ready(&keys, TagField::Subject, "alice").unwrap();
    let again = ready(&fx, &ring);
    assert_eq!(again.dek_id(), keys.dek_id());
    ring.seal_value_ready(&again, &cell(ACME), b"value")
        .unwrap();
}

/// A page that may make no call meets the ring's own index key when that is due. It says that the
/// key was not asked for, and the ring still holds the key.
#[test]
fn a_page_that_may_not_ask_leaves_the_rings_own_index_key() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    let keys = ready(&fx, &ring);
    let value = ring.seal_value_ready(&keys, &cell(ACME), b"value").unwrap();
    // `cache_seconds` of the default cache.
    fx.clock.advance(Duration::from_secs(300));
    // The data key alone is asked for again.
    ring.open_value(&cell(ACME), &value).unwrap();
    let (held, calls) = (ring.held_for_tests(), fx.wrapper.calls());
    let e = ring
        .open_record_on(&ring.page(None), sealed.envelope())
        .unwrap_err();
    assert!(matches!(e, RingError::NotAsked), "{e:?}");
    assert_eq!(fx.wrapper.calls(), calls);
    assert_eq!(ring.held_for_tests(), held);
    assert!(held.index.is_some());
}

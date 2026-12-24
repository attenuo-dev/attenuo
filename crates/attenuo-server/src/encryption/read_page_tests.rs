//! What a page of `GET /admin/audit` costs, over a store file whose entries are sealed under
//! many keys, with the ring, its cache and a fake key service (`ring_tests.rs`). The whole server
//! is in `store_tests/reader_tests.rs`, and on Postgres in `cluster_tests.rs`.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use attenuo_audit::record_seal::RecordSealer;
use attenuo_audit::{AuditEntry, AuditLog as _};
use attenuo_core::TenantId;
use attenuo_kms::WrapErrorKind;

use super::record_sealer_tests::{of, store, Process};
use super::ring::{RingConfig, RingError, MIN_UNWRAPS_PER_PAGE, REFUSED_FOR};
use super::ring_tests::{Fx, ACME};
use super::shown_entry_tests::{KEY_WITHDRAWN, NOT_OPENED};
use crate::routes::shown_entry::{shown_until, KEY_UNAVAILABLE, NOT_ASKED, OPENED, PAGE_TIME};

/// A store file whose default chain has one sealed entry under each of `n` data keys, all under
/// one index key, and the cache of a new process.
struct Bed {
    fx: Fx,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn chain() -> TenantId {
    TenantId::default_tenant()
}

fn bed(n: usize) -> Bed {
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    for _ in 0..n {
        let p = Process::start(&fx, &path);
        p.append(&chain(), of(&chain())).unwrap();
        drop(p);
        fx.restart();
    }
    Bed {
        fx,
        path,
        _dir: dir,
    }
}

fn soon() -> Option<Instant> {
    Some(Instant::now() + PAGE_TIME)
}

/// A page of `entries`: the marker of each, how often the key service was asked, and the first
/// entry it was not asked for.
fn page(
    fx: &Fx,
    p: &Process,
    entries: &[AuditEntry],
    until: Option<Instant>,
) -> (Vec<String>, u64, Option<u64>) {
    let before = fx.wrapper.calls();
    let shown = shown_until(&*p.log, entries, until).unwrap();
    let of = |v: &serde_json::Value| v["content"].as_str().unwrap().to_owned();
    let contents = shown.entries.iter().map(of).collect();
    (contents, fx.wrapper.calls() - before, shown.not_asked)
}

fn sealed(p: &Process) -> Vec<AuditEntry> {
    let all = p.entries(&chain()).into_iter();
    all.filter(AuditEntry::is_sealed).collect()
}

fn dek(e: &AuditEntry) -> &str {
    &e.envelope().unwrap().header().dek
}

fn with(path: &Path, fx: &Fx, max_unwraps_per_request: usize) -> Process {
    let config = RingConfig {
        max_unwraps_per_request,
        ..RingConfig::default()
    };
    Process::with_rings(fx, path, config)
}

/// A page asks for its share of keys and no more, says where it stopped, and one that starts
/// there goes on. What was asked for once is in memory for the pages after it.
#[test]
fn a_page_asks_for_a_bounded_number_of_keys() {
    let Bed { fx, path, _dir } = bed(12);
    let p = with(&path, &fx, 8);
    let entries = sealed(&p);
    assert_eq!(entries.len(), 12);
    let (contents, calls, not_asked) = page(&fx, &p, &entries, soon());
    assert_eq!(calls, 8, "seven data keys and the index key");
    assert!(contents[..7].iter().all(|c| c == OPENED), "{contents:?}");
    assert!(contents[7..].iter().all(|c| c == NOT_ASKED), "{contents:?}");
    assert_eq!(not_asked, Some(entries[7].seq));
    let (rest, calls, not_asked) = page(&fx, &p, &entries[7..], soon());
    assert_eq!((calls, not_asked), (5, None));
    assert_eq!(rest, [OPENED; 5]);
    let (all, calls, not_asked) = page(&fx, &p, &entries, soon());
    assert_eq!((calls, not_asked), (0, None));
    assert_eq!(all, [OPENED; 12]);
}

/// The default bound is the one of the config's reference.
#[test]
fn a_page_asks_for_64_keys_by_default() {
    let Bed { fx, path, _dir } = bed(66);
    let p = Process::start(&fx, &path);
    let entries = sealed(&p);
    let (_, calls, not_asked) = page(&fx, &p, &entries, soon());
    assert_eq!((calls, not_asked), (64, Some(entries[63].seq)));
}

/// A slow key service: a page begins no call that might not have its whole time, so it ends in
/// time and is not taken for an outage.
#[test]
fn a_page_of_a_slow_key_service_ends_in_time() {
    let Bed { fx, path, _dir } = bed(12);
    let p = Process::start(&fx, &path);
    let entries = sealed(&p);
    let slow = Duration::from_millis(60);
    fx.wrapper
        .on_unwrap(Some(Box::new(move || std::thread::sleep(slow))));
    let kms_timeout = RingConfig::default().kms_timeout;
    let began = Instant::now();
    let until = began + kms_timeout + 5 * slow;
    let (contents, calls, not_asked) = page(&fx, &p, &entries, Some(until));
    assert!(began.elapsed() < 10 * slow, "{:?}", began.elapsed());
    assert!((2..=5).contains(&calls), "{calls}");
    let opened = usize::try_from(calls).unwrap() - 1;
    assert_eq!(contents[..opened], vec![OPENED; opened]);
    assert_eq!(contents[opened..], vec![NOT_ASKED; 12 - opened]);
    assert_eq!(not_asked, Some(entries[opened].seq));
    assert_eq!(fx.cache.failing(chain().as_str()), None);
}

/// A page with no place shows what the keys in memory open.
#[test]
fn a_page_that_may_not_ask_shows_what_is_in_memory() {
    let Bed { fx, path, _dir } = bed(4);
    let p = Process::start(&fx, &path);
    let entries = sealed(&p);
    page(&fx, &p, &entries[1..3], soon());
    let (contents, calls, not_asked) = page(&fx, &p, &entries, None);
    assert_eq!(contents, [NOT_ASKED, OPENED, OPENED, NOT_ASKED]);
    assert_eq!((calls, not_asked), (0, Some(entries[0].seq)));
}

/// An answer that is not valid is about its one key. A key service that cannot be used is asked
/// once, and the entries whose keys are in memory are still opened.
#[test]
fn one_bad_answer_hides_one_entry_and_an_outage_costs_one_call() {
    let Bed { fx, path, _dir } = bed(4);
    let p = Process::start(&fx, &path);
    let mut entries = sealed(&p);
    page(&fx, &p, &entries[..1], soon());
    entries.push(entries[0].clone());
    fx.wrapper
        .refuse_key(dek(&entries[1]), WrapErrorKind::BadResponse);
    let (contents, calls, _) = page(&fx, &p, &entries, soon());
    assert_eq!(contents, [OPENED, NOT_OPENED, OPENED, OPENED, OPENED]);
    assert_eq!(calls, 3);

    let p = Process::start(&fx, &path);
    fx.cache.forget_tenant(chain().as_str());
    page(&fx, &p, &entries[..1], soon());
    for kind in [
        WrapErrorKind::Unavailable,
        WrapErrorKind::Timeout,
        WrapErrorKind::CredentialRefused,
    ] {
        fx.wrapper.fail_all(Some(kind));
        fx.clock.advance(attenuo_kms::RETRY_PAUSE);
        let (contents, calls, not_asked) = page(&fx, &p, &entries, soon());
        let out = KEY_UNAVAILABLE;
        assert_eq!(contents, [OPENED, out, out, out, OPENED], "{kind}");
        assert_eq!((calls, not_asked), (1, None), "{kind}");
    }
}

/// After the key service could not be used, a page goes on with a key the cache holds, within its
/// bound, though that key is due: also once the cache would ask again. A page that only has no
/// call left does not: the key service might have answered that the key is withdrawn.
#[test]
fn a_page_uses_on_the_keys_it_holds_through_an_outage() {
    let mut fx = Fx::new();
    let mut envelopes = Vec::new();
    for _ in 0..2 {
        let ring = fx.ring(ACME);
        envelopes.push(fx.seal_and_write(&ring, ACME).envelope().clone());
        drop(ring);
        fx.restart();
    }
    let ring = fx.ring(ACME);
    let [held, other] = [&envelopes[0], &envelopes[1]];
    ring.open_record_on(&ring.page(soon()), held).unwrap();
    let cache = fx.cache.config();
    let (due, bound) = (cache.cache_for(), cache.max_unavailable());
    fx.clock.advance(due);

    let e = ring.open_record_on(&ring.page(None), held).unwrap_err();
    assert!(matches!(e, RingError::NotAsked), "{e}");

    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    let page = ring.page(soon());
    let before = fx.wrapper.calls();
    let e = ring.open_record_on(&page, other).unwrap_err();
    assert!(matches!(e, RingError::Unavailable(_)), "{e}");
    fx.clock.advance(attenuo_kms::RETRY_PAUSE);
    ring.open_record_on(&page, held).unwrap();
    let e = ring.open_record_on(&page, other).unwrap_err();
    assert!(matches!(e, RingError::Unavailable(_)), "{e}");
    assert_eq!(fx.wrapper.calls() - before, 1, "one call for the page");
    // The bound is that of the last good answer.
    fx.clock.advance(bound - due);
    let e = ring.open_record_on(&page, held).unwrap_err();
    assert!(matches!(e, RingError::Unavailable(_)), "{e}");
    assert_eq!(fx.wrapper.calls() - before, 1);
}

/// Old rows that the key service refuses while it gives the process's own keys back, as after a
/// raised `min_decryption_version` in Vault: a page shows them as not opened, asks for each once,
/// and takes nothing from the calls: keys got ready before it seal after it.
#[test]
fn a_page_of_refused_rows_takes_no_key_from_the_calls() {
    let Bed { fx, path, _dir } = bed(5);
    let p = Process::start(&fx, &path);
    p.append(&chain(), of(&chain())).unwrap();
    let entries = sealed(&p);
    assert_eq!(entries.len(), 6);
    for e in &entries[..5] {
        fx.wrapper.refuse_key(dek(e), WrapErrorKind::KeyDisabled);
    }
    let (_, sealer) = &p.rings.0[&chain()];
    let mut want = vec![NOT_OPENED.to_owned(); 5];
    want.push(OPENED.to_owned());
    for round in 0..3 {
        let ready = RecordSealer::prepare(&**sealer).unwrap();
        let held = fx.cache.cached_keys(chain().as_str());
        let (contents, calls, not_asked) = page(&fx, &p, &entries, soon());
        assert_eq!((&contents, not_asked), (&want, None), "{round}");
        // Each refused row, and the two keys of the ring that say what the refusal means.
        assert_eq!(calls, 5 * 3, "{round}");
        ready.seal(&of(&chain())).unwrap();
        assert_eq!(fx.cache.cached_keys(chain().as_str()), held);
        for _ in 0..3 {
            let (contents, calls, _) = page(&fx, &p, &entries, soon());
            assert_eq!((&contents, calls), (&want, 0), "{round}");
        }
        assert_eq!(fx.cache.failing(chain().as_str()), None);
        fx.clock.advance(REFUSED_FOR);
    }
}

/// The calls that find out what a refusal means count too. A page that has none left for them
/// says nothing of the entry and drops nothing, but each of the process's own keys is asked for at
/// its next use. The page after it gets past the entry.
#[test]
fn a_page_with_no_call_left_to_judge_a_refusal_says_nothing_of_it() {
    let Bed { fx, path, _dir } = bed(4);
    let p = with(&path, &fx, MIN_UNWRAPS_PER_PAGE);
    p.append(&chain(), of(&chain())).unwrap();
    let entries = sealed(&p);
    for e in &entries[1..3] {
        fx.wrapper.refuse_key(dek(e), WrapErrorKind::KeyDisabled);
    }
    let held = fx.cache.cached_keys(chain().as_str());
    let (_, sealer) = &p.rings.0[&chain()];
    RecordSealer::prepare(&**sealer).unwrap();
    let (contents, calls, not_asked) = page(&fx, &p, &entries, soon());
    // One call, then three, and the last one is refused.
    let want = [OPENED, NOT_OPENED, NOT_ASKED, NOT_ASKED];
    assert_eq!((&contents[..4], calls), (&want.map(str::to_owned)[..], 5));
    assert_eq!(not_asked, Some(entries[2].seq));
    assert_eq!(fx.cache.cached_keys(chain().as_str()), held + 1);
    let before = fx.wrapper.calls();
    for _ in 0..2 {
        RecordSealer::prepare(&**sealer).unwrap();
        assert_eq!(
            fx.wrapper.calls(),
            before + 2,
            "the data key and the index key"
        );
    }
    let (contents, _, _) = page(&fx, &p, &entries[2..], soon());
    assert_eq!(contents, [NOT_OPENED, OPENED, OPENED]);
}

/// With the fewest calls a config may allow, a page of refused rows gets on: one own key that is
/// given back is enough to know that a refusal is of its row alone.
#[test]
fn a_page_with_the_fewest_calls_gets_past_refused_rows() {
    let Bed { fx, path, _dir } = bed(4);
    let p = with(&path, &fx, MIN_UNWRAPS_PER_PAGE);
    p.append(&chain(), of(&chain())).unwrap();
    let entries = sealed(&p);
    for e in &entries[..4] {
        fx.wrapper.refuse_key(dek(e), WrapErrorKind::KeyDisabled);
    }
    let held = fx.cache.cached_keys(chain().as_str());
    for from in [0, 2] {
        let (contents, calls, _) = page(&fx, &p, &entries[from..], soon());
        assert_eq!(calls, 5);
        assert_eq!(contents[..2], [NOT_OPENED; 2]);
        assert!(contents[2..4 - from].iter().all(|c| c == NOT_ASKED));
        // The last is under the ring's own key, which is in memory.
        assert_eq!(contents.last().unwrap(), OPENED);
        assert_eq!(fx.cache.cached_keys(chain().as_str()), held);
    }
}

/// A process with no key of its own asks for the newest keys of the store to judge a refusal. One
/// that comes back is enough, also when the page has no call left for the other.
#[test]
fn a_page_with_a_call_for_one_newest_key_can_judge_a_refusal() {
    let Bed { fx, path, _dir } = bed(4);
    let p = with(&path, &fx, MIN_UNWRAPS_PER_PAGE);
    let entries = sealed(&p);
    fx.wrapper
        .refuse_key(dek(&entries[2]), WrapErrorKind::UnwrapRefused);
    let (contents, calls, not_asked) = page(&fx, &p, &entries, soon());
    // Two data keys and the index key; then the refused key and the newest index key.
    assert_eq!(calls, 5);
    assert_eq!(contents, [OPENED, OPENED, NOT_OPENED, NOT_ASKED]);
    assert_eq!(not_asked, Some(entries[3].seq));
}

/// A refusal found by a page is still a withdrawal of everything when the process's own keys are
/// refused too: they were not due, and go at once.
#[test]
fn a_page_that_finds_a_withdrawal_drops_every_key() {
    let Bed { fx, path, _dir } = bed(2);
    let p = Process::start(&fx, &path);
    p.append(&chain(), of(&chain())).unwrap();
    let entries = sealed(&p);
    let (_, sealer) = &p.rings.0[&chain()];
    let ready = RecordSealer::prepare(&**sealer).unwrap();
    for e in [&entries[0], &entries[2]] {
        fx.wrapper.refuse_key(dek(e), WrapErrorKind::KeyDisabled);
    }
    let (contents, _, _) = page(&fx, &p, &entries[..1], soon());
    assert_eq!(contents, [KEY_WITHDRAWN]);
    assert_eq!(fx.cache.cached_keys(chain().as_str()), 0);
    ready.seal(&of(&chain())).expect_err("no key is left");
}

/// A row is refused and then the key service cannot be used, so nobody can say what the refusal
/// means. The process's own keys serve on, for as long as they would without the page, and are
/// asked for at each use: a withdrawal is found as soon as the key service answers.
#[test]
fn a_page_whose_refusal_cannot_be_judged_leaves_the_own_keys_and_has_them_asked_for() {
    let kinds = [WrapErrorKind::Unavailable, WrapErrorKind::Timeout];
    for (kind, withdrawn) in kinds.into_iter().flat_map(|k| [(k, false), (k, true)]) {
        let Bed { fx, path, _dir } = bed(2);
        let p = Process::start(&fx, &path);
        p.append(&chain(), of(&chain())).unwrap();
        let entries = sealed(&p);
        let (_, sealer) = &p.rings.0[&chain()];
        RecordSealer::prepare(&**sealer).unwrap();
        let held = fx.cache.cached_keys(chain().as_str());
        fx.wrapper
            .refuse_key(dek(&entries[0]), WrapErrorKind::KeyDisabled);
        fx.wrapper.refuse_key(dek(&entries[2]), kind);
        for _ in 0..2 {
            let (contents, _, _) = page(&fx, &p, &entries, soon());
            assert_eq!(contents, [KEY_UNAVAILABLE, KEY_UNAVAILABLE, OPENED]);
            assert_eq!(fx.cache.cached_keys(chain().as_str()), held);
        }
        fx.wrapper.fail_all(Some(kind));
        let ready = RecordSealer::prepare(&**sealer).expect("within the bound");
        ready.seal(&of(&chain())).unwrap();
        fx.wrapper
            .fail_all(withdrawn.then_some(WrapErrorKind::KeyDisabled));
        fx.wrapper.refuse_keys.lock().unwrap().clear();
        fx.clock.advance(attenuo_kms::RETRY_PAUSE);
        let before = fx.wrapper.calls();
        let next = RecordSealer::prepare(&**sealer);
        assert!(fx.wrapper.calls() > before, "asked, though not due");
        assert_eq!(next.is_err(), withdrawn);
        if withdrawn {
            assert_eq!(fx.cache.cached_keys(chain().as_str()), 0);
        }
    }
}

/// An entry that is not where it was written, or was changed, is not shown as opened, and no key
/// is asked for it.
#[test]
fn an_entry_whose_hash_does_not_fit_is_not_opened() {
    let Bed { fx, path, _dir } = bed(2);
    let p = Process::start(&fx, &path);
    let mut entries = sealed(&p);
    // The two sealed rows swapped, each with the place and the hash of the other.
    let (a, b) = entries.split_at_mut(1);
    std::mem::swap(&mut a[0].seq, &mut b[0].seq);
    std::mem::swap(&mut a[0].prev_hash, &mut b[0].prev_hash);
    std::mem::swap(&mut a[0].entry_hash, &mut b[0].entry_hash);
    for e in &entries {
        p.log.open_entry(e).expect("the envelope itself opens");
    }
    let p = Process::start(&fx, &path);
    fx.cache.forget_tenant(chain().as_str());
    let (contents, calls, _) = page(&fx, &p, &entries, soon());
    assert_eq!((contents, calls), (vec![NOT_OPENED.to_owned(); 2], 0));
}

/// What the chain says of its keys is read once for all the data keys of a page, and once for
/// its index keys.
#[test]
fn a_page_reads_the_key_records_once() {
    let mut fx = Fx::new();
    let mut envelopes = Vec::new();
    for _ in 0..6 {
        let ring = fx.ring(ACME);
        envelopes.push(fx.seal_and_write(&ring, ACME).envelope().clone());
        drop(ring);
        fx.restart();
    }
    let ring = fx.ring(ACME);
    let before = fx.chain.lookups.load(Ordering::SeqCst);
    let page = ring.page(soon());
    for e in &envelopes {
        ring.open_record_on(&page, e).unwrap();
    }
    assert_eq!(fx.chain.lookups.load(Ordering::SeqCst) - before, 2);
    // A key the chain does not name is refused as ever, with no other read.
    fx.chain.forget_all();
    let ring = fx.ring(ACME);
    fx.cache.forget_tenant(ACME);
    let page = ring.page(soon());
    for e in &envelopes[..2] {
        let e = ring.open_record_on(&page, e).unwrap_err();
        assert!(matches!(e, RingError::NotCommitted(_)), "{e}");
    }
    assert_eq!(fx.chain.lookups.load(Ordering::SeqCst) - before, 3);
}

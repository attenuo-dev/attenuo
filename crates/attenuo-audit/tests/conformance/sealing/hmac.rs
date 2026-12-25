//! The run-limit keys of `budget_meta` when they are stored sealed: the counters, windows and
//! span fingerprints go on from where the clear keys left them, the store opens with no call of
//! the key service, and what needs no key goes on without it.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use attenuo_audit::value_seal::testing::{Call, TestSealing};
use attenuo_audit::{AuditError, ChainOptions, ChangeUnit, ChargeOutcome};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::{Charge, LeaseId, LimitKind, ToolCall, WindowCharge, WindowKind};
use aws_lc_rs::hmac;
use serde_json::json;
use time::Duration;

use super::outage::go_down;
use super::{is_refused, is_unavailable, Bed};
use crate::common::{record, t0, user};
use crate::factory::{Db, Factory, Options};

on_both!(
    limits_go_on_when_their_keys_are_sealed,
    a_store_opens_while_the_key_service_is_down_and_works_after,
    a_change_unit_opens_the_keys_before_its_transaction,
    a_sealed_key_moved_or_changed_is_refused,
    the_keys_are_sealed_again_under_a_newer_data_key,
    keys_that_do_not_all_open_are_not_sealed_again,
);

const KEYS: [&str; 3] = ["value_key", "span_key", "user_key"];

fn run() -> LeaseId {
    LeaseId::new("run-limits")
}

/// One call to a repository, at most `max` times: its value is digested under `value_key`.
fn per_repo(max: u64) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: run(),
        kind: LimitKind::CallsPer,
        arg: Some("repo".into()),
        value: Some(b"\"acme/x\"".to_vec()),
        amount: 1,
        max,
        usage: false,
    }]
}

/// The hour of alice, digested under `user_key`.
fn hour() -> Vec<WindowCharge> {
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    window_charges(&user("alice"), &call, None, &[WindowKind::Hour], t0())
}

/// Two fingerprints, digested under `span_key`.
fn prints() -> [Fingerprint; 2] {
    ["alpha", "beta"].map(|t| Fingerprint::of(FingerprintKind::Entity, t))
}

fn charge(db: &Db, decision: &str, max: u64) -> Result<ChargeOutcome, AuditError> {
    let out = db
        .leases
        .charge_windowed(decision, &per_repo(max), &hour(), t0(), false);
    out.map(|(outcome, _)| outcome)
}

/// What the counters, the windows and the span index hold: the run's calls, alice's calls, and
/// the results a fingerprint is in.
fn held(db: &Db) -> Result<(Vec<u64>, Vec<u64>, usize), AuditError> {
    Ok((
        db.leases.budget_used(&per_repo(9))?,
        db.leases.window_used(&hour())?,
        db.leases.find_spans(&run(), &prints())?.len(),
    ))
}

fn stored(f: &dyn Factory, db: &Db, name: &str) -> String {
    let sql = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
    f.value(db, &sql).unwrap()
}

fn opened_keys(seen: &[Call]) -> usize {
    let is = |c: &&Call| matches!(c, Call::Open(table, _) if table == "budget_meta");
    seen.iter().filter(is).count()
}

/// HMAC-SHA-256 of `data` under the key `hex`, in hex: written here on its own, so that the
/// digests of clear keys are pinned to what they always were.
fn digest(hex: &str, data: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &hex::decode(hex).unwrap());
    hex::encode(hmac::sign(&key, data))
}

/// The digests of a clear store are HMACs under the keys of `budget_meta`; sealed, the same keys
/// give the same ones, so nothing starts again at 0 and a limit is still a limit.
fn limits_go_on_when_their_keys_are_sealed(f: &dyn Factory) {
    let clear = f.open_with(Options::default());
    let exp = t0() + Duration::hours(1);
    clear.leases.register(&run(), None, exp).unwrap();
    assert!(matches!(
        charge(&clear, "d-1", 2),
        Ok(ChargeOutcome::Charged { .. })
    ));
    clear.leases.add_spans(&run(), 1, &prints()).unwrap();
    assert_eq!(held(&clear).unwrap(), (vec![1], vec![1], 2));

    let [value, span, user_key] = KEYS.map(|name| stored(f, &clear, name));
    let counted = f.value(&clear, "SELECT value FROM budget_counters");
    assert_eq!(counted.unwrap(), digest(&value, b"\"acme/x\""));
    let who = attenuo_core::jcs::to_vec(&json!(["https://idp.example", "alice"])).unwrap();
    let window = f.value(&clear, "SELECT \"user\" FROM user_windows");
    assert_eq!(window.unwrap(), digest(&user_key, &who));
    for print in prints() {
        assert_eq!(
            f.span_rows(&clear, &digest(&span, &print.digest)),
            1,
            "a fingerprint of the clear store"
        );
    }

    let keys = Arc::new(TestSealing::default());
    let db = f.open_sealed(&clear, &keys);
    for (name, text) in KEYS.into_iter().zip([&value, &span, &user_key]) {
        let sealed = stored(f, &db, name);
        assert!(!sealed.contains(text.as_str()), "{name}");
        assert!(sealed.contains("attenuo-sealed-value-v1"), "{name}");
    }
    assert_eq!(held(&db).unwrap(), (vec![1], vec![1], 2));
    let second = charge(&db, "d-2", 2).unwrap();
    assert!(matches!(second, ChargeOutcome::Charged { used_after } if used_after == [2]));
    let third = charge(&db, "d-3", 2).unwrap();
    assert!(
        matches!(third, ChargeOutcome::Exhausted { .. }),
        "{third:?}"
    );
    db.leases.add_spans(&run(), 2, &prints()[..1]).unwrap();
    assert_eq!(held(&db).unwrap(), (vec![2], vec![2], 3));
    // The store that was open before keeps the keys it read.
    assert_eq!(held(&clear).unwrap(), (vec![2], vec![2], 3));
}

/// With the key service down the store opens, and all that needs no run-limit key works. What
/// needs one fails and stores nothing. Once the keys were opened they are kept.
fn a_store_opens_while_the_key_service_is_down_and_works_after(f: &dyn Factory) {
    let keys = Arc::new(TestSealing::default());
    let first = f.open_with(Options {
        sealing: Some(keys.clone()),
        ..Options::default()
    });
    let (calls, seen) = (
        Arc::new(AtomicU32::new(0)),
        Arc::new(std::sync::Mutex::new(vec![])),
    );
    let down = {
        let (calls, keys) = (calls.clone(), keys.clone());
        move || {
            let calls = calls.clone();
            keys.on_call(move |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(attenuo_audit::value_seal::testing::unavailable("no answer"))
            });
        }
    };
    down();
    let db = f.open_second(&first);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the open called the keys");
    db.leases
        .register(&run(), None, t0() + Duration::hours(1))
        .unwrap();
    // Nothing to digest: no key is asked for.
    assert_eq!(db.leases.budget_used(&[]).unwrap(), Vec::<u64>::new());
    assert_eq!(db.leases.window_used(&[]).unwrap(), Vec::<u64>::new());
    assert!(db.leases.find_spans(&run(), &[]).unwrap().is_empty());
    db.leases.add_spans(&run(), 1, &[]).unwrap();
    assert!(db
        .leases
        .charge_windowed("d-0", &[], &[], t0(), false)
        .is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a key was asked for");

    let refused: [Result<(), AuditError>; 6] = [
        charge(&db, "d-1", 2).map(|_| ()),
        db.leases.budget_used(&per_repo(2)).map(|_| ()),
        db.leases.window_used(&hour()).map(|_| ()),
        db.leases.add_spans(&run(), 1, &prints()),
        db.leases
            .add_message_spans(&run(), 1, &prints())
            .map(|_| ()),
        db.leases.find_spans(&run(), &prints()).map(|_| ()),
    ];
    for (i, r) in refused.iter().enumerate() {
        assert!(is_unavailable(r), "{i}: {r:?}");
        assert!(r.as_ref().is_err_and(AuditError::is_key_unusable), "{i}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 6, "each tries once");

    // The key service answers again.
    {
        let seen = seen.clone();
        keys.on_call(move |tenant, call| {
            assert_eq!(tenant, "default");
            seen.lock().unwrap().push(call.clone());
            Ok(())
        });
    }
    assert_eq!(held(&db).unwrap(), (vec![0], vec![0], 0));
    assert!(charge(&db, "d-1", 2).is_ok());
    db.leases.add_spans(&run(), 1, &prints()).unwrap();
    assert_eq!(opened_keys(&seen.lock().unwrap()), 3, "each key once");
    down();
    assert_eq!(held(&db).unwrap(), (vec![1], vec![1], 2));
    assert!(charge(&db, "d-2", 2).is_ok());
    keys.no_hook();
}

/// A unit that charges and records fingerprints after another write uses keys opened before its
/// transaction. With the key service down a unit that needs none commits, and one that charges
/// fails and stores nothing.
fn a_change_unit_opens_the_keys_before_its_transaction(f: &dyn Factory) {
    let bed = Bed::new(f);
    let db = &bed.db;
    let exp = t0() + Duration::hours(1);
    db.leases.register(&run(), None, exp).unwrap();
    let charged = |u: &dyn ChangeUnit, d: &str| {
        u.charge_windowed(d, &per_repo(9), &hour(), t0(), false)
            .map(|_| ())
    };
    go_down(&bed);
    let unit = db.recorded.begin_change();
    unit.renew(&run(), exp + Duration::hours(1), t0()).unwrap();
    assert!(is_unavailable(&charged(&*unit, "d-1")));
    assert!(is_unavailable(&unit.add_spans(&run(), 1, &prints())));
    unit.commit_with(vec![record(1)], ChainOptions::default())
        .unwrap();
    let renewed = db.tree().expires_at(&run()).unwrap();
    assert_eq!(renewed, Some(exp + Duration::hours(1)));
    // A unit whose first write is the charge.
    let unit = db.recorded.begin_change();
    assert!(is_unavailable(&charged(&*unit, "d-1")));
    drop(unit);

    bed.keys.no_hook();
    let unit = db.recorded.begin_change();
    unit.renew(&run(), exp + Duration::hours(2), t0()).unwrap();
    charged(&*unit, "d-1").unwrap();
    unit.add_spans(&run(), 1, &prints()).unwrap();
    unit.commit_with(vec![record(2)], ChainOptions::default())
        .unwrap();
    assert_eq!(held(db).unwrap(), (vec![1], vec![1], 2));
}

/// Each key opens in its own row only, and what opens must be a key. The error never shows it.
fn a_sealed_key_moved_or_changed_is_refused(f: &dyn Factory) {
    let keys = Arc::new(TestSealing::default());
    let first = f.open_with(Options {
        sealing: Some(keys.clone()),
        ..Options::default()
    });
    let set = |name: &str, text: &str| {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        f.exec(&first, &sql);
    };
    let before = KEYS.map(|name| stored(f, &first, name));
    for (i, name) in KEYS.into_iter().enumerate() {
        let short = "ab".repeat(31);
        let changed = [
            before[(i + 1) % 3].clone(),
            keys.sealer("default").hmac_key(name, &short),
            keys.sealer("default").hmac_key(name, "zq not a key"),
        ];
        for text in changed {
            set(name, &text);
            let db = f.open_second(&first);
            let got = db.leases.budget_used(&per_repo(2));
            assert!(is_refused(&got), "{name}: {got:?}");
            let why = got.unwrap_err().to_string();
            assert!(!why.contains(&short) && !why.contains("zq"), "{why}");
        }
        set(name, &before[i]);
    }
    let db = f.open_second(&first);
    assert_eq!(db.leases.budget_used(&per_repo(2)).unwrap(), vec![0]);
}

/// The three keys sealed again under a newer data key: the same keys, so every count goes on, in
/// the store that did it, in one open since before and in one opened after. Done once, and only
/// over the texts that were read.
fn the_keys_are_sealed_again_under_a_newer_data_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let (db, keys) = (&bed.db, bed.keys.sealer("default"));
    let exp = t0() + Duration::hours(1);
    db.leases.register(&run(), None, exp).unwrap();
    charge(db, "d-1", 9).unwrap();
    db.leases.add_spans(&run(), 1, &prints()).unwrap();
    let other = f.open_second(db);
    assert_eq!(held(&other).unwrap(), (vec![1], vec![1], 2));

    let rows = || KEYS.map(|name| stored(f, db, name));
    let before = rows();
    assert_eq!(
        db.raw.sealed_run_limit_keys().unwrap(),
        Some(before.clone())
    );
    // Under the key in use already.
    assert!(!db.raw.reseal_run_limit_keys(&keys).unwrap());
    assert_eq!(rows(), before);

    keys.rotate_dek();
    assert!(db.raw.reseal_run_limit_keys(&keys).unwrap());
    let now = rows();
    for (old, new) in before.iter().zip(&now) {
        assert!(old.contains("\"dek-1\"") && !old.contains("\"dek-2\""));
        assert!(new.contains("\"dek-2\"") && !new.contains("\"dek-1\""));
    }
    assert!(!db.raw.reseal_run_limit_keys(&keys).unwrap(), "done");
    assert_eq!(rows(), now);

    let after = f.open_second(db);
    for (i, db) in [db, &other, &after].into_iter().enumerate() {
        let n = i as u64 + 1;
        assert_eq!(held(db).unwrap(), (vec![n], vec![n], 2));
        charge(db, &format!("d-{}", i + 2), 9).unwrap();
    }

    // Over other texts than the ones that were read, and with a key in the clear.
    assert!(!db.raw.replace_run_limit_keys(&before, &before).unwrap());
    let mut one_old = now.clone();
    one_old[2].clone_from(&before[2]);
    assert!(!db.raw.replace_run_limit_keys(&one_old, &before).unwrap());
    let mut one_clear = before.clone();
    one_clear[1] = "ab".repeat(32);
    let clear = db.raw.replace_run_limit_keys(&now, &one_clear);
    assert!(is_refused(&clear), "{clear:?}");
    assert_eq!(rows(), now);
    assert_eq!(held(db).unwrap(), (vec![4], vec![4], 2));
}

/// Nothing is written unless all three keys open and are keys, and never under another
/// tenant's.
fn keys_that_do_not_all_open_are_not_sealed_again(f: &dyn Factory) {
    let bed = Bed::new(f);
    let (db, keys) = (&bed.db, bed.keys.sealer("default"));
    let rows = || KEYS.map(|name| stored(f, db, name));
    let before = rows();
    let set = |name: &str, text: &str| {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        f.exec(db, &sql);
    };
    keys.rotate_dek();
    for (i, name) in KEYS.into_iter().enumerate() {
        for text in [before[(i + 1) % 3].clone(), keys.hmac_key(name, "zq")] {
            set(name, &text);
            let held = rows();
            let got = db.raw.reseal_run_limit_keys(&keys);
            assert!(is_refused(&got), "{name}: {got:?}");
            assert_eq!(rows(), held, "{name}");
        }
        set(name, &before[i]);
    }
    let theirs = db.raw.reseal_run_limit_keys(&bed.keys.sealer("tenant-x"));
    assert!(is_refused(&theirs), "{theirs:?}");
    go_down(&bed);
    let down = db.raw.reseal_run_limit_keys(&keys);
    assert!(is_unavailable(&down), "{down:?}");
    assert_eq!(rows(), before);
    bed.keys.no_hook();
    assert!(db.raw.reseal_run_limit_keys(&keys).unwrap());
}

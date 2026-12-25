//! The owner's side of `encryption_replaced` ([`PostgresReplacedKeys`]): what was replaced goes
//! back in one transaction over what was read, what it replaces is kept too, and old rows are
//! deleted by age. Which kept key opens is for the caller to know (`attenuo-server`'s
//! `encryption::restore`): here the bytes stand for themselves.

use std::time::Duration;

use attenuo_audit::postgres::{PostgresEncryptionStep, PostgresReplacedKeys};
use attenuo_audit::replaced_keys::{Kept as _, KeptKey, KeyInPlace, PutBack};
use attenuo_audit::value_seal::testing::TestSealer;
use attenuo_audit::{EnableCommandError, KeyRow, KeyRowPurpose, LeaderConfig, LeaderLease};

use crate::base;
use crate::common::enabling::{key_row, HMAC_KEYS};
use crate::enable::{refused, Stopped};

const DAY: Duration = Duration::from_secs(24 * 3600);

/// Run `sql` as the owner, in the scope of `tenant`.
fn run(db: &Stopped, tenant: &str, sql: &str) {
    db.dropper
        .execute_batch(&format!(
            "BEGIN; SET LOCAL search_path TO {}; SET LOCAL attenuo.tenant = '{tenant}'; {sql}; \
             COMMIT",
            db.config.schema
        ))
        .unwrap();
}

fn insert(db: &Stopped, tenant: &str, row: &KeyRow) {
    let purpose = match row.purpose {
        KeyRowPurpose::Dek => "dek",
        KeyRowPurpose::Index => "index",
    };
    run(
        db,
        tenant,
        &format!(
            "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
             kek_version, wrapped, commitment, state, created_at) \
             VALUES ('{tenant}', '{}', '{purpose}', '{}', '{}', {}, 'first', '{}', 'active', \
             '2026-12-01T00:00:00Z')",
            row.id, row.kek_backend, row.kek_ref, row.kek_version, row.commitment
        ),
    );
}

/// What a rewrap, or somebody with the server's login, puts in the place of the key `id`.
fn replace(db: &Stopped, tenant: &str, id: &str, before: &str, version: i64, now: &str) {
    run(
        db,
        tenant,
        &format!(
            "DO $$ BEGIN IF NOT encryption_replace_wrapped('{id}', '{before}', 'file', 'kek', \
             {version}, '{now}') THEN RAISE 'not replaced'; END IF; END $$"
        ),
    );
}

fn seal_run_limits(db: &Stopped, texts: &[String; 3]) {
    for (name, text) in HMAC_KEYS.iter().zip(texts) {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        run(db, "default", &sql);
    }
}

fn replace_run_limits(db: &Stopped, before: &[String; 3], now: &[String; 3]) {
    let array = |texts: &[String; 3]| format!("ARRAY['{}']::text[]", texts.join("','"));
    run(
        db,
        "default",
        &format!(
            "DO $$ BEGIN IF NOT encryption_replace_run_limit_keys({}, {}) \
             THEN RAISE 'not replaced'; END IF; END $$",
            array(before),
            array(now)
        ),
    );
}

/// `id:bytes@version` of every key row, by id.
fn stored(step: &PostgresReplacedKeys) -> Vec<String> {
    let mut rows: Vec<_> = step.held().unwrap().keys.iter().map(shown).collect();
    rows.sort();
    rows
}

fn shown(row: &KeyInPlace) -> String {
    let bytes = String::from_utf8(row.wrapped.clone()).unwrap();
    format!("{}:{bytes}@{}", row.id, row.kek_version.unwrap_or(0))
}

/// What was kept of the key `id`, the oldest first.
fn kept(step: &PostgresReplacedKeys, id: &str) -> Vec<KeptKey> {
    let all = step.keys_of(id).unwrap();
    let of = |n: &i64| step.key(*n).unwrap().unwrap();
    all.iter().map(of).collect()
}

fn failed(e: &EnableCommandError) {
    assert!(matches!(e, EnableCommandError::Failed(_)), "{e:?}");
}

/// Keys and the run limits' keys that were replaced go back as they were, together or not at all,
/// and what stood in their place is kept in its turn. Another tenant's rows are not touched.
#[test]
fn the_owner_puts_back_what_was_replaced() {
    let Some(base) = base("the_owner_puts_back_what_was_replaced") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    for (id, purpose) in [
        ("dek-1", KeyRowPurpose::Dek),
        ("ix-1", KeyRowPurpose::Index),
    ] {
        insert(&db, "default", &key_row(id, purpose));
    }
    insert(&db, "acme", &key_row("dek-1", KeyRowPurpose::Dek));
    let sealer = TestSealer::new("default");
    let texts = |byte: &str| HMAC_KEYS.map(|name| sealer.hmac_key(name, &byte.repeat(32)));
    let (good, bad) = (texts("ab"), texts("cd"));
    seal_run_limits(&db, &good);
    replace(&db, "default", "dek-1", "first", 2, "second");
    replace(&db, "default", "dek-1", "second", 2, "garbage");
    replace(&db, "acme", "dek-1", "first", 2, "theirs");
    replace_run_limits(&db, &good, &bad);

    let step = PostgresReplacedKeys::begin(&db.config).unwrap();
    let held = step.held().unwrap();
    let as_it_was = ["dek-1:garbage@2", "ix-1:first@1"];
    assert_eq!(stored(&step), as_it_was);
    assert!(!held.clear && !held.pruned);
    assert!(held.keys.iter().all(|k| !k.recorded), "the log names none");
    let of = |k: &KeptKey| {
        let bytes = String::from_utf8(k.wrapped.clone()).unwrap();
        (k.id.clone(), bytes, k.kek_version)
    };
    let row = |bytes: &str, version| ("dek-1".to_owned(), bytes.to_owned(), version);
    let [first, second] = &kept(&step, "dek-1")[..] else {
        panic!("two rows");
    };
    assert_eq!([first, second].map(of), [row("first", 1), row("second", 2)]);
    assert!(kept(&step, "ix-1").is_empty() && step.key(second.n + 1000).unwrap().is_none());
    assert_eq!(held.run_limits.as_ref(), Some(&bad));
    let [set] = step.run_limit_sets().unwrap()[..] else {
        panic!("one set");
    };
    let limits = step.run_limit_set(set).unwrap().unwrap();
    assert_eq!(limits.sealed, good);

    // A row that is not as it was read: nothing is written, not the others either.
    let dek = held.keys.iter().find(|k| k.id == "dek-1").unwrap();
    let mut stale = dek.clone();
    stale.wrapped = b"second".to_vec();
    let now = held.run_limits.as_ref().unwrap();
    for (row, before) in [(&stale, now), (dek, &good)] {
        let back = PutBack {
            keys: vec![(row, first.clone())],
            run_limits: Some((before, limits.clone())),
        };
        failed(&step.put_back(&back).unwrap_err());
        assert_eq!(step.held().unwrap().run_limits.as_ref(), Some(&bad));
        assert_eq!(kept(&step, "dek-1").len(), 2);
        assert_eq!(step.run_limit_sets().unwrap(), [set]);
        assert_eq!(stored(&step), as_it_was);
    }
    // Nor does a kept key go into the row of another.
    let index = held.keys.iter().find(|k| k.id == "ix-1").unwrap();
    let back = PutBack {
        keys: vec![(index, second.clone())],
        run_limits: None,
    };
    failed(&step.put_back(&back).unwrap_err());

    let unchanged = "SELECT string_agg(concat_ws(' ', dek_id, commitment, state, created_at), ',' \
                     ORDER BY dek_id) FROM encryption_keys";
    let before = db.text(unchanged);
    let back = PutBack {
        keys: vec![(dek, first.clone())],
        run_limits: Some((now, limits)),
    };
    step.put_back(&back).unwrap();
    assert_eq!(stored(&step), ["dek-1:first@1", "ix-1:first@1"]);
    assert_eq!(step.held().unwrap().run_limits.as_ref(), Some(&good));
    let last = kept(&step, "dek-1").pop().unwrap();
    assert_eq!(of(&last), row("garbage", 2), "it can be undone");
    let sets = step.run_limit_sets().unwrap();
    assert_eq!((sets.len(), sets[0]), (2, set));
    assert_eq!(step.run_limit_set(sets[1]).unwrap().unwrap().sealed, bad);
    assert_eq!(db.text(unchanged), before);
    let theirs =
        db.text("SELECT encode(wrapped, 'escape') FROM encryption_keys WHERE tenant = 'acme'");
    assert_eq!(theirs.as_deref(), Some("theirs"));
}

/// A version that no KEK can have, which the server's login can write, stops no read: the row in
/// place has none, the kept one is none, and the other key is read as ever.
#[test]
fn a_row_that_is_no_key_stops_no_read() {
    let Some(base) = base("a_row_that_is_no_key_stops_no_read") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    for id in ["dek-1", "dek-2"] {
        insert(&db, "default", &key_row(id, KeyRowPurpose::Dek));
    }
    let far = i64::from(u32::MAX) + 1;
    replace(&db, "default", "dek-1", "first", far, "garbage");
    replace(&db, "default", "dek-1", "garbage", far, "more");
    let step = PostgresReplacedKeys::begin(&db.config).unwrap();
    let held = step.held().unwrap();
    assert_eq!(stored(&step), ["dek-1:more@0", "dek-2:first@1"]);
    let rows = step.keys_of("dek-1").unwrap();
    let read: Vec<_> = rows.iter().map(|n| step.key(*n).unwrap()).collect();
    assert!(matches!(&read[..], [Some(_), None]), "{read:?}");
    let dek = held.keys.iter().find(|k| k.id == "dek-1").unwrap();
    let back = PutBack {
        keys: vec![(dek, read[0].clone().unwrap())],
        run_limits: None,
    };
    step.put_back(&back).unwrap();
    assert_eq!(stored(&step), ["dek-1:first@1", "dek-2:first@1"]);
}

/// Nothing is read or put back while a node leads, and no other offline command runs beside it.
#[test]
fn nothing_is_put_back_beside_a_node_that_leads() {
    let Some(base) = base("nothing_is_put_back_beside_a_node_that_leads") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    insert(&db, "default", &key_row("dek-1", KeyRowPurpose::Dek));
    replace(&db, "default", "dek-1", "first", 2, "second");
    let step = PostgresReplacedKeys::begin(&db.config).unwrap();
    let held = step.held().unwrap();
    let first = kept(&step, "dek-1").remove(0);
    let other = PostgresEncryptionStep::begin(&db.config).unwrap_err();
    assert_eq!(refused(other), "in_use");
    let mut lease = LeaderLease::new(&db.config, LeaderConfig::new("n2")).unwrap();
    lease.try_take_over().unwrap();
    assert_eq!(refused(step.held().unwrap_err()), "in_use");
    let back = PutBack {
        keys: vec![(&held.keys[0], first)],
        run_limits: None,
    };
    assert_eq!(refused(step.put_back(&back).unwrap_err()), "in_use");
    lease.step_down().unwrap();
    assert_eq!(stored(&step), ["dek-1:second@2"]);
    step.put_back(&back).unwrap();
    assert_eq!(stored(&step), ["dek-1:first@1"]);
}

/// The kept rows that are older than the age go, of every tenant, also while a node leads. A dry
/// run counts them.
#[test]
fn kept_rows_are_deleted_by_age() {
    let Some(base) = base("kept_rows_are_deleted_by_age") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    // A name that no tenant can have, which the table takes: it holds up no other.
    run(
        &db,
        "attenuo-x",
        "INSERT INTO encryption_replaced (tenant, kind, id, kek_backend, kek_ref, kek_version, \
         wrapped, replaced_at) VALUES ('attenuo-x', 'key', 'dek-1', 'b', 'r', 1, 'none', \
         now() - interval '9 days')",
    );
    for tenant in ["default", "acme"] {
        insert(&db, tenant, &key_row("dek-1", KeyRowPurpose::Dek));
        replace(&db, tenant, "dek-1", "first", 2, "second");
        replace(&db, tenant, "dek-1", "second", 2, "third");
        run(
            &db,
            tenant,
            &format!(
                "UPDATE encryption_replaced SET replaced_at = now() - interval '3 days' \
                 WHERE tenant = '{tenant}' AND wrapped = 'first'"
            ),
        );
    }
    let left = || {
        db.text(
            "SELECT string_agg(tenant || ':' || encode(wrapped, 'escape'), ',' ORDER BY tenant, n) \
             FROM encryption_replaced",
        )
    };
    let all = "acme:first,acme:second,attenuo-x:none,default:first,default:second";
    let mut lease = LeaderLease::new(&db.config, LeaderConfig::new("n2")).unwrap();
    lease.try_take_over().unwrap();
    let step = PostgresReplacedKeys::begin(&db.config).unwrap();
    assert_eq!(step.purge(DAY * 10, false).unwrap(), 0);
    assert_eq!(step.purge(DAY * 2, true).unwrap(), 3);
    assert_eq!(left().as_deref(), Some(all));
    assert_eq!(step.purge(DAY * 2, false).unwrap(), 3);
    assert_eq!(left().as_deref(), Some("acme:second,default:second"));
    assert_eq!(step.purge(Duration::ZERO, false).unwrap(), 2);
    assert_eq!(left(), None);
    lease.step_down().unwrap();
}

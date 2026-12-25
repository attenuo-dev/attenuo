//! The key history (`KeyHistoryIn`, the table `key_history`): rows are added in one order
//! without a gap and read back as written, by the tenant they are of, the platform included;
//! two writers at once end in one row each or in a refusal; a history that was changed behind
//! the store is an error; and which key a retained checkpoint or an anchor names, whether or
//! not it verifies. The keys are made from bytes that are no secret.

use std::collections::BTreeSet;

use attenuo_audit::{
    AuditError, AuditStore, ChainOptions, KeyHistoryEvent, KeyHistoryIn, KeyHistoryRow,
    PruneLimits, KEY_HISTORY_MAX, KEY_SOURCE_FILE,
};
use attenuo_core::TenantId;

use super::signed_log::{checkpoint_seqs, fill_signed, limits, prune, signed, DIGEST};
use crate::common::record;
use crate::factory::Factory;
use crate::harness::other_handle;
use crate::support::{keys, prune_record, switched_issuer};

const T0: i64 = 1_796_120_000;

/// The row `n` of the audit key made of the byte `key`, from a file.
fn row(n: u64, key: u8) -> KeyHistoryRow {
    KeyHistoryRow::new(
        n,
        KeyHistoryEvent::Audit,
        [key; 32],
        KEY_SOURCE_FILE,
        T0,
        None,
        false,
    )
    .unwrap()
}

/// `rows` without their epochs, which the store fills in where it has one.
fn plain(mut rows: Vec<KeyHistoryRow>) -> Vec<KeyHistoryRow> {
    for r in &mut rows {
        r.epoch = None;
    }
    rows
}

#[track_caller]
fn refused(r: Result<(), AuditError>, text: &str, name: &str) {
    match r {
        Err(AuditError::Storage(why)) => assert!(why.contains(text), "{name}: {why}"),
        other => panic!("{name}: {text}: {other:?}"),
    }
}

/// Every event, with and without `longest` and `first_known`, and a source this build does not
/// know, are read back as written, in the order of `n` and not of their times. A second add goes
/// on from the last row. Rows that are not of the stored form, that leave a gap, whose number is
/// there already or that bring an epoch are refused, all of the call with them.
pub fn add_and_read_back(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let (t, log) = (&db.tenant, &db.raw_log);
    assert_eq!(log.key_history(t).unwrap(), [], "{name}");
    log.add_key_history(t, &[]).unwrap();
    assert_eq!(log.key_history(t).unwrap(), [], "{name}");

    use KeyHistoryEvent::{Audit, AuditBefore, AuditDropped, TokensDelegated, TokensDirect};
    let make = |n, event, key, source, at, longest, first| {
        KeyHistoryRow::new(n, event, [key; 32], source, at, longest, first).unwrap()
    };
    // The clock goes back between the rows.
    let first = [
        make(1, Audit, 1, "vault", T0 + 500, None, true),
        make(
            2,
            TokensDirect,
            2,
            KEY_SOURCE_FILE,
            T0 + 500,
            Some(3600),
            true,
        ),
        make(3, AuditBefore, 3, "vault", T0 + 400, None, false),
    ];
    let second = [
        make(4, AuditDropped, 3, "vault", T0 + 300, None, false),
        make(5, TokensDelegated, 2, "a_new_service", T0, Some(1), false),
    ];
    log.add_key_history(t, &first).unwrap();
    assert_eq!(plain(log.key_history(t).unwrap()), first, "{name}");
    log.add_key_history(t, &second).unwrap();
    let all = [&first[..], &second[..]].concat();
    let back = log.key_history(t).unwrap();
    assert_eq!(plain(back.clone()), all, "{name}");
    assert_eq!(
        back.iter()
            .map(KeyHistoryRow::is_external)
            .collect::<Vec<_>>(),
        [true, false, true, true, true],
        "{name}"
    );
    let epochs: BTreeSet<Option<u64>> = back.iter().map(|r| r.epoch).collect();
    assert_eq!(epochs.len(), 1, "{name}: one writer, one epoch: {epochs:?}");

    let good = row(6, 6);
    let wrong_key = KeyHistoryRow {
        public_key: [7; 32],
        ..good.clone()
    };
    refused(
        log.add_key_history(t, &[wrong_key]),
        "public key of another",
        name,
    );
    // The first is good and goes with the second.
    for (n, text) in [(8, "one more than the row before"), (6, "one more than")] {
        refused(
            log.add_key_history(t, &[good.clone(), row(n, 8)]),
            text,
            name,
        );
    }
    for n in [1, 5, 7] {
        refused(log.add_key_history(t, &[row(n, 8)]), "ends at row 5", name);
    }
    let with_epoch = KeyHistoryRow {
        epoch: Some(1),
        ..good.clone()
    };
    refused(log.add_key_history(t, &[with_epoch]), "epoch", name);
    assert_eq!(plain(log.key_history(t).unwrap()), all, "{name}: unchanged");
    log.add_key_history(t, &[good]).unwrap();
    assert_eq!(log.key_history(t).unwrap().len(), 6, "{name}");
}

/// Each tenant's history has numbers of its own and is read by that tenant alone. The platform
/// has one too, since its chain has a key of its own.
pub fn each_tenant_keeps_its_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let log = &db.raw_log;
    let tenants = [
        TenantId::default_tenant(),
        TenantId::platform(),
        TenantId::parse("tenant-b").unwrap(),
        TenantId::parse("tenant-x").unwrap(),
    ];
    for (t, key) in tenants.iter().zip(1u8..) {
        assert_eq!(log.key_history(t).unwrap(), [], "{name}: {t}");
        log.add_key_history(t, &[row(1, key), row(2, key + 10)])
            .unwrap();
    }
    for (t, key) in tenants.iter().zip(1u8..) {
        assert_eq!(
            plain(log.key_history(t).unwrap()),
            [row(1, key), row(2, key + 10)],
            "{name}: {t}"
        );
    }
}

/// Two writers that go on from the same history: each of their rows is in it once, in one order
/// without a gap, and whoever came second was told to read again. Through two handles where the
/// store has them.
pub fn two_writers_at_once_leave_no_gap(f: &dyn Factory) {
    const EACH: usize = 25;
    let name = f.name();
    let a = f.open();
    let b = other_handle(f, &a);
    let t = &a.tenant;
    let barrier = std::sync::Barrier::new(2);
    let write = |log: &dyn KeyHistoryIn, key: u8| {
        barrier.wait();
        let mut lost = 0;
        for i in 0..EACH {
            loop {
                let n = log.key_history(t).unwrap().len() as u64 + 1;
                // Two rows a time, so that half an add would show.
                let mut second = row(n + 1, key);
                second.at = T0 + i as i64;
                match log.add_key_history(t, &[row(n, key), second]) {
                    Ok(()) => break,
                    Err(AuditError::Storage(why)) if why.contains("read the history again") => {
                        lost += 1;
                    }
                    Err(e) => panic!("{name}: {e}"),
                }
            }
        }
        lost
    };
    std::thread::scope(|s| {
        let write = &write;
        let (a, b) = (&a, &b);
        let x = s.spawn(move || write(&*a.raw_log, 1));
        let y = s.spawn(move || write(&*b.raw_log, 2));
        x.join().unwrap() + y.join().unwrap()
    });
    let rows = a.raw_log.key_history(t).unwrap();
    assert_eq!(rows.len(), 4 * EACH, "{name}");
    for pair in rows.chunks(2) {
        assert_eq!(pair[0].kid, pair[1].kid, "{name}: an add is whole");
    }
    for key in [1, 2] {
        let mine = rows.iter().filter(|r| r.public_key == [key; 32]).count();
        assert_eq!(mine, 2 * EACH, "{name}: writer {key}");
    }
    assert_eq!(b.raw_log.key_history(t).unwrap(), rows, "{name}");
}

/// A full history is read whole and takes no further row; one that is longer, which only
/// a writer past the store can make, is an error that says so. Most of its rows are written in
/// one statement past the store, the first and the last ones by the store.
pub fn a_history_past_its_bound_is_an_error(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let (t, log) = (&db.tenant, &db.raw_log);
    let max = KEY_HISTORY_MAX as u64;
    log.add_key_history(t, &[row(1, 1)]).unwrap();
    f.edit_key_history(
        &db,
        &format!(
            "WITH RECURSIVE s(i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM s WHERE i < {max} - 2) \
             INSERT INTO key_history SELECT h.tenant, s.i, h.event, h.kid, h.public_key, \
             h.source, h.at, h.longest, h.first_known, h.epoch FROM key_history h, s \
             WHERE h.tenant = '{t}' AND h.n = 1"
        ),
    );
    log.add_key_history(t, &[row(max - 1, 2), row(max, 3)])
        .unwrap();
    let full = log.key_history(t).unwrap();
    assert_eq!(full.len(), KEY_HISTORY_MAX, "{name}");
    assert_eq!(plain(full).last(), Some(&row(max, 3)), "{name}");
    let mut next = row(max, 1);
    next.n += 1;
    let next_is = format!("nothing is added to the key history of tenant {t}: ");
    refused(log.add_key_history(t, &[next.clone()]), &next_is, name);
    refused(
        log.add_key_history(t, &[next]),
        "holds at most 10000 rows",
        name,
    );
    f.edit_key_history(
        &db,
        &format!(
            "INSERT INTO key_history SELECT tenant, n + 1, event, kid, public_key, source, at, \
             longest, first_known, epoch FROM key_history WHERE tenant = '{t}' AND n = {max}"
        ),
    );
    refused(
        log.key_history(t).map(|_| ()),
        "holds more than 10000 rows and is not read",
        name,
    );
}

/// A row changed behind the store is an error of every read, and so is a row that is gone: it
/// may have been the one that ended a period. An event this build does not know names the
/// version as the problem.
pub fn a_history_changed_behind_the_store_is_an_error(f: &dyn Factory) {
    let name = f.name();
    let other = row(1, 9).kid;
    for (sql, text) in [
        (
            format!("UPDATE key_history SET kid = '{other}' WHERE n = 2"),
            "public key of another",
        ),
        (
            "UPDATE key_history SET event = 'audit_paused' WHERE n = 2".into(),
            "a newer version wrote it",
        ),
        (
            "UPDATE key_history SET longest = 5 WHERE n = 2".into(),
            "longest",
        ),
        (
            "UPDATE key_history SET at = -1 WHERE n = 2".into(),
            "at is not",
        ),
        ("DELETE FROM key_history WHERE n = 2".into(), "has no row 2"),
        ("DELETE FROM key_history WHERE n = 1".into(), "has no row 1"),
    ] {
        let db = f.open();
        let (t, log) = (&db.tenant, &db.raw_log);
        log.add_key_history(t, &[row(1, 1), row(2, 2), row(3, 3)])
            .unwrap();
        f.edit_key_history(&db, &sql);
        let read = || log.key_history(t).map(|_| ());
        refused(read(), text, name);
        refused(read(), &format!("tenant {t}"), name);
    }
}

/// The key of a checkpoint or of a prune anchor that is still there is named, also when the
/// handle no longer trusts it, and no other is; a key whose checkpoints a prune took is named no
/// more, though the anchor of the prune names its own.
pub fn the_log_names_the_keys_of_what_it_retains(f: &dyn Factory) {
    let name = f.name();
    let (_, first, db) = signed(f, 2);
    let (a, raw, t) = (db.audit(), db.raw_audit(), &db.tenant);
    let named = |kid: &str| raw.log_names_signer(t, kid).unwrap();
    let kid = first.key_id();
    assert!(!named(&kid), "{name}: nothing is signed yet");
    fill_signed(a, 0, 4);
    assert!(named(&kid), "{name}");
    assert!(!named("other"), "{name}");
    assert!(!named(""), "{name}");

    let (_, second) = switched_issuer();
    a.set_checkpoint_signer(second.detached_signer()).unwrap();
    a.trust_checkpoint_keys(&keys(&first)).unwrap();
    fill_signed(a, 4, 8);
    assert!(named(&kid) && named(&second.key_id()), "{name}");

    // Through 6: the checkpoints at 2 and 4 go, the one at 6 stays with the anchor. The floor
    // of the default chain is the anchor's from the moment it is there, before the rows are
    // gone, as it is for `signing_kids`.
    let finish = || while !a.prune_step(100).unwrap().done {};
    prune(a, 6, DIGEST, &Default::default(), &limits()).unwrap();
    if t.is_default() {
        assert!(!named(&kid), "{name}: below the floor");
    }
    finish();
    assert!(!named(&kid), "{name}: the prune took its checkpoints");
    assert!(named(&second.key_id()), "{name}");
    // The next prune, by a third key: it signs the anchor and the checkpoint after the prune.
    let (_, third) = switched_issuer();
    a.set_checkpoint_signer(third.detached_signer()).unwrap();
    a.trust_checkpoint_keys(&keys(&second)).unwrap();
    assert!(!named(&third.key_id()), "{name}");
    prune(a, 8, DIGEST, &Default::default(), &limits()).unwrap();
    finish();
    assert!(named(&third.key_id()), "{name}: the prune names it");
}

/// The limits of a prune after another one: later, so that the first one's record is old enough.
fn later() -> PruneLimits {
    let mut limits = limits();
    limits.now += time::Duration::days(100);
    limits
}

/// What names a key at the edges of the prunes: the checkpoint at the boundary, which stays, is
/// the only one of the first key; and after the next prune, by a third key, the second key is
/// named by the older anchor alone. That prune took the first key's checkpoint, so nothing
/// names that key any more.
pub fn the_edges_of_a_prune_name_their_keys(f: &dyn Factory) {
    let name = f.name();
    let (_, first, db) = signed(f, 2);
    let (a, raw, t) = (db.audit(), db.raw_audit(), &db.tenant);
    let named = |key: &attenuo_token::Issuer| raw.log_names_signer(t, &key.key_id()).unwrap();
    let kept = |key: &attenuo_token::Issuer| -> Vec<u64> {
        a.checkpoints_between(0, u64::MAX)
            .unwrap()
            .iter()
            .filter(|c| c.kid == key.key_id())
            .map(|c| c.seq)
            .collect()
    };
    let finish = || while !a.prune_step(100).unwrap().done {};
    let next_key = |before: &[&attenuo_token::Issuer]| {
        let (_, key) = switched_issuer();
        a.set_checkpoint_signer(key.detached_signer()).unwrap();
        for old in before {
            a.trust_checkpoint_keys(&keys(old)).unwrap();
        }
        key
    };
    fill_signed(a, 0, 6);
    let second = next_key(&[&first]);
    prune(a, 6, DIGEST, &Default::default(), &limits()).unwrap();
    finish();
    assert_eq!(kept(&first), [6], "{name}: the checkpoint at the boundary");
    assert!(named(&first) && named(&second), "{name}");

    let third = next_key(&[&first, &second]);
    fill_signed(a, 10, 16);
    let last = *checkpoint_seqs(a).last().unwrap();
    prune(a, last, DIGEST, &Default::default(), &later()).unwrap();
    finish();
    assert!(
        kept(&first).is_empty() && kept(&second).is_empty(),
        "{name}"
    );
    assert!(named(&second), "{name}: the older anchor alone names it");
    assert!(!named(&first), "{name}: nothing names it any more");
    assert!(named(&third), "{name}");
}

/// The default tenant's answer covers the tenants' chains that the store's own signer signs, as
/// `signing_kids` does, and leaves out a chain with a key of its own; each tenant's answer is
/// of its own chain.
pub fn the_chains_of_the_tenants_count_as_signing_kids_counts_them(f: &dyn Factory) {
    let name = f.name();
    let (_, store, db) = signed(f, 2);
    let log = db.raw_audit();
    let t = |s: &str| TenantId::parse(s).unwrap();
    let (shared, own, idle) = (t("chain-a"), t("chain-b"), t("chain-c"));
    let default = TenantId::default_tenant();
    let key = switched_issuer().1;
    log.chain_set_signer(&own, Some(key.detached_signer()))
        .unwrap();
    for tenant in [&shared, &own] {
        for i in 0..2 {
            log.chain_append(tenant, crate::common::record(i), Default::default())
                .unwrap();
        }
        log.chain_settle_checkpoints(tenant).unwrap();
    }
    let named = |tenant: &TenantId, kid: &str| log.log_names_signer(tenant, kid).unwrap();
    let (store, key) = (store.key_id(), key.key_id());
    assert!(named(&shared, &store) && named(&own, &key), "{name}");
    assert!(!named(&shared, &key) && !named(&own, &store), "{name}");
    assert!(!named(&idle, &store) && !named(&idle, &key), "{name}");
    assert!(named(&default, &store), "{name}");
    assert!(!named(&default, &key), "{name}: a key of the chain's own");
    let kids = log.signing_kids().unwrap();
    assert!(kids.contains(&store) && !kids.contains(&key), "{name}");
}

/// A key of the store's signer that only the anchor of a tenant's chain names is named for the
/// default tenant too, and one that only the platform's chain names is not: that chain is no
/// tenant's, and `signing_kids` leaves it out as well.
pub fn the_default_answer_takes_a_tenants_anchor_and_not_the_platforms_chain(f: &dyn Factory) {
    let name = f.name();
    let default = TenantId::default_tenant();
    let settled = |log: &dyn AuditStore, t: &TenantId, from: usize| {
        for i in from..from + 4 {
            log.chain_append(t, record(i), ChainOptions::default())
                .unwrap();
            log.chain_settle_checkpoints(t).unwrap();
        }
    };

    let (_, first, db) = signed(f, 2);
    let log = db.raw_audit();
    let chain = TenantId::parse("chain-a").unwrap();
    let named = |t: &TenantId, key: &str| log.log_names_signer(t, key).unwrap();
    let prune = |limits: PruneLimits| {
        let r = log.chain_retention(&chain).unwrap();
        let last = log
            .chain_checkpoints_between(&chain, 0, u64::MAX)
            .unwrap()
            .last()
            .unwrap()
            .seq;
        r.prune_through_expecting(last, None, &Default::default(), &limits, &prune_record)
            .unwrap();
        while !r.prune_step(100).unwrap().done {}
    };
    settled(log, &chain, 0);
    prune(limits());
    let (_, second) = switched_issuer();
    log.set_checkpoint_signer(second.detached_signer()).unwrap();
    log.trust_checkpoint_keys(&keys(&first)).unwrap();
    settled(log, &chain, 10);
    prune(later());
    let kid = first.key_id();
    assert!(
        log.chain_checkpoints_between(&chain, 0, u64::MAX)
            .unwrap()
            .iter()
            .all(|c| c.kid != kid),
        "{name}: the anchor alone names the first key"
    );
    assert!(named(&chain, &kid) && named(&default, &kid), "{name}");
    let other = TenantId::parse("chain-b").unwrap();
    assert!(!named(&other, &kid), "{name}");

    let (_, first, db) = signed(f, 2);
    let log = db.raw_audit();
    let named = |t: &TenantId, key: &str| log.log_names_signer(t, key).unwrap();
    let platform = TenantId::platform();
    settled(log, &platform, 0);
    let kid = first.key_id();
    assert!(named(&platform, &kid), "{name}");
    assert!(!named(&default, &kid), "{name}: the platform's chain alone");
    assert!(!log.signing_kids().unwrap().contains(&kid), "{name}");
}

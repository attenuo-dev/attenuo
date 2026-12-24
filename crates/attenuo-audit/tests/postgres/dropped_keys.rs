//! Delivery rows of a checkpoint sink signed by a store key that a keys reload dropped
//! (`postgres/deliveries.rs`): on a tenant's chain and on the platform chain such a row counts
//! when the database recorded it before the drop of the key; rows that name a key the handle
//! does not hold are passed over, however many; and a key that signed the newest delivery of a
//! chain keeps a ceiling, whose time says when it was dropped.

use std::collections::BTreeSet;

use attenuo_audit::postgres::{
    statements_of_this_thread, Delivery, DeliveryKind, CHAINS_PER_READ, DELIVERY_SCAN_MAX,
};
use attenuo_audit::{
    AuditChainsIn, AuditLog, AuditRetention, AuditSink, ChainOptions, ChainRef, CheckpointTrust,
    ClusterStore, LeaderLease, PostgresAudit,
};
use attenuo_core::TenantId;
use attenuo_token::Issuer;

use crate::audit::{issuer, keys_of, limits, prune_record};
use crate::cluster::Bare;
use crate::common::record;
use crate::replication::led_log;

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    match name {
        "platform" => TenantId::platform(),
        "default" => TenantId::default_tenant(),
        name => TenantId::parse(name).unwrap(),
    }
}

/// A leader whose delivery rows are signed by the store's key, with the chains of tenants and
/// of the platform under keys of their own.
struct Bed {
    db: Bare,
    lease: LeaderLease,
    log: PostgresAudit,
}

impl Bed {
    fn new(test: &str, node: &Issuer) -> Option<Self> {
        let db = Bare::new(test)?;
        let (lease, log) = led_log(&db, "sink-a", node);
        log.chains_require_own_keys();
        Some(Self { db, lease, log })
    }

    /// `n` records more on the chain of `name`, its checkpoint signed: its seq and hash.
    fn write(&mut self, name: &str, n: usize) -> (u64, String) {
        self.lease.tick().unwrap();
        if name == "default" {
            for i in 0..n {
                self.log.append(record(i)).unwrap();
            }
            let now = time::OffsetDateTime::now_utc();
            let cp = self.log.checkpoint_signed(now).unwrap();
            return (cp.seq, cp.head_hash);
        }
        let tenant = t(name);
        if self.log.chain_signer_kid(&tenant).is_none() {
            self.log
                .chain_set_signer(&tenant, Some(issuer().detached_signer()))
                .unwrap();
        }
        for i in 0..n {
            self.log.chain_append(&tenant, record(i), PLAIN).unwrap();
        }
        let now = time::OffsetDateTime::now_utc();
        self.log.chains_checkpoint_if_new(now).unwrap();
        let cp = self
            .log
            .chain_checkpoints_before(&tenant, u64::MAX, 1)
            .unwrap()
            .remove(0);
        (cp.seq, cp.head_hash)
    }

    /// `n` records more on the chain of `name`, and the delivery of its checkpoint: the seq.
    fn deliver(&mut self, name: &str, n: usize) -> u64 {
        let (seq, hash) = self.write(name, n);
        assert!(self
            .log
            .record_delivery_in(
                &ChainRef::of(&t(name)),
                DeliveryKind::Checkpoint,
                seq,
                &hash
            )
            .unwrap());
        seq
    }

    /// A keys reload on the leader: `signer` signs from here on, and `listed` are the keys of
    /// the file. The ceilings of the keys it leaves out are stored first, as the server does.
    fn reload(&mut self, signer: &Issuer, listed: &[&Issuer]) -> CheckpointTrust {
        self.lease.tick().unwrap();
        let keys = keys_of(listed);
        let plan = self.log.plan_checkpoint_trust(&keys).unwrap();
        let cluster = ClusterStore::open(&self.db.config, &self.lease.fence(), "a").unwrap();
        for (kid, key, ceiling) in plan.ceilings() {
            cluster
                .record_key_ceiling(kid, key, ceiling, &signer.detached_signer())
                .unwrap();
        }
        self.log
            .set_checkpoint_signer(signer.detached_signer())
            .unwrap();
        self.log.apply_checkpoint_trust(plan.clone());
        plan
    }

    /// A node that starts with `signer` and the keys `listed`: what it trusts beyond them is
    /// what the database has.
    fn started(&self, signer: &Issuer, listed: &[&Issuer]) -> PostgresAudit {
        let log = PostgresAudit::open(&self.db.config, &self.lease.fence())
            .unwrap()
            .with_checkpointing(signer.detached_signer(), 4)
            .with_delivery_sink("sink-a");
        let trust = log.listed_checkpoint_trust(&keys_of(listed)).unwrap();
        log.apply_checkpoint_trust(trust);
        log
    }

    /// Rows of the chain of `name` signed by `by`, stored as they are given, past the guards:
    /// each a seq and its time in microseconds since 1970.
    fn plant(&self, name: &str, by: &Issuer, rows: impl IntoIterator<Item = (u64, i64)>) {
        let chain = ChainRef::of(&t(name));
        let signer = by.detached_signer();
        let digest = "ab".repeat(32);
        let kind = DeliveryKind::Checkpoint;
        let values: Vec<String> = rows
            .into_iter()
            .map(|(seq, at)| {
                let row = Delivery::signed_in(&chain, kind, seq, &digest, "sink-a", &signer);
                let signature = row.unwrap().signature;
                format!("({seq}, '{}', '{signature}', {at})", signer.kid())
            })
            .collect();
        self.insert(name, &format!("VALUES {}", values.join(", ")));
    }

    /// `n` rows of the chain of `name` from seq `from` on that name the key `kid` and carry no
    /// signature of it, recorded at `at`.
    fn junk(&self, name: &str, kid: &str, from: u64, n: i64, at: i64) {
        self.insert(
            name,
            &format!(
                "SELECT {from} + g, '{kid}', 'junk-{name}-{from}-' || g, {at} \
                 FROM generate_series(0, {n} - 1) g"
            ),
        );
    }

    fn insert(&self, name: &str, rows: &str) {
        let chain = match name {
            "default" => "NULL".to_owned(),
            name => format!("'{name}'"),
        };
        self.db
            .sql(&format!(
                "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                 INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, \
                     kid, signature, delivered_at, chain) \
                 SELECT 'checkpoint', r.seq, repeat('ab', 32), 'sink-a', 1, 'a', r.kid, \
                     r.signature, timestamptz 'epoch' + r.at * interval '1 microsecond', {chain} \
                 FROM ({rows}) AS r(seq, kid, signature, at); \
                 ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER"
            ))
            .unwrap();
    }

    /// As many ceilings as one read of them takes, of no key and signed by none.
    fn fill_ceilings(&self) {
        self.db
            .sql(
                "INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
                     signature, recorded_at) \
                 SELECT 'k' || g, 's', decode(repeat('00', 32), 'hex'), 0, 's', now() \
                 FROM generate_series(1, 4096) g",
            )
            .unwrap();
    }

    /// A prune of the chain of `name` through `seq`: its anchor.
    fn prune(&mut self, name: &str, seq: u64) -> attenuo_audit::Anchor {
        self.lease.tick().unwrap();
        let retention = self.log.chain_retention(&t(name)).unwrap();
        retention
            .prune_through_expecting(seq, None, &Default::default(), &limits(), &prune_record)
            .unwrap();
        retention.newest_anchor().unwrap().unwrap().anchor
    }

    /// The delivery of `anchor` of the chain of `name`.
    fn deliver_anchor(&mut self, name: &str, anchor: &attenuo_audit::Anchor) {
        self.lease.tick().unwrap();
        let chain = ChainRef::of(&t(name));
        let (seq, hash) = (anchor.through_seq, &anchor.through_hash);
        assert!(self
            .log
            .record_delivery_in(&chain, DeliveryKind::Anchor, seq, hash)
            .unwrap());
    }

    /// What a prune of the chain of `name` through `seq` that waits for the sink would find.
    fn guards(&self, name: &str, seq: u64) -> attenuo_audit::PlanGuards {
        let limits = attenuo_audit::PruneLimits {
            sink: Some(attenuo_audit::SinkProgress {
                degraded: false,
                delivered_through: None,
            }),
            ..limits()
        };
        let retention = self.log.chain_retention(&t(name)).unwrap();
        let plan = retention.prune_plan(attenuo_audit::PlanBound::Through(seq), &limits);
        plan.unwrap().guards
    }

    fn now(&self) -> i64 {
        self.db
            .value("SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint")
    }

    /// When the ceiling of `kid` signed by `by` was recorded, in microseconds since 1970.
    fn dropped_at(&self, kid: &str, by: &Issuer) -> i64 {
        self.db.value(&format!(
            "SELECT (extract(epoch FROM recorded_at) * 1000000)::bigint \
             FROM audit_key_ceilings WHERE kid = '{kid}' AND signer_kid = '{}'",
            by.key_id()
        ))
    }
}

/// How many reads of `log` found delivery rows of a chain and none that counts.
fn unknown(log: &PostgresAudit) -> u64 {
    log.deliveries_unknown()
        .load(std::sync::atomic::Ordering::Relaxed)
}

fn delivered_one(log: &PostgresAudit, name: &str) -> Result<Option<u64>, String> {
    log.delivered_through_in(&ChainRef::of(&t(name)))
        .map_err(|e| e.to_string())
}

/// The newest delivery `log` knows of the chain of `name`: every read of it gives the same.
fn delivered(log: &PostgresAudit, name: &str) -> Result<Option<u64>, String> {
    let tenant = t(name);
    let text = |e: attenuo_audit::AuditError| e.to_string();
    let one = delivered_one(log, name);
    let each = log
        .delivered_through_each(std::slice::from_ref(&tenant))
        .unwrap();
    assert_eq!(each.into_iter().next().unwrap().map_err(text), one);
    let view = log.rollback_view_in(&ChainRef::of(&tenant), None);
    assert_eq!(view.map(|v| v.delivered_seq).map_err(text), one);
    let views = log.rollback_view_each(&[(tenant, None)]).unwrap();
    let view = views.into_iter().next().unwrap();
    assert_eq!(view.map(|v| v.delivered_seq).map_err(text), one);
    one
}

/// A key a reload dropped vouches, on a tenant's chain and on the platform chain, for the
/// deliveries recorded before the drop: on the node that dropped it and on one that starts
/// after. The seq does not matter: the ceiling is a seq of the default chain, and here it is
/// below every one of theirs.
#[test]
fn a_delivery_recorded_before_the_ceiling_of_its_key_counts_on_a_tenants_chain() {
    let (old, new) = (issuer(), issuer());
    let test = "a_delivery_recorded_before_the_ceiling_of_its_key_counts_on_a_tenants_chain";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 2);
    let acme = bed.deliver("acme", 7);
    let platform = bed.deliver("platform", 5);
    let plan = bed.reload(&new, &[&new]);
    assert_eq!(plan.ceiling(&old.key_id()), Some(2));
    for log in [&bed.log, &bed.started(&new, &[&new])] {
        assert_eq!(delivered(log, "acme"), Ok(Some(acme)));
        assert_eq!(delivered(log, "platform"), Ok(Some(platform)));
        assert_eq!(unknown(log), 0);
    }
    // What the new key signs is newer, and counts.
    let newer = bed.deliver("acme", 3);
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(newer)));
}

/// A row recorded at the very time of the drop, or after it, counts for nothing; one a
/// microsecond before counts. The rows after the drop hide none before it, however many.
#[test]
fn a_delivery_recorded_after_it_counts_for_nothing() {
    let (old, new) = (issuer(), issuer());
    let test = "a_delivery_recorded_after_it_counts_for_nothing";
    for name in ["acme", "platform"] {
        let Some(mut bed) = Bed::new(test, &old) else {
            return;
        };
        let seq = bed.deliver(name, 3);
        bed.reload(&new, &[&new]);
        let at = bed.dropped_at(&old.key_id(), &new);
        bed.plant(name, &old, [(50, at), (51, at + 1), (52, at + 60_000_000)]);
        for log in [&bed.log, &bed.started(&new, &[&new])] {
            assert_eq!(delivered(log, name), Ok(Some(seq)), "{name}");
        }
        bed.plant(name, &old, [(40, at - 1)]);
        assert_eq!(delivered(&bed.log, name), Ok(Some(40)), "{name}");
        let after = (100..400).map(|seq| (seq, at + 1_000));
        bed.plant(name, &old, after);
        assert_eq!(delivered(&bed.log, name), Ok(Some(40)), "{name}");
        // The key listed again counts for all of them.
        let again = bed.started(&new, &[&new, &old]);
        assert_eq!(delivered(&again, name), Ok(Some(399)), "{name}");
    }
}

/// A key dropped, listed again and dropped again keeps the time of its first drop: the rows it
/// signed in between count for nothing, and hide none before.
#[test]
fn the_earliest_time_of_a_dropped_key_is_the_one_that_counts() {
    let (old, new, third) = (issuer(), issuer(), issuer());
    let test = "the_earliest_time_of_a_dropped_key_is_the_one_that_counts";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 2);
    let first = bed.deliver("acme", 3);
    bed.reload(&new, &[&new]);
    let at = bed.dropped_at(&old.key_id(), &new);
    bed.reload(&old, &[&old, &new, &third]);
    let between = bed.deliver("acme", 3);
    assert!(between > first);
    let now = bed.now();
    bed.plant("acme", &old, (100..400).map(|seq| (seq, now)));
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(399)));
    // Dropped again under another signer: a second row, of a later time.
    bed.reload(&third, &[&new, &third]);
    assert!(bed.dropped_at(&old.key_id(), &third) > at);
    for log in [&bed.log, &bed.started(&third, &[&new, &third])] {
        assert_eq!(delivered(log, "acme"), Ok(Some(first)));
    }
}

/// A key's time stays that of its drop when the key that signed its ceiling is dropped too, and
/// the signer after that one: the later reloads store the ceiling again, with their own times,
/// and what the key signed in between never counts. Each signer keeps a ceiling for as long,
/// though it signed no row of any chain.
#[test]
fn a_later_reload_moves_the_time_of_no_dropped_key() {
    let (old, second, third, fourth) = (issuer(), issuer(), issuer(), issuer());
    let test = "a_later_reload_moves_the_time_of_no_dropped_key";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let seq = bed.deliver("acme", 3);
    bed.reload(&second, &[&second]);
    let at = bed.dropped_at(&old.key_id(), &second);
    bed.plant("acme", &old, [(50, at + 1)]);
    for (signer, before) in [
        (&third, vec![&old, &second]),
        (&fourth, vec![&old, &second, &third]),
    ] {
        let plan = bed.reload(signer, &[signer]);
        let kept: BTreeSet<String> = plan.ceilings().map(|(k, _, _)| k.to_owned()).collect();
        assert_eq!(kept, before.iter().map(|k| k.key_id()).collect());
        assert!(bed.dropped_at(&old.key_id(), signer) > at + 1);
        for log in [&bed.log, &bed.started(signer, &[signer])] {
            assert_eq!(delivered(log, "acme"), Ok(Some(seq)));
        }
    }
    // Once a key in force signed the newest delivery, the next reload keeps none of them.
    let newer = bed.deliver("acme", 3);
    let plan = bed.reload(&fourth, &[&fourth]);
    assert_eq!(plan.ceilings().count(), 0);
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(newer)));
}

/// The signer of a key's first ceiling can go with no ceiling of its own: by a node that starts
/// without it, or by a reload once no row needs it. A later ceiling of the key, stored while the
/// signer was still listed, then gives a later time than that of the drop, so the key has none:
/// what it signed after its drop never counts. The keys listed again tell the time again.
#[test]
fn a_dropped_key_has_no_time_once_the_signer_of_its_first_ceiling_is_gone() {
    let (old, second, third) = (issuer(), issuer(), issuer());
    let test = "a_dropped_key_has_no_time_once_the_signer_of_its_first_ceiling_is_gone";
    for by_reload in [true, false] {
        let Some(mut bed) = Bed::new(test, &old) else {
            return;
        };
        let seq = bed.deliver("acme", 3);
        bed.reload(&second, &[&second]);
        let at = bed.dropped_at(&old.key_id(), &second);
        bed.plant("acme", &old, [(1_000, at + 1)]);
        bed.reload(&third, &[&third, &second]);
        assert!(bed.dropped_at(&old.key_id(), &third) > at + 1);
        assert_eq!(delivered(&bed.log, "acme"), Ok(Some(seq)));
        // By a reload: the newest delivery that counts is by the key in force, so no other key
        // is kept.
        let newer = by_reload.then(|| {
            let newer = bed.deliver("acme", 3);
            assert_eq!(bed.reload(&third, &[&third]).ceilings().count(), 0);
            newer
        });
        let log = bed.started(&third, &[&third]);
        assert_eq!(delivered(&log, "acme"), Ok(newer));
        assert_eq!(unknown(&log) > 0, !by_reload);
        let again = bed.started(&third, &[&third, &second]);
        assert_eq!(delivered(&again, "acme"), Ok(newer.or(Some(seq))));
        // So does a reload of the node that could not tell it.
        bed.log = log;
        bed.reload(&third, &[&third, &second]);
        assert_eq!(delivered(&bed.log, "acme"), Ok(newer.or(Some(seq))));
    }
}

/// A ceiling whose signer is not known takes the time of its key only when it was recorded before
/// the ones that verify and names the key it is of. The other dropped keys keep theirs.
#[test]
fn an_earlier_ceiling_of_an_unknown_signer_takes_the_time_of_its_key() {
    let (first, old, new, listed) = (issuer(), issuer(), issuer(), issuer());
    let test = "an_earlier_ceiling_of_an_unknown_signer_takes_the_time_of_its_key";
    let Some(mut bed) = Bed::new(test, &first) else {
        return;
    };
    let beta = bed.deliver("beta", 3);
    bed.reload(&old, &[&old]);
    let acme = bed.deliver("acme", 3);
    bed.reload(&new, &[&new, &listed]);
    let at = bed.dropped_at(&old.key_id(), &new);
    let key = hex::encode(old.detached_signer().public_key());
    let weak = "00".repeat(32);
    for (signer, key, at, known) in [
        ("unknown", &key, at + 1, true),
        ("unknown", &key, at, true),
        ("unknown", &weak, at - 1, true),
        // Its signer is known, and did not sign it.
        (listed.key_id().as_str(), &key, at - 1, true),
        ("unknown", &key, at - 1, false),
    ] {
        bed.db
            .sql(&format!(
                "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
                 DELETE FROM audit_key_ceilings WHERE signature = 'junk'; \
                 INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
                     signature, recorded_at) VALUES ('{}', '{signer}', decode('{key}', 'hex'), 0, \
                     'junk', timestamptz 'epoch' + {at} * interval '1 microsecond'); \
                 ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER",
                old.key_id()
            ))
            .unwrap();
        for log in [&bed.log, &bed.started(&new, &[&new, &listed])] {
            let found = delivered(log, "acme");
            assert_eq!(found, Ok(known.then_some(acme)), "{signer} {key} {at}");
            assert_eq!(delivered(log, "beta"), Ok(Some(beta)));
        }
    }
}

/// A ceiling whose signature does not verify under a key the keys file lists says nothing of
/// when its key was dropped: with no other, no delivery of that key counts. Neither does a
/// ceiling when the rows of the table fill a read, for an earlier one may be past it.
#[test]
fn a_ceiling_that_does_not_verify_gives_no_time() {
    let (old, new, other) = (issuer(), issuer(), issuer());
    let test = "a_ceiling_that_does_not_verify_gives_no_time";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 2);
    let seq = bed.deliver("acme", 3);
    // The reload is planned and put in force, and its ceiling is not stored.
    let plan = bed.log.plan_checkpoint_trust(&keys_of(&[&new])).unwrap();
    bed.log
        .set_checkpoint_signer(new.detached_signer())
        .unwrap();
    bed.log.apply_checkpoint_trust(plan);
    assert_eq!(delivered(&bed.log, "acme"), Ok(None));
    let cluster = ClusterStore::open(&bed.db.config, &bed.lease.fence(), "a").unwrap();
    let key = old.detached_signer().public_key();
    let store = |by: &Issuer| {
        cluster
            .record_key_ceiling(&old.key_id(), &key, 2, &by.detached_signer())
            .unwrap();
    };
    // Signed by a key nobody lists, and by the dropped key itself.
    store(&other);
    store(&old);
    assert_eq!(delivered(&bed.log, "acme"), Ok(None));
    // A row in the name of the listed key, with a signature that is not its own.
    bed.db
        .sql(&format!(
            "INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, signature, \
                 recorded_at) SELECT kid, '{}', public_key, ceiling, signature, now() \
             FROM audit_key_ceilings WHERE signer_kid = '{}'",
            new.key_id(),
            other.key_id()
        ))
        .unwrap();
    assert_eq!(delivered(&bed.log, "acme"), Ok(None));
    assert!(unknown(&bed.log) > 0);
    // The reads of one check that found no time look for it again.
    let reads = bed.log.rollback_reads();
    let read = || {
        reads
            .delivered_through_in(&ChainRef::of(&t("acme")))
            .unwrap()
    };
    assert_eq!(read(), None);
    bed.db
        .sql(&format!(
            "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
             DELETE FROM audit_key_ceilings WHERE signer_kid IN ('{}', '{}'); \
             ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER",
            new.key_id(),
            other.key_id()
        ))
        .unwrap();
    store(&new);
    assert_eq!(read(), Some(seq));
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(seq)));
    bed.fill_ceilings();
    assert_eq!(delivered(&bed.log, "acme"), Ok(None));
}

/// Rows that name a key the handle does not hold are passed over, however many are in front of
/// one that counts: 255 the first read passes over, more the second does. With none behind
/// them no delivery is known, and that is counted, not an error. On every kind of chain.
#[test]
fn deliveries_of_keys_not_held_are_passed_over() {
    let (node, gone) = (issuer(), issuer());
    let test = "deliveries_of_keys_not_held_are_passed_over";
    let Some(mut bed) = Bed::new(test, &node) else {
        return;
    };
    for name in ["acme", "platform", "default"] {
        let seq = bed.deliver(name, 3);
        for (from, n) in [(1_000, 255), (2_000, 1), (3_000, 1), (4_000, 743)] {
            bed.junk(name, "gone", from, n, 0);
            assert_eq!(delivered(&bed.log, name), Ok(Some(seq)), "{name} {from}");
        }
    }
    assert_eq!(unknown(&bed.log), 0);
    // Signed well, by a key that was dropped with no ceiling, and none behind them.
    for (name, n) in [("few", 255), ("full", 256), ("many", 1_000)] {
        bed.write(name, 3);
        bed.plant(name, &gone, (1_000..1_000 + n).map(|seq| (seq, 0)));
        let before = unknown(&bed.log);
        assert_eq!(delivered(&bed.log, name), Ok(None), "{name}");
        assert_eq!(unknown(&bed.log), before + 4, "{name}");
    }
    // A chain with no row at all is not counted.
    let before = unknown(&bed.log);
    bed.write("idle", 3);
    assert_eq!(delivered(&bed.log, "idle"), Ok(None));
    assert_eq!(unknown(&bed.log), before);
}

/// Rows that name a key the handle holds and do not verify under it are not passed over for
/// ever: at 256 of them one that verifies may be behind, and the read fails. So for a dropped
/// key too, of the rows recorded before its drop.
#[test]
fn rows_that_name_a_held_key_and_do_not_verify_still_fail_closed() {
    let (old, new) = (issuer(), issuer());
    let test = "rows_that_name_a_held_key_and_do_not_verify_still_fail_closed";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let fails = |log: &PostgresAudit, name: &str| {
        let why = delivered(log, name).unwrap_err();
        assert!(why.contains("do not verify"), "{name}: {why}");
    };
    for name in ["acme", "platform", "default"] {
        let seq = bed.deliver(name, 3);
        bed.junk(name, &old.key_id(), 1_000, DELIVERY_SCAN_MAX - 1, 0);
        assert_eq!(delivered(&bed.log, name), Ok(Some(seq)), "{name}");
        bed.junk(name, &old.key_id(), 2_000, 1, 0);
        fails(&bed.log, name);
        // Rows of a key that is not held, in front, change nothing.
        bed.junk(name, "gone", 3_000, 600, 0);
        fails(&bed.log, name);
    }
    let late = bed.deliver("late", 3);
    bed.reload(&new, &[&new]);
    for name in ["acme", "platform"] {
        fails(&bed.log, name);
    }
    let now = bed.now();
    bed.junk("late", &old.key_id(), 1_000, 600, now);
    assert_eq!(delivered(&bed.log, "late"), Ok(Some(late)));
}

/// A reload keeps a ceiling for a key that signed no row the default chain holds and the newest
/// delivery of another chain, a chain whose tenant this handle has no keys of included. The
/// ceiling is 0, below the first entry, and by it the key vouches for no checkpoint and no
/// delivery of the default chain. A key that signed neither is not kept.
#[test]
fn a_dropped_key_that_signed_a_newest_delivery_keeps_a_ceiling() {
    let (first, old, idle, new) = (issuer(), issuer(), issuer(), issuer());
    let test = "a_dropped_key_that_signed_a_newest_delivery_keeps_a_ceiling";
    for name in ["acme", "platform"] {
        let Some(mut bed) = Bed::new(test, &first) else {
            return;
        };
        let (seq, hash) = bed.write("default", 1);
        assert_eq!(seq, 1);
        bed.reload(&idle, &[&idle, &first]);
        bed.reload(&old, &[&old, &idle, &first]);
        let delivery = bed.deliver(name, 3);
        // By a node that has none of the chain's keys.
        bed.log = bed.started(&old, &[&old, &idle, &first]);
        let plan = bed.reload(&new, &[&new, &first]);
        assert_eq!(plan.ceiling(&old.key_id()), Some(0), "{name}");
        assert!(!plan.kids().any(|k| k == idle.key_id()), "{name}");

        // The first entry with a checkpoint and a delivery of it, both by the dropped key.
        let now = time::OffsetDateTime::now_utc();
        let signer = old.detached_signer();
        let cp = attenuo_audit::Checkpoint::sign(&signer, 1, &hash, now).unwrap();
        bed.db
            .sql(&format!(
                "ALTER TABLE checkpoints DISABLE TRIGGER USER; \
                 UPDATE checkpoints SET kid = '{}', signature = '{}', at = '{}' WHERE seq = 1; \
                 ALTER TABLE checkpoints ENABLE TRIGGER USER",
                cp.kid, cp.signature, cp.at
            ))
            .unwrap();
        bed.plant("default", &old, [(1, 0)]);
        for log in [&bed.log, &bed.started(&new, &[&new, &first])] {
            assert_eq!(delivered(log, name), Ok(Some(delivery)), "{name}");
            assert_eq!(delivered(log, "default"), Ok(None), "{name}");
            assert_eq!(log.last_checkpoint().unwrap(), None);
            assert!(log.checkpoints_between(0, 9).unwrap().is_empty());
            let trust = log.checkpoint_trust();
            assert_eq!(trust.ceiling(&old.key_id()), Some(0));
            assert!(trust.verify_default(&cp).is_err());
            let view = log.rollback_view(Some(1)).unwrap();
            let unsigned = Some((String::new(), String::new()));
            assert_eq!(view.checkpoint_at_reference, unsigned);
            assert!(!log.signing_kids().unwrap().contains(&old.key_id()));
        }
        // The key signed no row the log takes for signed, so it stays at 0.
        let plan = bed.reload(&new, &[&new]);
        assert_eq!(plan.ceiling(&old.key_id()), Some(0), "{name}");
    }
}

/// A key that signed the newest delivered anchor of a chain and nothing newer keeps a ceiling
/// too, and that anchor stays shipped.
#[test]
fn a_dropped_key_that_signed_a_newest_anchor_delivery_keeps_a_ceiling() {
    let (first, old, new) = (issuer(), issuer(), issuer());
    let test = "a_dropped_key_that_signed_a_newest_anchor_delivery_keeps_a_ceiling";
    let Some(mut bed) = Bed::new(test, &first) else {
        return;
    };
    bed.write("default", 1);
    bed.deliver("acme", 8);
    bed.reload(&old, &[&old, &first]);
    let anchor = bed.prune("acme", 4);
    bed.deliver_anchor("acme", &anchor);
    // The newest checkpoint delivered is by a key that stays.
    bed.reload(&first, &[&old, &first]);
    bed.deliver("acme", 3);
    let plan = bed.reload(&new, &[&new, &first]);
    assert_eq!(plan.ceiling(&old.key_id()), Some(0));
    assert!(!bed.guards("acme", 8).anchor_undelivered);
}

/// A key dropped in the same reload as the key that signed its ceiling, after it was listed
/// again, keeps the time of its first drop.
#[test]
fn a_key_dropped_with_the_signer_of_its_ceiling_keeps_its_first_time() {
    let (old, second, third) = (issuer(), issuer(), issuer());
    let test = "a_key_dropped_with_the_signer_of_its_ceiling_keeps_its_first_time";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let seq = bed.deliver("acme", 3);
    bed.reload(&second, &[&second]);
    let at = bed.dropped_at(&old.key_id(), &second);
    bed.reload(&second, &[&second, &old]);
    bed.plant("acme", &old, [(50, at + 1)]);
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(50)));
    let plan = bed.reload(&third, &[&third]);
    assert_eq!(plan.ceiling(&second.key_id()), Some(0));
    for log in [&bed.log, &bed.started(&third, &[&third])] {
        assert_eq!(delivered(log, "acme"), Ok(Some(seq)));
    }
}

/// While the ceilings fill a read, a reload cannot tell which key signed one that matters, so
/// it keeps every key it drops: once the table is put right, no time has moved.
#[test]
fn a_reload_keeps_every_dropped_key_while_the_ceilings_fill_a_read() {
    let (old, second, third) = (issuer(), issuer(), issuer());
    let test = "a_reload_keeps_every_dropped_key_while_the_ceilings_fill_a_read";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 2);
    let seq = bed.deliver("acme", 3);
    bed.reload(&second, &[&second]);
    let at = bed.dropped_at(&old.key_id(), &second);
    bed.plant("acme", &old, [(50, at + 1)]);
    bed.fill_ceilings();
    let plan = bed.reload(&third, &[&third]);
    assert_eq!(plan.ceiling(&second.key_id()), Some(0));
    assert_eq!(delivered(&bed.log, "acme"), Ok(None));
    bed.db
        .sql(
            "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
             DELETE FROM audit_key_ceilings WHERE signer_kid = 's'; \
             ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER",
        )
        .unwrap();
    for log in [&bed.log, &bed.started(&third, &[&third])] {
        assert_eq!(delivered(log, "acme"), Ok(Some(seq)));
    }
}

/// When the newest delivery of a chain cannot be told, for a fault of its read or for rows that
/// do not verify, the reload goes on and keeps every key it drops: the delivery one of them
/// signed counts again once the rows are gone.
#[test]
fn a_chain_that_cannot_be_told_keeps_every_dropped_key() {
    let (first, old, new) = (issuer(), issuer(), issuer());
    let test = "a_chain_that_cannot_be_told_keeps_every_dropped_key";
    for fault in [true, false] {
        let Some(mut bed) = Bed::new(test, &old) else {
            return;
        };
        let seq = bed.deliver("acme", 3);
        bed.reload(&first, &[&first, &old]);
        if fault {
            // The newest row does not count, and one behind it cannot be read.
            bed.db
                .sql(
                    "ALTER TABLE checkpoint_deliveries \
                     DROP CONSTRAINT checkpoint_deliveries_seq_check",
                )
                .unwrap();
            bed.junk("acme", "gone", 1_000, 1, 0);
            bed.insert("acme", "VALUES (-1, 'gone', 'junk-unreadable', 0)");
        } else {
            bed.junk("acme", &first.key_id(), 1_000, DELIVERY_SCAN_MAX, 0);
        }
        assert!(delivered_one(&bed.log, "acme").is_err());
        let plan = bed.reload(&new, &[&new]);
        for key in [&old, &first] {
            assert_eq!(plan.ceiling(&key.key_id()), Some(0), "{fault}");
        }
        bed.db
            .sql(
                "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                 DELETE FROM checkpoint_deliveries WHERE signature LIKE 'junk-%'; \
                 ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
            )
            .unwrap();
        assert_eq!(delivered(&bed.log, "acme"), Ok(Some(seq)));
    }
}

/// A key that was dropped, is listed again, signs the default chain and is dropped again while
/// the signer of its first ceiling is still listed. When it had signed nothing of the default
/// chain at its first drop, that ceiling is 0 and says nothing but the time: what it signed since
/// counts. Else the first ceiling holds, and the rows above it, however many, stop no later
/// reload.
#[test]
fn a_key_dropped_twice_has_a_ceiling_and_stops_no_reload() {
    let (first, twice, third) = (issuer(), issuer(), issuer());
    let test = "a_key_dropped_twice_has_a_ceiling_and_stops_no_reload";
    let kid = twice.key_id();
    for signed_before in [false, true] {
        let Some(mut bed) = Bed::new(test, &first) else {
            return;
        };
        bed.write("default", 2);
        bed.reload(&twice, &[&twice, &first]);
        let acme = bed.deliver("acme", 3);
        let before = if signed_before {
            bed.write("default", 2).0
        } else {
            0
        };
        let plan = bed.reload(&first, &[&first, &third]);
        assert_eq!(plan.ceiling(&kid), Some(before));
        // The node that led at the first drop waits as a standby while another one leads.
        let next = bed.started(&first, &[&first, &third]);
        next.chains_require_own_keys();
        let standby = std::mem::replace(&mut bed.log, next);
        assert_eq!(standby.checkpoint_trust().ceiling(&kid), Some(before));

        bed.reload(&twice, &[&twice, &first]);
        let mut last = 0;
        for _ in 0..300 {
            last = bed.write("default", 1).0;
        }
        let ceiling = if signed_before { before } else { last };
        let plan = bed.reload(&third, &[&third, &first]);
        assert_eq!(plan.ceiling(&kid), Some(ceiling), "{signed_before}");
        let started = bed.started(&third, &[&third, &first]);
        let check = standby.rollback_reads().with_stored_ceilings().unwrap();
        assert_eq!(check.node_trust().ceiling(&kid), Some(ceiling));
        let trust = standby.listed_checkpoint_trust(&keys_of(&[&third, &first]));
        standby.apply_checkpoint_trust(trust.unwrap());
        for log in [&bed.log, &started, &standby] {
            assert_eq!(log.checkpoint_trust().ceiling(&kid), Some(ceiling));
            assert!(log.signing_kids().unwrap().contains(&kid));
            assert_eq!(delivered(log, "acme"), Ok(Some(acme)));
        }
        let plan = bed.reload(&third, &[&third, &first]);
        assert_eq!(plan.ceiling(&kid), Some(ceiling), "{signed_before}");
        // Nor do prune anchors above the ceiling.
        bed.db
            .sql(&format!(
                "ALTER TABLE audit_anchors DISABLE TRIGGER USER; \
                 INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, at, \
                     kid, signature, state) \
                 SELECT g, 'h' || g, 1000 + g, 'p' || g, '2026-01-01T00:00:00Z', '{kid}', \
                     's' || g, 'done' FROM generate_series(1, 257) g; \
                 ALTER TABLE audit_anchors ENABLE TRIGGER USER"
            ))
            .unwrap();
        bed.reload(&third, &[&third, &first]);
    }
}

/// A key dropped twice under the same signer, the first time with a ceiling of 0, has the ceiling
/// of the second drop, after a restart too, and its deliveries before the first drop still
/// count. A third drop changes nothing: the ceiling above 0 that came first holds.
#[test]
fn a_key_dropped_twice_under_one_signer_keeps_its_second_ceiling_after_a_restart() {
    let (first, twice) = (issuer(), issuer());
    let test = "a_key_dropped_twice_under_one_signer_keeps_its_second_ceiling_after_a_restart";
    let Some(mut bed) = Bed::new(test, &first) else {
        return;
    };
    let kid = twice.key_id();
    bed.write("default", 2);
    bed.reload(&twice, &[&twice, &first]);
    let acme = bed.deliver("acme", 3);
    bed.reload(&first, &[&first]);
    bed.reload(&twice, &[&twice, &first]);
    let last = bed.write("default", 2).0;
    // Recorded after the first drop: the second row, which is later, does not make it count.
    let since = bed.deliver("acme", 3);
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(since)));
    let plan = bed.reload(&first, &[&first]);
    assert_eq!(plan.ceiling(&kid), Some(last));
    assert_eq!(bed.log.checkpoint_trust().ceiling(&kid), Some(last));
    let started = bed.started(&first, &[&first]);
    assert_eq!(started.checkpoint_trust().ceiling(&kid), Some(last));
    for log in [&bed.log, &started] {
        assert_eq!(delivered(log, "acme"), Ok(Some(acme)));
        assert!(log.signing_kids().unwrap().contains(&kid));
    }
    let rows = "SELECT count(*) FROM audit_key_ceilings";
    assert_eq!(bed.db.value(rows), 2);
    bed.reload(&twice, &[&twice, &first]);
    bed.write("default", 2);
    bed.reload(&first, &[&first]);
    assert_eq!(bed.db.value(rows), 2);
    let started = bed.started(&first, &[&first]);
    assert_eq!(started.checkpoint_trust().ceiling(&kid), Some(last));
}

/// A dropped key that is kept for a delivery keeps the ceiling it is under once a prune took its
/// rows of the default chain: a 0 would bound nothing when the key is listed and dropped again.
#[test]
fn a_dropped_key_keeps_its_ceiling_once_its_rows_are_pruned() {
    let (old, new, third) = (issuer(), issuer(), issuer());
    let test = "a_dropped_key_keeps_its_ceiling_once_its_rows_are_pruned";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let ceiling = bed.write("default", 2).0;
    let acme = bed.deliver("acme", 3);
    let plan = bed.reload(&new, &[&new]);
    assert_eq!(plan.ceiling(&old.key_id()), Some(ceiling));
    let through = bed.write("default", 4).0;
    bed.lease.tick().unwrap();
    bed.log
        .prune_through_expecting(through, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert!(!bed.log.signing_kids().unwrap().contains(&old.key_id()));
    let plan = bed.reload(&third, &[&third]);
    assert_eq!(plan.ceiling(&old.key_id()), Some(ceiling));
    for log in [&bed.log, &bed.started(&third, &[&third])] {
        assert_eq!(log.checkpoint_trust().ceiling(&old.key_id()), Some(ceiling));
        assert_eq!(delivered(log, "acme"), Ok(Some(acme)));
    }
}

/// A key dropped under a signer that is not listed at its second drop has the ceiling 0 then,
/// when the log holds none of its rows. Once a reload lists that signer again, the first ceiling
/// counts, on the running node as on one that starts.
#[test]
fn a_ceiling_of_zero_gives_way_when_the_first_signer_is_listed_again() {
    let (old, first, second) = (issuer(), issuer(), issuer());
    let test = "a_ceiling_of_zero_gives_way_when_the_first_signer_is_listed_again";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let kid = old.key_id();
    let ceiling = bed.write("default", 2).0;
    bed.deliver("acme", 3);
    bed.reload(&first, &[&first]);
    bed.reload(&second, &[&second, &old]);
    let through = bed.write("default", 4).0;
    bed.lease.tick().unwrap();
    bed.log
        .prune_through_expecting(through, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let plan = bed.reload(&second, &[&second]);
    assert_eq!(plan.ceiling(&kid), Some(0));
    assert_eq!(bed.log.checkpoint_trust().ceiling(&kid), Some(0));

    let both = [&second, &first];
    let plan = bed.reload(&second, &both);
    assert_eq!(plan.ceiling(&kid), Some(ceiling));
    for log in [&bed.log, &bed.started(&second, &both)] {
        assert_eq!(log.checkpoint_trust().ceiling(&kid), Some(ceiling));
    }
}

/// The time of a drop is asked for on the chains of tenants and on the platform chain only. In a
/// store with none, a reload keeps the keys that signed a row the default chain holds and no
/// other, also not one that signed the ceiling of such a key.
#[test]
fn a_store_with_one_chain_keeps_only_the_keys_that_signed_it() {
    let (old, second, third) = (issuer(), issuer(), issuer());
    let test = "a_store_with_one_chain_keeps_only_the_keys_that_signed_it";
    for with_tenant in [false, true] {
        let Some(mut bed) = Bed::new(test, &old) else {
            return;
        };
        let ceiling = bed.write("default", 2).0;
        if with_tenant {
            bed.write("acme", 1);
        }
        bed.reload(&second, &[&second]);
        let plan = bed.reload(&third, &[&third]);
        assert_eq!(plan.ceiling(&old.key_id()), Some(ceiling));
        let signer = with_tenant.then_some(0);
        assert_eq!(plan.ceiling(&second.key_id()), signer, "{with_tenant}");
    }
}

/// A reload reads at most 64 chains on their own to find the signers of the newest deliveries,
/// so that rows that do not count make no reload wait for long. At that many it cannot tell, and
/// keeps every key it drops.
#[test]
fn a_reload_reads_a_bounded_number_of_chains_on_their_own() {
    let (old, new) = (issuer(), issuer());
    let test = "a_reload_reads_a_bounded_number_of_chains_on_their_own";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let names: Vec<String> = (0..80).map(|i| format!("t{i:02}")).collect();
    for name in &names {
        bed.write(name, 1);
    }
    let cost = |chains: std::ops::Range<usize>| {
        for name in &names[chains] {
            bed.junk(name, "gone", 1_000, 1, 0);
        }
        let start = statements_of_this_thread();
        let plan = bed.log.plan_checkpoint_trust(&keys_of(&[&new])).unwrap();
        let ceilings = plan.ceilings().count();
        (ceilings, statements_of_this_thread() - start)
    };
    let (ceilings, _) = cost(0..63);
    assert_eq!(ceilings, 0);
    let (ceilings, at_the_limit) = cost(63..64);
    assert_eq!(ceilings, 1);
    assert_eq!(cost(64..80), (1, at_the_limit));
}

/// On the default chain the second read takes, of a dropped key, only rows up to its ceiling.
#[test]
fn rows_above_the_ceiling_of_a_dropped_key_hide_none_below_it() {
    let (old, new) = (issuer(), issuer());
    let test = "rows_above_the_ceiling_of_a_dropped_key_hide_none_below_it";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let seq = bed.deliver("default", 3);
    bed.reload(&new, &[&new]);
    bed.plant("default", &old, (100..700).map(|seq| (seq, 0)));
    assert_eq!(delivered(&bed.log, "default"), Ok(Some(seq)));
}

/// A chain whose deliveries cannot be told keeps no key from being dropped.
#[test]
fn a_chain_with_planted_deliveries_stops_no_reload() {
    let (old, new) = (issuer(), issuer());
    let test = "a_chain_with_planted_deliveries_stops_no_reload";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let seq = bed.deliver("acme", 3);
    bed.write("beta", 3);
    bed.junk("beta", &old.key_id(), 1_000, 256, 0);
    assert!(delivered(&bed.log, "beta").is_err());
    bed.reload(&new, &[&new]);
    assert_eq!(delivered(&bed.log, "acme"), Ok(Some(seq)));
}

/// An anchor that a dropped key's delivery row names is shipped, in the plan of a prune and in
/// what the prune answers, also behind rows of keys the handle does not hold.
#[test]
fn an_anchor_delivered_before_the_drop_of_a_key_stays_shipped() {
    let (old, new) = (issuer(), issuer());
    let test = "an_anchor_delivered_before_the_drop_of_a_key_stays_shipped";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let through = bed.deliver("acme", 8);
    let anchor = bed.prune("acme", 4);
    bed.deliver_anchor("acme", &anchor);
    bed.reload(&new, &[&new]);
    let guards = bed.guards("acme", through);
    assert_eq!(guards.sink_delivered_through, Some(through), "{guards:?}");
    assert!(!guards.anchor_undelivered, "{guards:?}");
    bed.db
        .sql(
            "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
             INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
                 signature, delivered_at, chain) \
             SELECT kind, seq, digest, sink, epoch, node_id, 'gone', 'junk-' || g, \
                 delivered_at, chain \
             FROM checkpoint_deliveries, generate_series(1, 300) g WHERE kind = 'anchor'; \
             ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
        )
        .unwrap();
    assert!(!bed.guards("acme", through).anchor_undelivered);
}

/// A prune of a tenant's chain that waits for the sink goes by what a dropped key's rows say was
/// delivered, with no delivery by the new key.
#[test]
fn a_prune_waits_for_no_new_delivery_after_a_key_drop() {
    let (old, new) = (issuer(), issuer());
    let test = "a_prune_waits_for_no_new_delivery_after_a_key_drop";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    let through = bed.deliver("acme", 8);
    bed.write("acme", 4);
    bed.reload(&new, &[&new]);
    let limits = attenuo_audit::PruneLimits {
        sink: Some(attenuo_audit::SinkProgress {
            degraded: false,
            delivered_through: None,
        }),
        ..limits()
    };
    let acme = t("acme");
    let retention = bed.log.chain_retention(&acme).unwrap();
    let prune = |to: u64| {
        retention.prune_through_expecting(to, None, &Default::default(), &limits, &prune_record)
    };
    assert!(prune(through + 4).is_err(), "never delivered");
    prune(through).unwrap();
}

/// After a drop, a page of chains whose newest deliveries the dropped key signed is read with
/// the statements of one such chain.
#[test]
fn a_page_after_a_drop_takes_the_statements_of_one_chain() {
    let (old, new) = (issuer(), issuer());
    let test = "a_page_after_a_drop_takes_the_statements_of_one_chain";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 1);
    let tenants: Vec<TenantId> = (0..40).map(|i| t(&format!("t{i:02}"))).collect();
    bed.reload(&new, &[&new]);
    let before = bed.dropped_at(&old.key_id(), &new) - 1;
    for tenant in &tenants {
        bed.plant(tenant.as_str(), &old, [(1, before)]);
    }
    assert!(tenants.len() < CHAINS_PER_READ);
    let cost = |n: usize| {
        let asked = &tenants[..n];
        let views: Vec<_> = asked.iter().map(|t| (t.clone(), None)).collect();
        let start = statements_of_this_thread();
        let through = bed.log.delivered_through_each(asked).unwrap();
        let between = statements_of_this_thread();
        let views = bed.log.rollback_view_each(&views).unwrap();
        let after = statements_of_this_thread();
        assert!(through.iter().all(|d| matches!(d, Ok(Some(1)))));
        assert!(views
            .iter()
            .all(|v| v.as_ref().unwrap().delivered_seq == Some(1)));
        (between - start, after - between)
    };
    assert_eq!(cost(tenants.len()), cost(1));
}

/// The times of the dropped keys are read once for all chains of a check, also for those whose
/// newest row does not count: such a chain costs the statements it costs when no key was
/// dropped. So while the key has no time that can be told, and while the ceilings fill a read.
#[test]
fn the_drops_are_read_once_for_a_check() {
    let (old, new) = (issuer(), issuer());
    let test = "the_drops_are_read_once_for_a_check";
    let Some(mut bed) = Bed::new(test, &old) else {
        return;
    };
    bed.write("default", 1);
    let tenants: Vec<TenantId> = (0..12).map(|i| t(&format!("t{i:02}"))).collect();
    for tenant in &tenants {
        bed.plant(tenant.as_str(), &old, [(1, 0)]);
        bed.junk(tenant.as_str(), &old.key_id(), 1_000, 1, 0);
    }
    let cost = |log: &PostgresAudit, n: usize, known: Option<u64>| {
        let start = statements_of_this_thread();
        let through = log.delivered_through_each(&tenants[..n]).unwrap();
        assert!(through.iter().all(|d| matches!(d, Ok(d) if *d == known)));
        statements_of_this_thread() - start
    };
    let for_each = |log: &PostgresAudit, known| cost(log, 12, known) - cost(log, 2, known);
    let before = for_each(&bed.log, Some(1));
    bed.reload(&new, &[&new]);
    assert_eq!(for_each(&bed.log, Some(1)), before);
    bed.db
        .sql(
            "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
             INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, signature, \
                 recorded_at) SELECT kid, 'unknown', public_key, 0, 's', timestamptz 'epoch' \
             FROM audit_key_ceilings; \
             ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER",
        )
        .unwrap();
    assert_eq!(for_each(&bed.log, None), before);
    bed.fill_ceilings();
    assert_eq!(for_each(&bed.log, None), before);
}

/// Reads that go on while a reload drops another key take the time of that key too.
#[test]
fn reads_that_outlive_a_reload_find_the_new_drop() {
    let (first, second, third) = (issuer(), issuer(), issuer());
    let test = "reads_that_outlive_a_reload_find_the_new_drop";
    let Some(mut bed) = Bed::new(test, &first) else {
        return;
    };
    let acme = bed.deliver("acme", 3);
    bed.reload(&second, &[&second]);
    let beta = bed.deliver("beta", 5);
    let reads = bed.log.rollback_reads();
    let read = |name: &str| reads.delivered_through_in(&ChainRef::of(&t(name))).unwrap();
    assert_eq!((read("acme"), read("beta")), (Some(acme), Some(beta)));
    bed.reload(&third, &[&third]);
    assert_eq!((read("acme"), read("beta")), (Some(acme), Some(beta)));
}

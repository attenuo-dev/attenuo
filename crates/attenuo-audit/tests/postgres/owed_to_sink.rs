//! What each chain still owes the checkpoint sink (`AuditChainsIn::chains_owed`,
//! `postgres/deliveries/owed.rs`): the newest checkpoint of its own that verifies, while no
//! delivery of it is recorded, and its anchors not known as shipped, for many chains at once.

use attenuo_audit::postgres::{
    judge_reference, statements_of_this_thread, DeliveryKind, Reference, CHAINS_PER_READ,
};
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, AuditRetention, AuditSink, AuditTenancy, ChainOptions,
    ChainOwed, ChainRef, Checkpoint, CheckpointKeys, CheckpointTrust, LeaderRole, PostgresAudit,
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

fn read(log: &PostgresAudit, tenants: &[TenantId]) -> Vec<ChainOwed> {
    let none = CheckpointKeys::default();
    let owed = log.chains_owed(tenants, &none).unwrap();
    owed.into_iter().map(Result::unwrap).collect()
}

/// What the chain of `name` owes: the `through_seq` of its anchors, and the seq of its
/// checkpoint.
fn owed(log: &PostgresAudit, name: &str) -> (Vec<u64>, Option<u64>) {
    seqs(&read(log, &[t(name)])[0])
}

fn seqs(owed: &ChainOwed) -> (Vec<u64>, Option<u64>) {
    (
        owed.anchors.iter().map(|a| a.anchor.through_seq).collect(),
        owed.checkpoint.as_ref().map(|cp| cp.seq),
    )
}

/// The chain of `name` under a key of its own.
fn keyed(log: &PostgresAudit, name: &str) -> Issuer {
    let key = issuer();
    log.chain_set_signer(&t(name), Some(key.detached_signer()))
        .unwrap();
    key
}

/// `n` records more on the chain of `name`, its head signed: the head's seq and hash.
fn write(log: &PostgresAudit, name: &str, n: usize) -> (u64, String) {
    let now = time::OffsetDateTime::now_utc();
    let cp = if name == "default" {
        (0..n).for_each(|i| drop(log.append(record(i)).unwrap()));
        log.checkpoint_signed(now).unwrap()
    } else {
        for i in 0..n {
            log.chain_append(&t(name), record(i), PLAIN).unwrap();
        }
        log.chain_checkpoint_signed(&t(name), now).unwrap()
    };
    (cp.seq, cp.head_hash)
}

fn delivered(log: &PostgresAudit, name: &str, kind: DeliveryKind, (seq, hash): &(u64, String)) {
    assert!(log
        .record_delivery_in(&ChainRef::of(&t(name)), kind, *seq, hash)
        .unwrap());
}

fn prune(log: &PostgresAudit, name: &str, through: u64) -> (u64, String) {
    let (archive, expect, limits) = (None, Default::default(), limits());
    if name == "default" {
        log.prune_through_expecting(through, archive, &expect, &limits, &prune_record)
            .unwrap();
        while !log.prune_step(100).unwrap().done {}
        let a = log.newest_anchor().unwrap().unwrap().anchor;
        return (a.through_seq, a.through_hash);
    }
    let chain = log.chain_retention(&t(name)).unwrap();
    chain
        .prune_through_expecting(through, archive, &expect, &limits, &prune_record)
        .unwrap();
    while !chain.prune_step(100).unwrap().done {}
    let a = chain.newest_anchor().unwrap().unwrap().anchor;
    (a.through_seq, a.through_hash)
}

/// The default chain, the platform chain and a tenant's: each owes its newest checkpoint until
/// a delivery of it, or of a later one, is recorded on that very chain, and each anchor until
/// one that names it is.
#[test]
fn a_chain_owes_what_no_delivery_of_it_is_recorded_for() {
    let Some(db) = Bare::new("a_chain_owes_what_no_delivery_of_it_is_recorded_for") else {
        return;
    };
    let (mut lease, log) = led_log(&db, "sink-a", &issuer());
    log.chains_require_own_keys();
    keyed(&log, "acme");
    keyed(&log, "platform");
    let chains = ["default", "platform", "acme"].map(t);
    for owed in read(&log, &chains) {
        assert_eq!(seqs(&owed), (vec![], None), "an empty chain");
    }
    for (i, name) in ["default", "platform", "acme"].into_iter().enumerate() {
        lease.tick().unwrap();
        let first = write(&log, name, 6);
        assert_eq!(owed(&log, name), (vec![], Some(6)), "{name}");
        delivered(&log, name, DeliveryKind::Checkpoint, &first);
        assert_eq!(owed(&log, name), (vec![], None), "{name}");
        // The chains read after it are as they were: a delivery counts for one chain.
        for other in &chains[i + 1..] {
            assert_eq!(seqs(&read(&log, std::slice::from_ref(other))[0]).1, None);
        }
        let second = write(&log, name, 3);
        assert_eq!(owed(&log, name), (vec![], Some(9)), "{name}");
        if name == "platform" {
            // It is never pruned.
            continue;
        }
        let anchor = prune(&log, name, 6);
        assert_eq!(anchor.0, 6);
        let newest = write(&log, name, 1);
        assert!(newest.0 > second.0);
        assert_eq!(owed(&log, name), (vec![6], Some(newest.0)), "{name}");
        // The delivery of an earlier checkpoint does not cover the newest.
        delivered(&log, name, DeliveryKind::Checkpoint, &second);
        delivered(&log, name, DeliveryKind::Anchor, &anchor);
        assert_eq!(owed(&log, name), (vec![], Some(newest.0)), "{name}");
        delivered(&log, name, DeliveryKind::Checkpoint, &newest);
        assert_eq!(owed(&log, name), (vec![], None), "{name}");
    }
    // An anchor marked as shipped is not owed, with no delivery row that names it.
    lease.tick().unwrap();
    prune(&log, "acme", 9);
    assert_eq!(owed(&log, "acme").0, vec![9]);
    log.chain_retention(&t("acme"))
        .unwrap()
        .mark_anchor_shipped(9, time::OffsetDateTime::now_utc())
        .unwrap();
    assert_eq!(owed(&log, "acme").0, Vec::<u64>::new());
    // The deliveries to another sink are not those to this one.
    let other = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_delivery_sink("sink-b");
    other
        .chain_apply_trust(&t("acme"), log.chain_trust(&t("acme")))
        .unwrap();
    assert!(owed(&other, "acme").1.is_some());
}

/// The statements are those of a page, whatever the number of its chains, and the answers are
/// in the order asked for.
#[test]
fn owed_checkpoints_are_read_a_page_at_a_time() {
    let Some(db) = Bare::new("owed_checkpoints_are_read_a_page_at_a_time") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    let tenants: Vec<TenantId> = (0..=CHAINS_PER_READ)
        .map(|i| t(&format!("t{i:04}")))
        .collect();
    // The last chain is the one of the second page.
    let written = [0, 7, CHAINS_PER_READ - 1, CHAINS_PER_READ];
    for i in written {
        write(&log, tenants[i].as_str(), 1);
    }
    // One whose checkpoint was delivered: the rows of the page tell it too.
    let sent = write(&log, tenants[3].as_str(), 1);
    delivered(&log, tenants[3].as_str(), DeliveryKind::Checkpoint, &sent);
    let cost = |n: usize| {
        let before = statements_of_this_thread();
        let owed = read(&log, &tenants[..n]);
        let used = statements_of_this_thread() - before;
        assert_eq!(owed.len(), n);
        for (i, owed) in owed.iter().enumerate() {
            let want = written.contains(&i).then_some(1);
            assert_eq!(seqs(owed), (vec![], want), "{i}");
            let named = owed
                .checkpoint
                .as_ref()
                .map(|cp| cp.tenant.clone().unwrap());
            assert_eq!(named, want.map(|_| tenants[i].to_string()));
        }
        used
    };
    let one = cost(1);
    assert!(one > 0);
    assert_eq!(cost(20), one);
    assert_eq!(cost(CHAINS_PER_READ), one);
    assert_eq!(cost(CHAINS_PER_READ + 1), 2 * one);
    assert_eq!(cost(0), 0);
}

/// The newest checkpoint of each chain is read through the primary key, one row a chain,
/// however many checkpoints the chains hold.
#[test]
fn the_owed_read_uses_the_indexes() {
    let Some(db) = Bare::new("the_owed_read_uses_the_indexes") else {
        return;
    };
    let node = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &node);
    // Each chain's newest checkpoint verifies, and 500 rows lie below it.
    let names: Vec<String> = (1..=20).map(|n| format!("t{n}")).collect();
    let (signer, now) = (node.detached_signer(), time::OffsetDateTime::now_utc());
    let mut rows = String::new();
    for name in &names {
        write(&log, name, 1);
        let (chain, hash) = (ChainRef::of(&t(name)), "ab".repeat(32));
        let cp = Checkpoint::sign_in(&signer, &chain, 1000, &hash, now).unwrap();
        rows += &format!(
            "INSERT INTO tenant_checkpoints SELECT (jsonb_populate_record(c, \
                 jsonb_build_object('seq', 1000 - g, 'head_hash', '{hash}', 'at', '{}', \
                     'signature', CASE g WHEN 0 THEN '{}' ELSE 'x' END))).* \
                 FROM tenant_checkpoints c, generate_series(0, 500) g \
                 WHERE c.tenant = '{name}' AND c.seq = 1; ",
            cp.at, cp.signature
        );
    }
    db.sql(&format!(
        "ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; {rows} \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER; \
         ANALYZE tenant_checkpoints;"
    ))
    .unwrap();
    let stat = |what: &str| {
        db.value(&format!(
            "SELECT COALESCE({what}, 0)::bigint FROM pg_stat_user_tables \
             WHERE schemaname = current_schema() AND relname = 'tenant_checkpoints'"
        ))
    };
    let asked: Vec<TenantId> = names.iter().map(|n| t(n)).collect();
    let (whole, by_index) = (stat("seq_tup_read"), stat("idx_tup_fetch"));
    let owed = read(&log, &asked);
    assert!(owed.iter().all(|o| seqs(o).1 == Some(1000)));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let fetched = loop {
        let now = stat("idx_tup_fetch") - by_index;
        if now >= 20 {
            break now;
        }
        assert!(std::time::Instant::now() < deadline, "{now}");
        read(&log, &[t("absent")]);
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert!(fetched <= 40, "{fetched}");
    assert_eq!(stat("seq_tup_read"), whole, "the table was read as a whole");
}

/// The checkpoints and anchors of an imported section are the source's: they name no tenant and
/// are never answered, though the chain's trust holds the source's key. The tenant's own
/// checkpoint is.
#[test]
fn an_imported_sections_checkpoint_is_never_owed() {
    let Some(schema) = crate::tenant_chain::ready("an_imported_sections_checkpoint_is_never_owed")
    else {
        return;
    };
    let (source, own) = (issuer(), issuer());
    let log = crate::audit::signed(&schema, &own, 100).with_delivery_sink("sink-a");
    let a = t("acme");
    let import = crate::tenant_chain::sqlite_source(&source);
    let source_keys = keys_of(&[&source]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    log.chain_apply_trust(
        &a,
        CheckpointTrust::of_keys(&keys_of(&[&own])).with_source_keys(&source_keys),
    )
    .unwrap();
    let held = log.chain_checkpoints_before(&a, u64::MAX, 1).unwrap();
    assert_eq!((held[0].seq, held[0].tenant.as_deref()), (4, None));
    assert_eq!(owed(&log, "acme"), (vec![], None));
    // Read on its own, as a chain asked for twice is, it owes nothing either.
    let twice = read(&log, &[a.clone(), a.clone()]);
    assert!(twice.iter().all(|o| seqs(o) == (vec![], None)));
    let first = crate::tenant_chain::first_own(&schema, &log, &a, &source);
    assert_eq!(log.chain_append(&a, first, PLAIN).unwrap().seq, 5);
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let own = read(&log, &[a]).remove(0).checkpoint.unwrap();
    assert_eq!((own.seq, own.tenant.as_deref()), (5, Some("acme")));
}

/// As `sqlite_source`, of a log pruned through seq 2: an import of seqs 3 to 5 and one anchor.
pub(crate) fn pruned_source(source: &attenuo_token::Issuer) -> attenuo_audit::ChainImport {
    let src = attenuo_audit::SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..4 {
        src.append(record(i)).unwrap();
        src.settle_checkpoints().unwrap();
    }
    src.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !src.prune_step(100).unwrap().done {}
    src.settle_checkpoints().unwrap();
    let import = attenuo_audit::ChainImport {
        entries: src.range(1, 100).unwrap(),
        checkpoints: src.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: src.unshipped_anchors().unwrap(),
    };
    assert_eq!(import.anchors.len(), 1);
    import
}

/// The first prune of an imported chain waits for the recorded delivery of a checkpoint of the
/// tenant's own, and not for the source's last anchor, which is never shipped. The second one
/// waits for the anchor of the first, until its recorded delivery: nothing here marks it as
/// shipped.
#[test]
fn the_first_prune_of_an_imported_chain_waits_for_the_tenants_own_checkpoint() {
    let test = "the_first_prune_of_an_imported_chain_waits_for_the_tenants_own_checkpoint";
    let Some(schema) = crate::tenant_chain::ready(test) else {
        return;
    };
    let (source, own) = (issuer(), issuer());
    let import = pruned_source(&source);
    let log = crate::audit::signed(&schema, &own, 100).with_delivery_sink("sink-a");
    let a = t("acme");
    let source_keys = keys_of(&[&source]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    // A key of its own signs the chain, and the store's the rows that record a delivery.
    let key = keyed(&log, "acme");
    log.chain_apply_trust(
        &a,
        CheckpointTrust::of_keys(&keys_of(&[&key])).with_source_keys(&source_keys),
    )
    .unwrap();
    let first = crate::tenant_chain::first_own(&schema, &log, &a, &source);
    assert_eq!(log.chain_append(&a, first, PLAIN).unwrap().seq, 6);
    let now = time::OffsetDateTime::now_utc();
    let cp = log.chain_checkpoint_signed(&a, now).unwrap();
    assert_eq!(cp.seq, 6);

    let chain = log.chain_retention(&a).unwrap();
    let limits = attenuo_audit::PruneLimits {
        sink: Some(attenuo_audit::SinkProgress {
            degraded: false,
            delivered_through: None,
        }),
        min_age: time::Duration::ZERO,
        ..limits()
    };
    let plan = |through: u64| {
        let bound = attenuo_audit::PlanBound::Through(through);
        let plan = chain.prune_plan(bound, &limits).unwrap();
        (plan.through, plan.guards.anchor_undelivered)
    };
    let prune = |through: u64| {
        chain.prune_through_expecting(through, None, &Default::default(), &limits, &prune_record)
    };
    let waits_for = |through: u64, why: &str| {
        let r = prune(through);
        assert!(
            matches!(&r, Err(AuditError::PruneRefused { guard: attenuo_audit::PruneGuard::SinkBehind, detail })
                if detail.contains(why)),
            "{r:?}"
        );
    };
    assert_eq!(plan(6), (None, false));
    waits_for(6, "a checkpoint at or after seq 6");
    let checkpoint = DeliveryKind::Checkpoint;
    delivered(&log, "acme", checkpoint, &(6, cp.head_hash.clone()));
    assert_eq!(plan(6), (Some(6), false));
    let anchor = prune(6).unwrap().anchor.anchor;
    assert_eq!(anchor.previous_through_seq, Some(2));
    while !chain.prune_step(100).unwrap().done {}
    // The rollback check passes the chain by what the sink holds: the prune's anchor covers it.
    let reference = Reference {
        seq: 6,
        head_hash: cp.head_hash,
        signature: cp.signature,
    };
    let view = log.rollback_view_in(&ChainRef::of(&a), Some(6)).unwrap();
    assert_eq!(
        (view.entry_at_reference.as_ref(), view.delivered_seq),
        (None, Some(6))
    );
    judge_reference(&view, Ok(Some(&reference)), true).unwrap();

    let next = write(&log, "acme", 1);
    delivered(&log, "acme", checkpoint, &next);
    assert_eq!(plan(next.0), (None, true));
    waits_for(next.0, "the anchor of the prune through seq 6");
    let own_anchor = (anchor.through_seq, anchor.through_hash);
    delivered(&log, "acme", DeliveryKind::Anchor, &own_anchor);
    assert_eq!(plan(next.0), (Some(next.0), false));
    prune(next.0).unwrap();
}

/// A checkpoint or an anchor that does not verify under the chain's own trust is not answered,
/// and one behind it that does is. A chain with no key owes nothing.
#[test]
fn a_checkpoint_that_does_not_verify_is_never_owed() {
    let Some(db) = Bare::new("a_checkpoint_that_does_not_verify_is_never_owed") else {
        return;
    };
    let node = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &node);
    // Signed by the store's key, which counts for no tenant once each has a key of its own.
    write(&log, "node-signed", 4);
    log.chains_require_own_keys();
    for name in ["acme", "beta"] {
        keyed(&log, name);
        write(&log, name, 4);
        write(&log, name, 4);
    }
    write(&log, "default", 4);
    write(&log, "default", 4);
    db.sql(
        "ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         ALTER TABLE checkpoints DISABLE TRIGGER USER; \
         UPDATE tenant_checkpoints SET signature = 'not-a-signature' \
             WHERE tenant = 'acme' AND seq = 8; \
         UPDATE checkpoints SET signature = 'not-a-signature' WHERE seq = 8; \
         ALTER TABLE checkpoints ENABLE TRIGGER USER; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER;",
    )
    .unwrap();
    let names = ["acme", "beta", "default", "node-signed"];
    let all = read(&log, &names.map(t));
    let got: Vec<Option<u64>> = all.iter().map(|o| seqs(o).1).collect();
    assert_eq!(got, [Some(4), Some(8), Some(4), None]);
    // An anchor planted as shipped nowhere.
    write(&log, "default", 1);
    for name in ["beta", "default"] {
        prune(&log, name, 4);
        assert_eq!(owed(&log, name).0, vec![4], "{name}");
    }
    db.sql(
        "ALTER TABLE tenant_audit_anchors DISABLE TRIGGER USER; \
         ALTER TABLE audit_anchors DISABLE TRIGGER USER; \
         UPDATE tenant_audit_anchors SET signature = 'not-a-signature' WHERE tenant = 'beta'; \
         UPDATE audit_anchors SET signature = 'not-a-signature'; \
         ALTER TABLE audit_anchors ENABLE TRIGGER USER; \
         ALTER TABLE tenant_audit_anchors ENABLE TRIGGER USER;",
    )
    .unwrap();
    for name in ["beta", "default"] {
        assert_eq!(owed(&log, name).0, Vec::<u64>::new(), "{name}");
    }
    log.chain_set_signer(&t("beta"), None).unwrap();
    log.chain_apply_trust(&t("beta"), CheckpointTrust::default())
        .unwrap();
    assert_eq!(owed(&log, "beta"), (vec![], None));
}

/// A chain whose own rows cannot be read is an error in its place alone: the chains of the same
/// page are answered.
#[test]
fn a_chain_that_cannot_be_read_stops_no_other() {
    let Some(db) = Bare::new("a_chain_that_cannot_be_read_stops_no_other") else {
        return;
    };
    let node = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &node);
    for name in ["acme", "beta", "gamma"] {
        keyed(&log, name);
        write(&log, name, 4);
    }
    // A form that no build writes, past the checks of the table.
    db.sql(
        "DO $$ DECLARE c text; BEGIN \
             FOR c IN SELECT conname FROM pg_constraint \
                 WHERE conrelid = 'chain_meta'::regclass AND contype = 'c' \
             LOOP EXECUTE format('ALTER TABLE chain_meta DROP CONSTRAINT %I', c); END LOOP; \
         END $$; \
         ALTER TABLE chain_meta DISABLE TRIGGER USER; \
         UPDATE chain_meta SET genesis_version = 9 WHERE tenant = 'beta'; \
         ALTER TABLE chain_meta ENABLE TRIGGER USER;",
    )
    .unwrap();
    let names = ["acme", "beta", "gamma"].map(t);
    let read = log.chains_owed(&names, &CheckpointKeys::default()).unwrap();
    assert_eq!(seqs(read[0].as_ref().unwrap()).1, Some(4));
    assert!(
        matches!(read[1], Err(AuditError::Corrupt { .. })),
        "{:?}",
        read[1]
    );
    assert_eq!(seqs(read[2].as_ref().unwrap()).1, Some(4));
}

/// The anchor of an imported section, which nobody marks as shipped, does not cost its chain a
/// read of its own each time.
#[test]
fn an_imported_anchor_costs_no_read_of_its_own() {
    let Some(db) = Bare::new("an_imported_anchor_costs_no_read_of_its_own") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    write(&log, "acme", 8);
    prune(&log, "acme", 8);
    let cost = |name: &str, want: (Vec<u64>, Option<u64>)| {
        let before = statements_of_this_thread();
        assert_eq!(owed(&log, name), want);
        statements_of_this_thread() - before
    };
    let of_none = cost("beta", (vec![], None));
    assert!(cost("acme", (vec![8], Some(9))) > of_none);
    // The same rows, read as an imported section that ends at the anchor.
    db.sql(
        "ALTER TABLE chain_meta DISABLE TRIGGER USER; \
         UPDATE chain_meta SET genesis_version = 1, base_seq = 7, v2_from_seq = 9 \
             WHERE tenant = 'acme'; \
         ALTER TABLE chain_meta ENABLE TRIGGER USER;",
    )
    .unwrap();
    assert_eq!(cost("acme", (vec![], Some(9))), of_none);
}

/// A delivery counts for a checkpoint when it is one of that checkpoint, by its hash too, or of
/// a later one.
#[test]
fn a_delivery_counts_for_its_checkpoint_and_those_before_it() {
    let Some(db) = Bare::new("a_delivery_counts_for_its_checkpoint_and_those_before_it") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    for name in ["acme", "default"] {
        write(&log, name, 4);
        let second = write(&log, name, 4);
        // Past the trigger that wants the hash of the chain's checkpoint.
        db.sql("ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER")
            .unwrap();
        let other = (second.0, "ab".repeat(32));
        delivered(&log, name, DeliveryKind::Checkpoint, &other);
        db.sql("ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER")
            .unwrap();
        assert_eq!(owed(&log, name).1, Some(8), "{name}");
        delivered(&log, name, DeliveryKind::Checkpoint, &second);
        assert_eq!(owed(&log, name).1, None, "{name}");
        // The newest one that verifies is now the first, which that delivery covers.
        let table = if name == "default" {
            "checkpoints"
        } else {
            "tenant_checkpoints"
        };
        db.sql(&format!(
            "ALTER TABLE {table} DISABLE TRIGGER USER; \
             UPDATE {table} SET signature = 'not-a-signature' WHERE seq = 8; \
             ALTER TABLE {table} ENABLE TRIGGER USER;"
        ))
        .unwrap();
        assert_eq!(owed(&log, name).1, None, "{name}");
    }
}

/// Delivery rows that do not tell what was delivered do not keep a checkpoint from the sink:
/// one the runtime login planted, and as many as a read looks at. The delivery then made
/// counts, and nothing is owed.
#[test]
fn a_delivery_that_cannot_be_told_leaves_the_checkpoint_owed() {
    let Some(db) = Bare::new("a_delivery_that_cannot_be_told_leaves_the_checkpoint_owed") else {
        return;
    };
    let node = issuer();
    let (lease, log) = led_log(&db, "sink-a", &node);
    let me = lease.node_id().to_string();
    for (name, rows) in [("acme", 1), ("beta", 256), ("default", 256)] {
        let newest = write(&log, name, 4);
        let chain = match name {
            "default" => "NULL".to_owned(),
            name => format!("'{name}'"),
        };
        db.sql(&format!(
            "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) SELECT 'checkpoint', {}, '{}', 'sink-a', 1, '{me}', \
             '{}', '{name}-' || g, now(), {chain} FROM generate_series(1, {rows}) g",
            newest.0,
            newest.1,
            node.key_id()
        ))
        .unwrap();
        assert_eq!(owed(&log, name).1, Some(4), "{name}");
        delivered(&log, name, DeliveryKind::Checkpoint, &newest);
        assert_eq!(owed(&log, name).1, None, "{name}");
    }
}

/// A node that no longer leads is told nothing, whether or not it noticed.
#[test]
fn a_deposed_node_reads_nothing_owed() {
    let Some(db) = Bare::new("a_deposed_node_reads_nothing_owed") else {
        return;
    };
    let key = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &key);
    let mut next = db.lease("b", 30_000, 1_000, 1_000);
    write(&log, "acme", 4);
    write(&log, "default", 4);
    let stale = PostgresAudit::open(&db.config, &Bare::pinned(1))
        .unwrap()
        .with_checkpointing(key.detached_signer(), 4)
        .with_delivery_sink("sink-a");
    assert_eq!(owed(&stale, "acme").1, Some(4));
    db.run_out();
    assert!(matches!(
        next.tick().unwrap(),
        LeaderRole::Leader { epoch: 2 }
    ));
    for name in ["acme", "default"] {
        // Its clock stopped: only the database knows that another node leads.
        let stale = PostgresAudit::open(&db.config, &Bare::pinned(1))
            .unwrap()
            .with_checkpointing(key.detached_signer(), 4)
            .with_delivery_sink("sink-a");
        let read = stale.chains_owed(&[t(name)], &CheckpointKeys::default());
        let e = read.expect_err(name);
        assert!(matches!(e, AuditError::NotLeader { .. }), "{e}");
    }
}

/// How far a chain is signed is told by its anchors too: the checkpoints of a pruned chain are
/// gone, and its newest anchor is the last thing its keys signed.
#[test]
fn an_anchor_tells_how_far_a_chain_is_signed() {
    let Some(db) = Bare::new("an_anchor_tells_how_far_a_chain_is_signed") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    log.chains_require_own_keys();
    keyed(&log, "acme");
    write(&log, "acme", 6);
    prune(&log, "acme", 4);
    let signed = || log.tenant_chain_signed(&t("acme")).unwrap().signed_through;
    let by_checkpoint = signed();
    assert!(by_checkpoint >= Some(6), "{by_checkpoint:?}");
    db.sql(
        "ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         DELETE FROM tenant_checkpoints WHERE tenant = 'acme'; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER;",
    )
    .unwrap();
    assert_eq!(signed(), Some(4));
}

//! What the full rollback check reads of the tenants' chains, read for many of them at once
//! (`PostgresAudit::delivered_through_each`, `PostgresAudit::rollback_view_each`; tenancy
//! design section 4.15): the answers are those of the reads of one chain, for every form of a
//! chain, planted rows and rows of another tenant included; the statements do not grow with
//! the number of chains of a page; and the reads use the indexes of schema 24.

use attenuo_audit::postgres::{
    judge_reference, statements_of_this_thread, DeliveryKind, PostgresLeaseStore, Reference,
    RollbackVerdict, RollbackView, CHAINS_PER_READ, POSTGRES_SCHEMA_VERSION,
};
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, AuditSink, ChainOptions, ChainRef, CheckpointTrust,
    PostgresAudit,
};
use attenuo_core::{Decision, RecordKind, TenantId};

use crate::audit::{issuer, limits, prune_record};
use crate::cluster::Bare;
use crate::common::record;
use crate::replication::led_log;
use crate::{base, fresh};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// The newest checkpoint of `tenant`: its seq and hash.
fn newest(log: &PostgresAudit, tenant: &TenantId) -> (u64, String) {
    log.chain_settle_checkpoints(tenant).unwrap();
    let cp = log
        .chain_checkpoints_between(tenant, 1, u64::MAX)
        .unwrap()
        .pop()
        .expect("a checkpoint");
    (cp.seq, cp.head_hash)
}

fn append(log: &PostgresAudit, tenant: &TenantId, rows: std::ops::Range<u32>) {
    for i in rows {
        log.chain_append(tenant, record(i as usize), PLAIN).unwrap();
    }
}

/// Record the delivery of `tenant`'s newest checkpoint; its seq.
fn deliver(log: &PostgresAudit, tenant: &TenantId) -> u64 {
    let (seq, hash) = newest(log, tenant);
    assert!(log
        .record_delivery_in(&ChainRef::of(tenant), DeliveryKind::Checkpoint, seq, &hash)
        .unwrap());
    seq
}

/// Every form of a chain, read at once and one by one: the same answers, and those expected.
/// The rows two tenants swapped in the database count for neither, a planted row that is the
/// newest of its chain hides no row behind it, and what the node's own key signed counts for no
/// chain with a key of its own. Read as the superuser, whom row-level security does not hold,
/// and as the runtime role.
#[test]
fn many_chains_are_read_as_each_alone() {
    let Some(db) = Bare::new("many_chains_are_read_as_each_alone") else {
        return;
    };
    let node = issuer();
    let (mut lease, log) = led_log(&db, "sink-a", &node);
    // Signed by the node's key, as every chain is until each needs a key of its own.
    append(&log, &t("node-signed"), 0..9);
    lease.tick().unwrap();
    let node_signed = deliver(&log, &t("node-signed"));
    // A checkpoint is signed after the append commits, and a prune is refused at an entry whose
    // checkpoint is not signed yet: wait for it first.
    let prune = |name: &str, through: u64| {
        log.chain_settle_checkpoints(&t(name)).unwrap();
        log.chain_retention(&t(name))
            .unwrap()
            .prune_through_expecting(through, None, &Default::default(), &limits(), &prune_record)
            .unwrap();
    };
    prune("node-signed", 4);
    log.chains_require_own_keys();
    let names = [
        "absent",
        "anchor-done",
        "anchor-planted",
        "anchor-sent",
        "damaged",
        "delivery-planted",
        "fresh",
        "forged",
        "other-sink",
        "plain",
        "pruned",
        "swap-one",
        "swap-two",
        "twice",
    ];
    let own: Vec<_> = names.iter().map(|_| issuer()).collect();
    for (name, key) in names.iter().zip(&own) {
        log.chain_set_signer(&t(name), Some(key.detached_signer()))
            .unwrap();
    }
    append(&log, &t("fresh"), 0..1);
    let mut delivered = std::collections::BTreeMap::new();
    for name in &names[1..] {
        if *name != "fresh" {
            append(&log, &t(name), 0..9);
            lease.tick().unwrap();
            delivered.insert(*name, deliver(&log, &t(name)));
        }
    }
    for name in [
        "pruned",
        "anchor-done",
        "anchor-planted",
        "swap-one",
        "swap-two",
    ] {
        prune(name, 4);
        lease.tick().unwrap();
    }
    // Newer rows of another kind or to another sink, which verify: an anchor above the newest
    // checkpoint delivered, and a checkpoint delivered to the sink the node had before.
    for name in ["anchor-sent", "other-sink"] {
        append(&log, &t(name), 9..14);
        lease.tick().unwrap();
    }
    prune("anchor-sent", 12);
    let anchor = log
        .chain_retention(&t("anchor-sent"))
        .unwrap()
        .newest_anchor()
        .unwrap()
        .expect("an anchor")
        .anchor;
    assert!(anchor.through_seq > delivered["anchor-sent"]);
    assert!(log
        .record_delivery_in(
            &ChainRef::of(&t("anchor-sent")),
            DeliveryKind::Anchor,
            anchor.through_seq,
            &anchor.through_hash,
        )
        .unwrap());
    let open = |sink: Option<&str>| {
        let log = PostgresAudit::open(&db.config, &lease.fence())
            .unwrap()
            .with_checkpointing(node.detached_signer(), 4);
        match sink {
            Some(sink) => log.with_delivery_sink(sink),
            None => log,
        }
    };
    let before = open(Some("sink-b"));
    let (seq, hash) = newest(&log, &t("other-sink"));
    assert!(seq > delivered["other-sink"]);
    let chain = ChainRef::of(&t("other-sink"));
    assert!(before
        .record_delivery_in(&chain, DeliveryKind::Checkpoint, seq, &hash)
        .unwrap());
    assert_eq!(before.delivered_through_in(&chain).unwrap(), Some(seq));
    // A node with no sink to deliver to knows of no delivery.
    let none = open(None);
    let asked = [(t("plain"), Some(8)), (t("other-sink"), None)];
    for d in none
        .delivered_through_each(&asked.clone().map(|(t, _)| t))
        .unwrap()
    {
        assert_eq!(d.unwrap(), None);
    }
    for ((tenant, seq), view) in asked.iter().zip(none.rollback_view_each(&asked).unwrap()) {
        let (view, chain) = (view.unwrap(), ChainRef::of(tenant));
        assert_eq!(view, none.rollback_view_in(&chain, *seq).unwrap());
        assert_eq!(view.delivered_seq, None);
    }
    append(&log, &t("twice"), 9..14);
    let first = delivered["twice"];
    delivered.insert("twice", deliver(&log, &t("twice")));
    assert!(delivered["twice"] > first);
    append(&log, &t("delivery-planted"), 9..14);
    let (planted, planted_hash) = newest(&log, &t("delivery-planted"));
    assert!(planted > delivered["delivery-planted"]);
    append(&log, &t("swap-two"), 9..14);
    let me = lease.node_id().to_string();
    db.sql(&format!(
        "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
         ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         ALTER TABLE tenant_audit_anchors DISABLE TRIGGER USER; \
         INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) VALUES ('checkpoint', {planted}, \
             '{planted_hash}', 'sink-a', 1, '{me}', '{}', 'not-a-signature', now(), \
             'delivery-planted'); \
         INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT tenant, 7, through_hash, 1000, prune_entry_hash, \
             through_seq, NULL, at, kid, 'not-a-signature', 'deleting', NULL \
             FROM tenant_audit_anchors WHERE tenant = 'anchor-planted'; \
         INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT tenant, 7, through_hash, 1000, prune_entry_hash, \
             through_seq, NULL, at, kid, 'not-a-signature', 'done', NULL \
             FROM tenant_audit_anchors WHERE tenant = 'anchor-done'; \
         ALTER TABLE tenant_audit DISABLE TRIGGER USER; \
         UPDATE tenant_audit SET decision = CASE decision WHEN 'allow' THEN 'deny' \
             ELSE 'allow' END WHERE tenant = 'damaged' AND seq = 8; \
         ALTER TABLE tenant_audit ENABLE TRIGGER USER; \
         UPDATE tenant_checkpoints SET signature = 'not-a-signature' WHERE tenant = 'forged'; \
         UPDATE checkpoint_deliveries SET chain = CASE chain WHEN 'swap-one' THEN 'swap-two' \
             ELSE 'swap-one' END WHERE chain LIKE 'swap-%'; \
         UPDATE tenant_audit_anchors SET tenant = 'swap-0' WHERE tenant = 'swap-one'; \
         UPDATE tenant_audit_anchors SET tenant = 'swap-one' WHERE tenant = 'swap-two'; \
         UPDATE tenant_audit_anchors SET tenant = 'swap-two' WHERE tenant = 'swap-0'; \
         UPDATE tenant_checkpoints SET tenant = 'swap-0' WHERE tenant = 'swap-one'; \
         UPDATE tenant_checkpoints SET tenant = 'swap-one' WHERE tenant = 'swap-two'; \
         UPDATE tenant_checkpoints SET tenant = 'swap-two' WHERE tenant = 'swap-0'; \
         ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER; \
         ALTER TABLE tenant_audit_anchors ENABLE TRIGGER USER;",
        node.key_id()
    ))
    .unwrap();

    // Beside them a chain brought in from another store and the platform chain.
    let source = issuer();
    log.chain_import(
        &t("imported"),
        &crate::tenant_chain::sqlite_source(&source),
        &crate::audit::keys_of(&[&source]),
    )
    .unwrap();
    let platform = issuer();
    log.chain_set_signer(&TenantId::platform(), Some(platform.detached_signer()))
        .unwrap();
    append(&log, &TenantId::platform(), 0..9);
    lease.tick().unwrap();
    let of_platform = deliver(&log, &TenantId::platform());

    let mut tenants: Vec<TenantId> = names.iter().map(|n| t(n)).collect();
    tenants.extend([t("imported"), t("node-signed"), TenantId::platform()]);
    let want = |tenant: &TenantId| match tenant.as_str() {
        "absent" | "fresh" | "imported" | "swap-one" | "swap-two" => None,
        // The node signs the deliveries, whatever key signs the chain.
        "node-signed" => Some(node_signed),
        "platform" => Some(of_platform),
        name => Some(delivered[name]),
    };
    let mut handles = vec![("superuser", log)];
    if crate::audit::roles_ready("many_chains_are_read_as_each_alone", &db.config) {
        let mut config = db.config.clone();
        config.session_role = Some("attenuo_runtime".into());
        let runtime = PostgresAudit::open(&config, &lease.fence())
            .unwrap()
            .with_checkpointing(node.detached_signer(), 4)
            .with_delivery_sink("sink-a");
        runtime.chains_require_own_keys();
        for (name, key) in names.iter().zip(&own) {
            runtime
                .chain_set_signer(&t(name), Some(key.detached_signer()))
                .unwrap();
        }
        runtime
            .chain_set_signer(&TenantId::platform(), Some(platform.detached_signer()))
            .unwrap();
        handles.push(("runtime", runtime));
    }
    for (who, log) in &handles {
        let through = log.delivered_through_each(&tenants).unwrap();
        for (tenant, seq) in tenants.iter().zip(&through) {
            let seq = *seq.as_ref().unwrap();
            let alone = log.delivered_through_in(&ChainRef::of(tenant)).unwrap();
            assert_eq!(seq, alone, "{who}: {tenant}");
            assert_eq!(seq, want(tenant), "{who}: {tenant}");
        }
        for seq in [None, Some(0), Some(2), Some(4), Some(8), Some(u64::MAX)] {
            let asked: Vec<_> = tenants.iter().map(|t| (t.clone(), seq)).collect();
            let views = log.rollback_view_each(&asked).unwrap();
            assert_eq!(views.len(), tenants.len());
            for (tenant, view) in tenants.iter().zip(&views) {
                let alone = log.rollback_view_in(&ChainRef::of(tenant), seq);
                let text = |e: &attenuo_audit::AuditError| e.to_string();
                assert_eq!(
                    view.as_ref().map_err(text),
                    alone.as_ref().map_err(text),
                    "{who}: {tenant} at {seq:?}"
                );
            }
            if seq == Some(8) {
                expected_at_8(&tenants, &views);
            }
        }
    }

    // Asked in another order, one of them twice, and the default chain, whose rows name no
    // tenant: each answer stands at its question.
    let (_, log) = &handles[0];
    append_default(log);
    let asked = [
        (t("pruned"), Some(8)),
        (t("absent"), Some(8)),
        (TenantId::default_tenant(), Some(2)),
        (t("plain"), Some(2)),
        (t("pruned"), Some(6)),
    ];
    let through = log
        .delivered_through_each(&asked.clone().map(|(t, _)| t))
        .unwrap();
    let views = log.rollback_view_each(&asked).unwrap();
    for (((tenant, seq), through), view) in asked.iter().zip(through).zip(views) {
        let chain = ChainRef::of(tenant);
        let view = view.unwrap();
        assert_eq!(
            through.unwrap(),
            log.delivered_through_in(&chain).unwrap(),
            "{tenant}"
        );
        assert_eq!(
            view,
            log.rollback_view_in(&chain, *seq).unwrap(),
            "{tenant}"
        );
        assert_eq!(
            view.entry_at_reference.is_none(),
            tenant.as_str() == "absent"
        );
    }
}

/// Records and a delivery of the default chain.
fn append_default(log: &PostgresAudit) {
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    let cp = log.last_checkpoint().unwrap().expect("a checkpoint");
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, cp.seq, &cp.head_hash)
        .unwrap());
}

/// What [`many_chains_are_read_as_each_alone`] expects of `tenants` at the reference seq 8.
fn expected_at_8(tenants: &[TenantId], views: &[Result<RollbackView, attenuo_audit::AuditError>]) {
    let at = |name: &str| &views[tenants.iter().position(|t| t.as_str() == name).unwrap()];
    let of = |name: &str| at(name).as_ref().unwrap();
    let forged = Some((String::new(), String::new()));
    for name in ["plain", "platform", "twice"] {
        assert!(of(name).entry_at_reference.is_some());
        let cp = of(name).checkpoint_at_reference.clone().unwrap();
        assert_eq!(Some(&cp.0), of(name).entry_at_reference.as_ref(), "{name}");
    }
    for name in ["forged", "swap-one", "swap-two", "node-signed"] {
        assert_eq!(of(name).checkpoint_at_reference, forged, "{name}");
    }
    for name in ["pruned", "anchor-planted"] {
        assert_eq!(of(name).anchor.as_ref().map(|a| a.0), Some(4), "{name}");
    }
    for name in ["anchor-done", "swap-one", "swap-two", "node-signed"] {
        assert_eq!(of(name).anchor, None, "{name}");
    }
    assert!(at("damaged").is_err());
    assert_eq!((of("imported").head_seq, of("absent").head_seq), (4, 0));
    assert_eq!(
        of("absent").head_hash,
        ChainRef::of(&t("absent")).genesis_hash()
    );
}

/// A chain with more planted deliveries that name a trusted key than one read looks at cannot be
/// told: that is its own error, and the chains beside it are read.
#[test]
fn a_chain_that_cannot_be_read_is_an_error_of_its_own() {
    let Some(db) = Bare::new("a_chain_that_cannot_be_read_is_an_error_of_its_own") else {
        return;
    };
    let node = issuer();
    let (lease, log) = led_log(&db, "sink-a", &node);
    for name in ["acme", "beta"] {
        append(&log, &t(name), 0..5);
    }
    let seq = deliver(&log, &t("beta"));
    let (at, hash) = newest(&log, &t("acme"));
    let me = lease.node_id().to_string();
    db.sql(&format!(
        "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
         signature, delivered_at, chain) SELECT 'checkpoint', {at}, '{hash}', 'sink-a', 1, \
         '{me}', '{}', 's' || g, now(), 'acme' FROM generate_series(1, 256) g",
        node.key_id()
    ))
    .unwrap();
    let asked = [t("acme"), t("beta")];
    let through = log.delivered_through_each(&asked).unwrap();
    let why = through[0].as_ref().unwrap_err().to_string();
    assert!(why.contains("do not verify"), "{why}");
    assert_eq!(through[1].as_ref().unwrap(), &Some(seq));
    let views = log
        .rollback_view_each(&asked.map(|t| (t, Some(seq))))
        .unwrap();
    assert!(views[0].is_err(), "{views:?}");
    assert_eq!(views[1].as_ref().unwrap().delivered_seq, Some(seq));
}

/// The statements of both reads are those of a page, whatever the number of its chains.
#[test]
fn a_page_of_chains_takes_the_statements_of_one_chain() {
    let Some(db) = Bare::new("a_page_of_chains_takes_the_statements_of_one_chain") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    let tenants: Vec<TenantId> = (0..CHAINS_PER_READ + 44)
        .map(|i| t(&format!("t{i:04}")))
        .collect();
    let chains: Vec<TenantId> = tenants.iter().step_by(10).cloned().collect();
    for c in &chains {
        append(&log, c, 0..1);
    }
    let cost = |n: usize| {
        let asked = &tenants[..n];
        let views: Vec<_> = asked.iter().map(|t| (t.clone(), Some(1))).collect();
        let before = statements_of_this_thread();
        let through = log.delivered_through_each(asked).unwrap();
        let between = statements_of_this_thread();
        let views = log.rollback_view_each(&views).unwrap();
        let after = statements_of_this_thread();
        assert_eq!((through.len(), views.len()), (n, n));
        let heads = views
            .iter()
            .filter(|v| v.as_ref().unwrap().head_seq == 1)
            .count();
        assert_eq!(heads, n.div_ceil(10));
        (between - before, after - between)
    };
    let one = cost(1);
    assert!(one.0 > 0 && one.1 > one.0, "{one:?}");
    assert_eq!(cost(20), one);
    assert_eq!(cost(CHAINS_PER_READ), one);
    assert_eq!(cost(CHAINS_PER_READ + 1), (2 * one.0, 2 * one.1));
    assert_eq!(cost(tenants.len()), (2 * one.0, 2 * one.1));
    assert_eq!(cost(0), (0, 0));
}

/// The newest delivery of a chain is read through its index, one row for each chain, however
/// many deliveries the store keeps; the default chain's deliveries are read without going
/// through the tenants'.
#[test]
fn the_newest_deliveries_are_read_by_index() {
    let Some(db) = Bare::new("the_newest_deliveries_are_read_by_index") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    // 50 tenants with 400 deliveries each and the default chain with 400, below the tenants'
    // and below 4,000 more of the default chain to another sink.
    db.sql(
        "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
         INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) \
         SELECT 'checkpoint', s + CASE WHEN n = 0 THEN 0 ELSE 1000 END, repeat('a', 64), \
             'sink-a', 1, 'a', 'k', n || '-' || s, now(), \
             CASE WHEN n > 0 THEN 't' || n END \
         FROM generate_series(1, 400) s, generate_series(0, 50) n; \
         INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) \
         SELECT 'checkpoint', s, repeat('a', 64), 'sink-b', 1, 'a', 'k', 'b-' || s, now(), NULL \
         FROM generate_series(1001, 5000) s; \
         ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER; \
         ANALYZE checkpoint_deliveries;",
    )
    .unwrap();
    // Neither read holds the key a row names, so the rows behind the newest are read too: 256 of
    // each chain, or its 400 where the planner sorts them, then its 400 for one of a key held,
    // and all of them through the index.
    let read = |index: &str| {
        db.value(&format!(
            "SELECT COALESCE(sum(idx_tup_read), 0) FROM pg_stat_user_indexes \
             WHERE schemaname = current_schema() AND indexrelname = '{index}'"
        ))
    };
    let seq_scans = || {
        db.value(
            "SELECT seq_tup_read FROM pg_stat_user_tables \
             WHERE schemaname = current_schema() AND relname = 'checkpoint_deliveries'",
        )
    };
    let scanned = seq_scans();
    assert_eq!(log.delivered_through().unwrap(), None);
    let asked: Vec<TenantId> = (1..=50).map(|n| t(&format!("t{n}"))).collect();
    let through = log.delivered_through_each(&asked).unwrap();
    assert!(through.iter().all(|d| matches!(d, Ok(None))));
    // A session reports what it read once it is idle for a while.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let (default, tenants) = loop {
        let now = (
            read("checkpoint_deliveries_default_idx"),
            read("checkpoint_deliveries_chain_idx"),
        );
        if now.0 >= 656 && now.1 >= 50 * 657 {
            break now;
        }
        assert!(std::time::Instant::now() < deadline, "{now:?}");
        log.delivered_through_each(&[t("absent")]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert!(default <= 800 && tenants <= 50 * 801, "{default} {tenants}");
    assert_eq!(seq_scans(), scanned, "the table was read as a whole");
}

/// The newest admin records of many chains are found through their index: chains with hundreds
/// of other records cost no read of those, whether they have such a record or not.
#[test]
fn the_newest_admin_records_are_read_by_index() {
    let Some(db) = Bare::new("the_newest_admin_records_are_read_by_index") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    // 50 chains of 400 records, every tenth with two retires near its start; 300 of each
    // chain's other records are admin records too, of other tools.
    db.sql(
        "ALTER TABLE tenant_audit DISABLE TRIGGER USER; \
         ALTER TABLE tenant_audit_heads DISABLE TRIGGER USER; \
         INSERT INTO chain_meta SELECT 't' || n, 2, 1 FROM generate_series(1, 50) n; \
         INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, \
             decision, reason, originating_subject, agents, chain_depth, chain_digest, \
             leases, server, tool, arguments_digest, session_id, policy_ids, record_json, \
             kind, chain_id, epoch) SELECT 't' || n, g, 'p', 'h' || g, n || 'r' || g, 'at', \
             'allow', 'r', 's', '[]', 0, '', '[]', 'attenuo', \
             CASE WHEN n % 10 = 0 AND g < 3 THEN 'tenant.retired' ELSE 'admin.' || g END, '', \
             NULL, '[]', '{}', CASE WHEN g > 300 THEN 'decision' ELSE 'admin' END, NULL, 1 \
             FROM generate_series(1, 400) g, generate_series(1, 50) n; \
         INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
             SELECT 't' || n, 400, 'h400', 1 FROM generate_series(1, 50) n; \
         ALTER TABLE tenant_audit ENABLE TRIGGER USER; \
         ALTER TABLE tenant_audit_heads ENABLE TRIGGER USER; \
         ANALYZE tenant_audit;",
    )
    .unwrap();
    let count = |table: &str, column: &str, of: &str| {
        let of = format!("schemaname = current_schema() AND {of}");
        db.value(&format!(
            "SELECT COALESCE(sum({column}), 0)::bigint FROM {table} WHERE {of}"
        ))
    };
    let of_table = "relname = 'tenant_audit'";
    let whole = || count("pg_stat_user_tables", "seq_tup_read", of_table);
    let others = "relname = 'tenant_audit' AND indexrelname <> 'tenant_audit_admin_idx'";
    let by_others = || count("pg_stat_user_indexes", "idx_tup_read", others);
    let of_index = "indexrelname = 'tenant_audit_admin_idx'";
    let by_index = || count("pg_stat_user_indexes", "idx_scan", of_index);
    let entries = || count("pg_stat_user_indexes", "idx_tup_read", of_index);
    let before = (whole(), by_others(), entries());
    let none: Vec<TenantId> = (1..=50)
        .filter(|n| n % 10 != 0)
        .map(|n| t(&format!("t{n}")))
        .collect();
    let found = log
        .chains_newest_admin(&none, "tenant.retired", 64)
        .unwrap();
    assert!(found.iter().all(Vec::is_empty));
    // Its rows are no records, which the read says once it has them.
    let one = log.chains_newest_admin(&[t("t10")], "tenant.retired", 1);
    assert!(one.is_err(), "{one:?}");
    // A session reports what it read once it is idle for a while.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while by_index() < 45 + 2 {
        assert!(std::time::Instant::now() < deadline, "{}", by_index());
        log.chains_newest_admin(&[t("absent")], "tenant.retired", 1)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let read = (whole() - before.0, by_others() - before.1);
    assert_eq!(read, (0, 0), "read past the index");
    // The index has 15,000 entries, of which two are retires of the one chain that was found.
    let entries = entries() - before.2;
    assert!(entries <= 4, "{entries} entries of the index were read");
}

/// Which chains have a newest admin record is read in one statement for a page of them, and only
/// those that have one are read on their own. A chain past the first page is read as any other,
/// and a node that does not lead reads none.
#[test]
fn the_newest_admin_records_take_the_statements_of_a_page() {
    let Some(db) = Bare::new("the_newest_admin_records_take_the_statements_of_a_page") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    let tenants: Vec<TenantId> = (0..=CHAINS_PER_READ)
        .map(|i| t(&format!("t{i:04}")))
        .collect();
    let last = tenants.last().unwrap();
    let mut r = record(1);
    (r.kind, r.decision) = (RecordKind::Admin, Decision::Allow);
    r.tool = "tenant.retired".into();
    append(&log, &tenants[0], 0..3);
    log.chain_append(last, r, PLAIN).unwrap();
    let read = |of: &[TenantId], tool: &str| {
        let before = statements_of_this_thread();
        let found = log.chains_newest_admin(of, tool, 64).unwrap();
        let cost = statements_of_this_thread() - before;
        assert_eq!(found.len(), of.len());
        (cost, found.iter().map(Vec::len).collect::<Vec<_>>())
    };
    let none = "tenant.name_reused";
    let page = read(&tenants[..1], none).0;
    assert!(page > 0);
    assert_eq!(read(&tenants[..20], none).0, page);
    assert_eq!(read(&tenants[..CHAINS_PER_READ], none).0, page);
    assert_eq!(read(&tenants, none).0, 2 * page);
    assert_eq!(read(&[], none).0, 0);
    let (cost, found) = read(&tenants, "tenant.retired");
    let mut want = vec![0; CHAINS_PER_READ];
    want.push(1);
    assert_eq!(found, want);
    let alone = read(std::slice::from_ref(last), "tenant.retired").0;
    assert_eq!(cost, page + alone);

    let standby = PostgresAudit::open(&db.config, &attenuo_audit::Fence::new()).unwrap();
    let refused = standby.chains_newest_admin(&tenants[..1], none, 1);
    assert!(
        matches!(refused, Err(AuditError::NotLeader { .. })),
        "{refused:?}"
    );
}

/// Migration 24 from version 23: the rows stay where they are, the index that named no chain is
/// gone, and the three new ones are there and valid. The index of the admin records takes the
/// allowed ones only, whatever their tool: in a sealed chain the tool is a tag.
#[test]
fn migration_24_changes_indexes_only() {
    let Some(base) = base("migration_24_changes_indexes_only") else {
        return;
    };
    let mut config = base.clone();
    config.schema = fresh("pgv23");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 23).unwrap();
    assert_eq!(at.version, 23);
    let s = config.schema.clone();
    let mut admin_config = base;
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin =
        PostgresLeaseStore::open(&admin_config, &attenuo_audit::postgres::Fence::new()).unwrap();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    admin
        .execute_batch(&format!(
            "ALTER TABLE {s}.checkpoint_deliveries DISABLE TRIGGER USER; \
             INSERT INTO {s}.checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, \
                 kid, signature, delivered_at, chain) VALUES \
                 ('checkpoint', 1, 'd', 's', 1, 'a', 'k', 'x', now(), NULL), \
                 ('checkpoint', 1, 'd', 's', 1, 'a', 'k', 'y', now(), 'acme'); \
             ALTER TABLE {s}.checkpoint_deliveries ENABLE TRIGGER USER; \
             ALTER TABLE {s}.tenant_audit DISABLE TRIGGER USER; \
             INSERT INTO {s}.tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, \
                 decision, reason, originating_subject, agents, chain_depth, chain_digest, \
                 leases, server, tool, arguments_digest, session_id, policy_ids, record_json, \
                 kind, chain_id, epoch) SELECT 'acme', g, 'p', 'h' || g, 'r' || g, 'at', \
                 CASE WHEN g = 1 THEN 'deny' ELSE 'allow' END, 'r', 's', '[]', 0, '', '[]', \
                 'attenuo', CASE WHEN g < 4 THEN 'tenant.retired' ELSE 't1:' || g END, '', NULL, \
                 '[]', '{{}}', CASE WHEN g = 2 THEN 'tool_call' ELSE 'admin' END, NULL, 1 \
                 FROM generate_series(1, 6) g; \
             ALTER TABLE {s}.tenant_audit ENABLE TRIGGER USER;"
        ))
        .unwrap();
    let files = || {
        ["checkpoint_deliveries", "tenant_audit"]
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
    };
    let index = |name: &str| {
        int(&format!(
            "SELECT count(*) FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid \
             WHERE c.relnamespace = to_regnamespace('{s}') AND c.relname = '{name}' \
             AND i.indisvalid"
        ))
    };
    let before = files();
    assert_eq!(index("checkpoint_deliveries_newest_idx"), 1);
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (POSTGRES_SCHEMA_VERSION, Some(23))
    );
    assert_eq!(files(), before, "a table was rewritten");
    assert_eq!(index("checkpoint_deliveries_newest_idx"), 0);
    for (name, rows) in [
        ("checkpoint_deliveries_default_idx", 1),
        ("checkpoint_deliveries_chain_idx", 1),
        ("tenant_audit_admin_idx", 4),
    ] {
        assert_eq!(index(name), 1, "{name}");
        // The default chain's delivery, the tenant's, and four of the six records.
        admin
            .execute_batch(&format!("ANALYZE {s}.tenant_audit"))
            .unwrap();
        admin
            .execute_batch(&format!("ANALYZE {s}.checkpoint_deliveries"))
            .unwrap();
        assert_eq!(
            int(&format!(
                "SELECT reltuples::bigint FROM pg_class WHERE oid = '{s}.{name}'::regclass"
            )),
            rows,
            "{name}"
        );
    }
    // By its oid: a filter on `pg_indexes.indexdef` also reads the index of this name in the
    // schemas of other tests, and fails when one of them is dropped meanwhile.
    let def = admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT pg_get_indexdef('{s}.tenant_audit_admin_idx'::regclass)"
            ))
        })
        .unwrap();
    assert!(
        def.contains("USING btree (tenant, tool, seq) WHERE"),
        "{def}"
    );
    crate::drop_schema(&admin, &config);
    crate::drop_schema(&admin, &admin_config);
}

/// A chain that holds no key here yet, or another one, is read under the keys it is about to
/// be given: its checkpoint and its prune anchor are those a node that holds these keys reads,
/// read in a page and on its own (a chain asked for twice). The chains beside it are read under
/// the keys they have.
#[test]
fn a_chain_is_read_under_the_keys_it_is_about_to_be_given() {
    let Some(db) = Bare::new("a_chain_is_read_under_the_keys_it_is_about_to_be_given") else {
        return;
    };
    let node = issuer();
    let (mut lease, log) = led_log(&db, "sink-a", &node);
    log.chains_require_own_keys();
    let names = ["acme", "beta"];
    let own = [issuer(), issuer()];
    for (name, key) in names.iter().zip(&own) {
        log.chain_set_signer(&t(name), Some(key.detached_signer()))
            .unwrap();
        append(&log, &t(name), 0..9);
        lease.tick().unwrap();
        log.chain_settle_checkpoints(&t(name)).unwrap();
        log.chain_retention(&t(name))
            .unwrap()
            .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
            .unwrap();
        lease.tick().unwrap();
    }
    let other = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_checkpointing(node.detached_signer(), 4)
        .with_delivery_sink("sink-a");
    other.chains_require_own_keys();
    other
        .chain_set_signer(&t("beta"), Some(own[1].detached_signer()))
        .unwrap();
    let forged = Some((String::new(), String::new()));
    let own_keys = CheckpointTrust::of_keys(&crate::audit::keys_of(&[&own[0]]));
    let wrong = CheckpointTrust::of_keys(&crate::audit::keys_of(&[&issuer()]));
    // The mark of a source's key is kept: it vouches for no row of the tenant's own section.
    let as_source = own_keys
        .clone()
        .with_source_keys(&crate::audit::keys_of(&[&own[0]]));
    let once = vec![(t("acme"), Some(8)), (t("beta"), Some(8))];
    let twice = [once.clone(), once.clone()].concat();
    for older in [false, true] {
        if older {
            other
                .chain_set_signer(&t("acme"), Some(issuer().detached_signer()))
                .unwrap();
        }
        for asked in [&once, &twice] {
            let want = log.rollback_view_each(asked).unwrap();
            let read = |trust: Option<CheckpointTrust>| {
                let keys = trust.map(|k| (t("acme"), k)).into_iter().collect();
                other.rollback_view_each_under(asked, &keys).unwrap()
            };
            for (i, view) in read(Some(own_keys.clone())).iter().enumerate() {
                let want = want[i].as_ref().unwrap();
                assert_eq!(view.as_ref().unwrap(), want, "older {older}: {i}");
                assert_eq!(want.anchor.as_ref().map(|a| a.0), Some(4));
                assert!(want.checkpoint_at_reference > forged);
            }
            for keys in [None, Some(wrong.clone()), Some(as_source.clone())] {
                for (i, view) in read(keys).iter().enumerate() {
                    let view = view.as_ref().unwrap();
                    let is_acme = asked[i].0.as_str() == "acme";
                    assert_eq!(view.checkpoint_at_reference == forged, is_acme, "{i}");
                    assert_eq!(view.anchor.is_none(), is_acme, "{i}");
                }
            }
        }
    }
}

/// A checkpoint of an empty chain is at seq 0, where no row ever is. The chain starts from its
/// genesis hash however long it grows, so a sink that holds that checkpoint shows no lost row, on
/// the default chain, on a tenant's, and on one the store has no row of. A checkpoint at seq 0 over
/// another hash is of another history.
#[test]
fn a_checkpoint_of_an_empty_chain_is_judged_by_its_genesis_hash() {
    let Some(db) = Bare::new("a_checkpoint_of_an_empty_chain_is_judged_by_its_genesis_hash") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    let judge = |chain: &ChainRef, view: &RollbackView, head_hash: String| {
        assert_eq!(view.entry_at_reference, Some(chain.genesis_hash()));
        let reference = Reference {
            seq: 0,
            head_hash,
            signature: "signed".into(),
        };
        judge_reference(view, Ok(Some(&reference)), true)
    };
    let default = TenantId::default_tenant();
    for written in [false, true] {
        for tenant in [t("used"), t("never-seen"), default.clone()] {
            if written && tenant.is_default() {
                (0..3).for_each(|i| drop(log.append(record(i)).unwrap()));
            } else if written && tenant == t("used") {
                append(&log, &tenant, 0..3);
            }
            let chain = ChainRef::of(&tenant);
            let views = [
                log.rollback_view_in(&chain, Some(0)).unwrap(),
                log.rollback_view_each(&[(tenant.clone(), Some(0))])
                    .unwrap()
                    .pop()
                    .unwrap()
                    .unwrap(),
            ];
            for view in views {
                judge(&chain, &view, chain.genesis_hash()).unwrap();
                assert!(matches!(
                    judge(&chain, &view, "ab".repeat(32)),
                    Err(RollbackVerdict::Rollback(_))
                ));
            }
        }
    }
}

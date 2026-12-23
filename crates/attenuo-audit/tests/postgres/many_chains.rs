//! What the full rollback check reads of the tenants' chains, read for many of them at once
//! (`PostgresAudit::delivered_through_each`, `PostgresAudit::rollback_view_each`; tenancy
//! design section 4.14): the answers are those of the reads of one chain, for every form of a
//! chain, planted rows and rows of another tenant included; the statements do not grow with
//! the number of chains of a page; and the reads use the indexes of schema 23.

use attenuo_audit::postgres::{
    statements_of_this_thread, DeliveryKind, PostgresLeaseStore, RollbackView, CHAINS_PER_READ,
    POSTGRES_SCHEMA_VERSION,
};
use attenuo_audit::{AuditChainsIn, ChainOptions, ChainRef, PostgresAudit};
use attenuo_core::TenantId;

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
/// The rows two tenants swapped in the database count for neither, and a planted row that is
/// the newest of its chain hides no row behind it.
#[test]
fn many_chains_are_read_as_each_alone() {
    let Some(db) = Bare::new("many_chains_are_read_as_each_alone") else {
        return;
    };
    let node = issuer();
    let (mut lease, log) = led_log(&db, "sink-a", &node);
    log.chains_require_own_keys();
    let names = [
        "absent",
        "anchor-planted",
        "delivery-planted",
        "fresh",
        "forged",
        "other-sink",
        "plain",
        "pruned",
        "swap-one",
        "swap-two",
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
    for name in ["pruned", "anchor-planted", "swap-one", "swap-two"] {
        log.chain_retention(&t(name))
            .unwrap()
            .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
            .unwrap();
        lease.tick().unwrap();
    }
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
         UPDATE tenant_checkpoints SET signature = 'not-a-signature' WHERE tenant = 'forged'; \
         UPDATE checkpoint_deliveries SET sink = 'sink-b' WHERE chain = 'other-sink'; \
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

    let tenants: Vec<TenantId> = names.iter().map(|n| t(n)).collect();
    let through: Vec<Option<u64>> = log
        .delivered_through_each(&tenants)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect();
    for (tenant, seq) in tenants.iter().zip(&through) {
        let alone = log.delivered_through_in(&ChainRef::of(tenant)).unwrap();
        assert_eq!(*seq, alone, "{tenant}");
        let want = match tenant.as_str() {
            "absent" | "fresh" | "other-sink" | "swap-one" | "swap-two" => None,
            name => Some(delivered[name]),
        };
        assert_eq!(*seq, want, "{tenant}");
    }

    for seq in [None, Some(0), Some(2), Some(4), Some(8), Some(u64::MAX)] {
        let asked: Vec<_> = tenants.iter().map(|t| (t.clone(), seq)).collect();
        let views: Vec<RollbackView> = log
            .rollback_view_each(&asked)
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        for (tenant, view) in tenants.iter().zip(&views) {
            let alone = log.rollback_view_in(&ChainRef::of(tenant), seq).unwrap();
            assert_eq!(*view, alone, "{tenant} at {seq:?}");
        }
        if seq == Some(8) {
            let of = |name: &str| &views[names.iter().position(|n| *n == name).unwrap()];
            let forged = Some((String::new(), String::new()));
            assert!(of("plain").entry_at_reference.is_some());
            let cp = of("plain").checkpoint_at_reference.clone().unwrap();
            assert_eq!(Some(&cp.0), of("plain").entry_at_reference.as_ref());
            assert_eq!(of("forged").checkpoint_at_reference, forged);
            assert_eq!(of("swap-one").checkpoint_at_reference, forged);
            assert_eq!(of("swap-two").checkpoint_at_reference, forged);
            assert_eq!(of("pruned").anchor.as_ref().map(|a| a.0), Some(4));
            assert_eq!(of("anchor-planted").anchor.as_ref().map(|a| a.0), Some(4));
            assert_eq!(of("swap-one").anchor, None);
            assert_eq!(of("swap-two").anchor, None);
            assert_eq!(of("absent").head_seq, 0);
            assert_eq!(
                of("absent").head_hash,
                ChainRef::of(&t("absent")).genesis_hash()
            );
        }
    }

    // Asked in another order, and one of them twice: each answer stands at its question.
    let asked = [t("pruned"), t("absent"), t("plain"), t("pruned")];
    let through: Vec<_> = log
        .delivered_through_each(&asked)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        through,
        vec![
            Some(delivered["pruned"]),
            None,
            Some(delivered["plain"]),
            Some(delivered["pruned"])
        ]
    );
}

/// A chain with more planted deliveries than one read looks at cannot be told: that is its own
/// error, and the chains beside it are read.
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
         '{me}', 'k', 's' || g, now(), 'acme' FROM generate_series(1, 256) g"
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
    // 50 tenants with 400 deliveries each and the default chain with 400, below the tenants'.
    db.sql(
        "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
         INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) \
         SELECT 'checkpoint', s + CASE WHEN n = 0 THEN 0 ELSE 1000 END, repeat('a', 64), \
             'sink-a', 1, 'a', 'k', n || '-' || s, now(), \
             CASE WHEN n > 0 THEN 't' || n END \
         FROM generate_series(1, 400) s, generate_series(0, 50) n; \
         ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER; \
         ANALYZE checkpoint_deliveries;",
    )
    .unwrap();
    // Neither read trusts a row here, so the rows behind the newest are read too: 256 of each
    // chain, or its 400 where the planner sorts them, and all of them through the index.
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
    assert!(log.delivered_through().is_err(), "256 rows, none verifies");
    let asked: Vec<TenantId> = (1..=50).map(|n| t(&format!("t{n}"))).collect();
    let through = log.delivered_through_each(&asked).unwrap();
    assert!(through.iter().all(Result::is_err));
    // A session reports what it read once it is idle for a while.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let (default, tenants) = loop {
        let now = (
            read("checkpoint_deliveries_default_idx"),
            read("checkpoint_deliveries_chain_idx"),
        );
        if now.0 >= 256 && now.1 >= 50 * 257 {
            break now;
        }
        assert!(std::time::Instant::now() < deadline, "{now:?}");
        log.delivered_through_each(&[t("absent")]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert!(default <= 400 && tenants <= 50 * 401, "{default} {tenants}");
    assert_eq!(seq_scans(), scanned, "the table was read as a whole");
}

/// Migration 23 from version 22: the rows stay where they are, the index that named no chain is
/// gone, and the three new ones are there and valid. The index of the acts on a tenant's name
/// takes no other record.
#[test]
fn migration_23_changes_indexes_only() {
    let Some(base) = base("migration_23_changes_indexes_only") else {
        return;
    };
    let mut config = base.clone();
    config.schema = fresh("pgv22");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 22).unwrap();
    assert_eq!(at.version, 22);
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
                 'attenuo', CASE WHEN g < 4 THEN 'tenant.retired' ELSE 'read' END, '', NULL, \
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
        (POSTGRES_SCHEMA_VERSION, Some(22))
    );
    assert_eq!(files(), before, "a table was rewritten");
    assert_eq!(index("checkpoint_deliveries_newest_idx"), 0);
    for name in [
        "checkpoint_deliveries_default_idx",
        "checkpoint_deliveries_chain_idx",
        "tenant_audit_names_idx",
    ] {
        assert_eq!(index(name), 1, "{name}");
        // One row of each: the default chain's delivery, the tenant's, and the one act.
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
            1,
            "{name}"
        );
    }
    crate::drop_schema(&admin, &config);
    crate::drop_schema(&admin, &admin_config);
}

//! Keeping a tenant's chain on Postgres (ADR-0039 section 6; plan PR 5, part 5c), as the
//! runtime roles under row-level security: the pending records of a tenant other than the
//! default reach that tenant's chain only (by an append, by the drain timer and by a wait),
//! and the delete guard of schema 15 keeps a tenant's pending row until its record is in that
//! chain; a tenant's prune deletes its own rows only and keeps its anchor; an anchor of the
//! wrong version counts for nothing.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use attenuo_audit::{
    AuditChainsIn, AuditLog, AuditSink, ChainOptions, LeaseRegistryIn, PendingRecords,
    PostgresAudit, TenantScoped,
};
use attenuo_core::{LeaseId, TenantId};

use crate::audit::{issuer, limits, prune_record, refused_with, roles_ready, sql};
use crate::common::{record, t0};
use crate::row_security::owner_member_role;
use crate::{base, Schema};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// A fresh schema whose roles exist, or `None` after saying why `test` is skipped.
fn ready(test: &str) -> Option<Schema> {
    let config = base(test)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "{test}: skipped, it runs as the roles of roles.sql; set \
             ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
        );
        return None;
    }
    roles_ready(test, &config).then(|| Schema::new(config))
}

/// The log as a member of the owner (neither a superuser nor `BYPASSRLS`, so row-level
/// security holds), its drain timer `drain` apart, signing every `every` entries when given,
/// with the prune login `attenuo_prune`.
fn writer(schema: &Schema, drain: StdDuration, every: Option<u64>) -> PostgresAudit {
    let mut config = schema.config.clone();
    config.session_role = Some(owner_member_role(&schema.admin).into());
    let mut prune = schema.config.clone();
    prune.session_role = Some("attenuo_prune".into());
    let log = PostgresAudit::open(&config, &schema.fence)
        .expect("open the log")
        .with_drain_interval(drain);
    let log = match every {
        Some(n) => log.with_checkpointing(issuer().detached_signer(), n),
        None => log,
    };
    log.with_prune_login(&prune).expect("the prune login")
}

/// `(seq, record id, record tenant)` of every entry of `tenant`'s chain.
fn chain_of(log: &PostgresAudit, tenant: &TenantId) -> Vec<(u64, String, Option<String>)> {
    log.chain_range(tenant, 1, 100)
        .unwrap()
        .into_iter()
        .map(|e| (e.seq, e.record.id.to_string(), e.record.tenant))
        .collect()
}

/// Pending rows of `tenant`, as the superuser counts them.
fn pending_rows(schema: &Schema, tenant: &str) -> i64 {
    let mut n = 0;
    schema
        .admin
        .with_raw_tx(|tx| {
            n = tx.value_i64(&format!(
                "SELECT count(*) FROM audit_pending WHERE tenant = '{tenant}'"
            ))?;
            Ok(())
        })
        .unwrap();
    n
}

/// A tenant's pending records reach its own chain, never the default chain or another
/// tenant's: a wait for one drains it there, and the drain timer drains a tenant's and the
/// default tenant's each into its own chain, each record naming its tenant (or none). The
/// delete guard keeps a tenant's pending row until its record is in that tenant's chain. (A
/// pending insert wakes the drain at once, so the test waits for each record where it must be
/// rather than look at it while it is pending.)
#[test]
fn a_tenants_pending_records_reach_its_own_chain_only() {
    let Some(schema) = ready("a_tenants_pending_records_reach_its_own_chain_only") else {
        return;
    };
    let log = Arc::new(writer(&schema, StdDuration::from_secs(3600), None));
    let leases = schema.open(|c| c.session_role = Some("attenuo_runtime".into()));
    let (acme, beta) = (t("acme"), t("beta"));
    let default = TenantId::default_tenant();
    let exp = t0() + time::Duration::days(3650);
    for (tenant, id) in [
        (&acme, "r1"),
        (&acme, "r2"),
        (&beta, "r9"),
        (&default, "d1"),
    ] {
        leases
            .register(tenant, &LeaseId::new(id), None, exp)
            .unwrap();
    }
    log.chain_append(&beta, record(1), PLAIN).unwrap();
    let wait = StdDuration::from_secs(10);
    let pending = TenantScoped::new(acme.clone(), log.clone());

    // A wait drains it into acme's chain and answers its entry there.
    let first = pending
        .revoke_recorded(&LeaseId::new("r1"), "test", t0(), &|_| record(100))
        .unwrap();
    assert_eq!(first.value, 1);
    let got = pending
        .wait_recorded(&first.record_id, wait)
        .unwrap()
        .expect("chained");
    assert_eq!((got.seq, got.record.tenant.as_deref()), (1, Some("acme")));
    assert_eq!(got.record.id.to_string(), first.record_id);

    // The drain timer of another handle: acme's into acme's chain, the default tenant's
    // into the default chain.
    let timer = writer(&schema, StdDuration::from_millis(50), None);
    timer.start();
    let second = pending
        .revoke_recorded(&LeaseId::new("r2"), "test", t0(), &|_| record(101))
        .unwrap();
    let own = log
        .revoke_recorded(&LeaseId::new("d1"), "test", t0(), &|_| record(102))
        .unwrap();
    let deadline = std::time::Instant::now() + StdDuration::from_secs(20);
    while (pending.pending_records().unwrap() > 0 || log.pending_records().unwrap() > 0)
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    assert_eq!(
        pending.pending_records().unwrap(),
        0,
        "acme's was not drained"
    );
    assert_eq!(
        log.pending_records().unwrap(),
        0,
        "the default's was not drained"
    );
    assert_eq!(
        chain_of(&log, &acme),
        vec![
            (1, first.record_id, Some("acme".into())),
            (2, second.record_id, Some("acme".into())),
        ]
    );
    let defaults: Vec<(String, Option<String>)> = log
        .range(1, 100)
        .unwrap()
        .into_iter()
        .map(|e| (e.record.id.to_string(), e.record.tenant))
        .collect();
    assert_eq!(defaults, vec![(own.record_id, None)]);
    assert_eq!(chain_of(&log, &beta).len(), 1, "beta's chain moved");
    assert_eq!(pending_rows(&schema, "acme"), 0);

    // The guard: a pending row of acme whose record is not in acme's chain may not be
    // deleted, even by the superuser (inserted and deleted in one transaction, so that no
    // drain sees it).
    refused_with(
        sql(
            &schema,
            "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
             SELECT 'acme', '00000000-0000-4000-8000-000000000777', \
             jsonb_set(record_json::jsonb, '{id}', '\"00000000-0000-4000-8000-000000000777\"')::text, \
             false, at FROM tenant_audit WHERE tenant = 'acme' AND seq = 1; \
             DELETE FROM audit_pending WHERE tenant = 'acme'",
        ),
        "P0001",
        "not in the audit chain of tenant acme",
    );
    assert!(log.verify_chain().unwrap().ok);
    assert!(log.chain_verify(&acme).unwrap().ok);
}

/// Plan test 9 on Postgres, as the runtime roles: a prune of one tenant's chain deletes its
/// rows and checkpoints below the boundary, as the prune login, under row-level security, and
/// leaves another tenant's rows and anchor and the default chain as they were.
#[test]
fn a_tenants_prune_deletes_its_own_rows_only() {
    let Some(schema) = ready("a_tenants_prune_deletes_its_own_rows_only") else {
        return;
    };
    let log = writer(&schema, StdDuration::from_secs(3600), Some(2));
    prune_one_of_two(&schema, &log);
}

/// Plan test 9 again, by a login that row-level security does not hold (the superuser of the
/// tests): only the store's own statements and the delete guards of schema 15 keep the prune
/// of one tenant off another tenant's rows.
#[test]
fn a_tenants_prune_past_row_security_deletes_its_own_rows_only() {
    let Some(schema) = ready("a_tenants_prune_past_row_security_deletes_its_own_rows_only") else {
        return;
    };
    let log = crate::audit::signed(&schema, &issuer(), 2);
    prune_one_of_two(&schema, &log);
}

/// Two tenants' chains of six entries and six default entries; beta pruned through 2, then
/// acme through 4 (one row a step): acme keeps 5 to 7, beta and the default chain as they were.
fn prune_one_of_two(schema: &Schema, log: &PostgresAudit) {
    let (acme, beta) = (t("acme"), t("beta"));
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
        log.chain_append(&beta, record(10 + i), PLAIN).unwrap();
        log.append(record(20 + i)).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    log.chain_settle_checkpoints(&beta).unwrap();
    log.settle_checkpoints().unwrap();
    let rb = log.chain_retention(&beta).unwrap();
    rb.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !rb.prune_step(100).unwrap().done {}
    let beta_rows = chain_of(log, &beta);
    let beta_anchor = rb.newest_anchor().unwrap().expect("beta's anchor");

    let ra = log.chain_retention(&acme).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(1).unwrap().done {}
    let seqs: Vec<u64> = chain_of(log, &acme).iter().map(|e| e.0).collect();
    assert_eq!(seqs, vec![5, 6, 7]);
    // As the superuser sees the tables: acme's rows and checkpoints below 4 are gone, its
    // anchor is done, beta's rows above its anchor are all there.
    let mut counts = (0, 0, 0, String::new());
    schema
        .admin
        .with_raw_tx(|tx| {
            counts = (
                tx.value_i64("SELECT count(*) FROM tenant_audit WHERE tenant = 'acme'")?,
                tx.value_i64("SELECT count(*) FROM tenant_audit WHERE tenant = 'beta'")?,
                tx.value_i64(
                    "SELECT count(*) FROM tenant_checkpoints WHERE tenant = 'acme' AND seq < 4",
                )?,
                tx.value_text(
                    "SELECT string_agg(tenant || ':' || through_seq || ':' || state, ' ' \
                     ORDER BY tenant) FROM tenant_audit_anchors",
                )?,
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(counts, (3, 5, 0, "acme:4:done beta:2:done".into()));
    assert_eq!(chain_of(log, &beta), beta_rows);
    assert_eq!(rb.newest_anchor().unwrap(), Some(beta_anchor));
    assert_eq!(log.range(1, 100).unwrap().len(), 6);
    let anchor = ra.newest_anchor().unwrap().unwrap().anchor;
    assert_eq!(anchor.tenant.as_deref(), Some("acme"));
    let report = log.chain_verify(&acme).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.unauthenticated_start, Some(4));
}

/// An anchor of a tenant's chain that is signed over the version 1 payload (the default
/// chain's) counts for nothing: the reads pass it over, and the prune's deletes refuse to run
/// under it.
#[test]
fn a_version_1_anchor_counts_for_nothing_on_a_tenant_chain() {
    let Some(schema) = ready("a_version_1_anchor_counts_for_nothing_on_a_tenant_chain") else {
        return;
    };
    let issuer = issuer();
    let mut config = schema.config.clone();
    config.session_role = Some(owner_member_role(&schema.admin).into());
    let log = PostgresAudit::open(&config, &schema.fence)
        .expect("open the log")
        .with_drain_interval(StdDuration::from_secs(3600))
        .with_checkpointing(issuer.detached_signer(), 2);
    let acme = t("acme");
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    let ra = log.chain_retention(&acme).unwrap();
    let out = ra
        .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    // Signed again over the version 1 payload, with the same key, before any delete.
    let mut v1 = out.anchor.anchor.clone();
    v1.tenant = None;
    let v1 = attenuo_audit::Anchor::sign(
        &issuer.detached_signer(),
        v1.through_seq,
        &v1.through_hash,
        v1.prune_seq,
        &v1.prune_entry_hash,
        v1.previous_through_seq,
        v1.archive_sha256.clone(),
        crate::audit::now(),
    )
    .unwrap();
    sql(
        &schema,
        &format!(
            "SET LOCAL session_replication_role = replica; \
             UPDATE tenant_audit_anchors SET signature = '{}', at = '{}' \
             WHERE tenant = 'acme' AND through_seq = 4",
            v1.signature, v1.at
        ),
    )
    .unwrap();
    assert_eq!(ra.newest_anchor().unwrap(), None, "a v1 anchor was trusted");
    let err = ra.prune_step(100).expect_err("a delete under a v1 anchor");
    assert!(err.to_string().contains("does not verify"), "{err}");
    assert_eq!(chain_of(&log, &acme).len(), 7, "rows were deleted");
}

/// Plan test 10 past row-level security: as the superuser, whom no policy hides a row from, an
/// export of acme's chain yields acme's rows and checkpoints only, though beta's chain holds
/// the same seqs. Under row-level security the conformance case covers it.
#[test]
fn a_tenants_export_past_row_security_yields_its_own_rows_only() {
    let Some(schema) = ready("a_tenants_export_past_row_security_yields_its_own_rows_only") else {
        return;
    };
    let log = crate::audit::signed(&schema, &issuer(), 2);
    let (acme, beta) = (t("acme"), t("beta"));
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
        log.chain_append(&beta, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    log.chain_settle_checkpoints(&beta).unwrap();
    let head = log.chain_head(&acme).unwrap().unwrap().seq;
    let mut out = Vec::new();
    let n = log
        .chain_retention(&acme)
        .unwrap()
        .write_export(1, head, "then".to_string(), &mut out)
        .unwrap();
    let export = attenuo_audit::parse_export(std::str::from_utf8(&out).unwrap()).unwrap();
    assert_eq!(n, head);
    let seqs: Vec<u64> = export.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (1..=head).collect::<Vec<_>>());
    for e in &export.entries {
        assert_eq!(e.record.tenant.as_deref(), Some("acme"), "{e:?}");
    }
    assert!(!export.checkpoints.is_empty());
    for c in &export.checkpoints {
        assert_eq!(c.tenant.as_deref(), Some("acme"), "{c:?}");
    }
}

/// `n` pending rows of each tenant `tenant(i)` for `i` in `from..=to`, planted as the
/// superuser, whose records no drain can take (they do not decode as a record): they stay.
fn undrainable(schema: &Schema, tenant: &str, from: u32, to: u32) {
    sql(
        schema,
        &format!(
            "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
             SELECT t, 'bad-' || t || '-' || i, \
             CASE WHEN t = 'default' THEN json_build_object('id', 'bad-' || t || '-' || i) \
             ELSE json_build_object('id', 'bad-' || t || '-' || i, 'tenant', t) END::text, \
             false, '2026-01-01T00:00:00Z' \
             FROM (SELECT {tenant} AS t, i FROM generate_series({from}, {to}) i) s"
        ),
    )
    .unwrap();
}

/// Past row-level security (the superuser of the tests), a tenant's count of pending records
/// and the bound of unsigned entries its refund checks count that tenant's rows only: beta's
/// and the default tenant's rows that stay pending, more than the bound, change neither.
#[test]
fn a_tenants_pending_count_and_bound_past_row_security_are_its_own() {
    let Some(schema) = ready("a_tenants_pending_count_and_bound_past_row_security_are_its_own")
    else {
        return;
    };
    // A checkpoint every 2 entries: the bound is 4 entries past the newest checkpoint.
    let log = crate::audit::signed(&schema, &issuer(), 2);
    let leases = schema.open(|c| c.session_role = Some("attenuo_runtime".into()));
    let acme = t("acme");
    leases
        .register(
            &acme,
            &LeaseId::new("r1"),
            None,
            t0() + time::Duration::days(3650),
        )
        .unwrap();
    let charge = attenuo_core::Charge {
        hop: 0,
        cap: 0,
        lease: LeaseId::new("r1"),
        kind: attenuo_core::LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 50,
        usage: false,
    };
    attenuo_audit::RunLimitsIn::charge(&leases, &acme, "dec1", &[charge], t0()).unwrap();
    undrainable(&schema, "'beta'", 1, 4);
    undrainable(&schema, "'default'", 1, 4);
    assert_eq!(
        attenuo_audit::PendingRecordsIn::pending_records(&log, &acme).unwrap(),
        0
    );
    let got = attenuo_audit::PendingRecordsIn::refund_recorded(&log, &acme, "dec1", t0(), &|_| {
        record(100)
    })
    .expect("acme's refund is within acme's bound");
    assert_eq!(got.value, 1);
    assert_eq!(pending_rows(&schema, "beta"), 4);
}

/// The drain timer serves the default tenant at every look, and the other tenants in turn
/// from past the last one it served: with more tenants whose rows stay pending than one look
/// lists, ahead of acme in name order, the default tenant's and acme's records still reach
/// their chains.
#[test]
fn the_drain_timer_serves_the_default_tenant_and_every_tenant_in_turn() {
    let Some(schema) = ready("the_drain_timer_serves_the_default_tenant_and_every_tenant_in_turn")
    else {
        return;
    };
    let log = Arc::new(writer(&schema, StdDuration::from_millis(50), None));
    let leases = schema.open(|c| c.session_role = Some("attenuo_runtime".into()));
    let (acme, default) = (t("acme"), TenantId::default_tenant());
    let exp = t0() + time::Duration::days(3650);
    leases
        .register(&acme, &LeaseId::new("r1"), None, exp)
        .unwrap();
    leases
        .register(&default, &LeaseId::new("d1"), None, exp)
        .unwrap();
    // 1001 tenants, `a0000` to `a1000`, each with a row that stays: all ahead of `acme`.
    undrainable(&schema, "'a' || lpad(i::text, 4, '0')", 0, 1000);
    log.start();
    let pending = TenantScoped::new(acme.clone(), log.clone());
    let mine = pending
        .revoke_recorded(&LeaseId::new("r1"), "test", t0(), &|_| record(100))
        .unwrap();
    let own =
        PendingRecords::revoke_recorded(&*log, &LeaseId::new("d1"), "test", t0(), &|_| record(101))
            .unwrap();
    let count = |tenant: &TenantId| {
        attenuo_audit::PendingRecordsIn::pending_records(&*log, tenant).unwrap()
    };
    let deadline = std::time::Instant::now() + StdDuration::from_secs(120);
    while (count(&acme) > 0 || count(&default) > 0) && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(count(&default), 0, "the default tenant's was not drained");
    assert_eq!(count(&acme), 0, "acme's was not drained");
    assert_eq!(
        chain_of(&log, &acme),
        vec![(1, mine.record_id, Some("acme".into()))]
    );
    let defaults: Vec<String> = log
        .range(1, 100)
        .unwrap()
        .into_iter()
        .map(|e| e.record.id.to_string())
        .collect();
    assert_eq!(defaults, vec![own.record_id]);
}

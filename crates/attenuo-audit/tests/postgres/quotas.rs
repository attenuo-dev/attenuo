//! Each tenant's quotas on Postgres (ADR-0039 section 8), against a real server: the counts
//! keep to their tenant by their own `tenant = $1` filter, which row-level security would
//! hide if it were dropped, so they are checked here as the superuser, whom row-level security
//! does not hold; and migration 16 builds the indexes the counts read and gives the markers
//! their tenant without rewriting a table, on a populated schema.

use attenuo_audit::{
    Approval, ApprovalState, ApprovalStoreIn, AuditError, Fence, IssuedLease, LeaseRegistryIn,
    PostgresLeaseStore, QuotaKind, TenantQuota,
};
use attenuo_core::{LeaseId, TenantId};
use serde_json::json;
use time::Duration;

use crate::common::chain;
use crate::{base, drop_schema, fresh, t0, Schema};

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn issued(lease: &str) -> IssuedLease {
    IssuedLease::new(
        LeaseId::new(lease),
        None,
        t0() + Duration::days(1),
        format!("binding-{lease}"),
        "https://idp.example",
        "alice",
    )
    .with_issued_at(t0())
}

/// A pending approval of the hop `hop` of the run `root`, made at `t0`.
fn approval(n: u32, root: &str, hop: &str) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-a000-{n:012}"),
        chain_id: LeaseId::new(root),
        lease: LeaseId::new(hop),
        call_hash: format!("call-{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({}),
        labels: vec![],
        untrusted_args: vec![],
        decision_id: format!("d-{n}"),
        chain: chain("alice", (root, hop)),
        created_at: t0(),
        expires_at: t0() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn over<T: std::fmt::Debug>(got: Result<T, AuditError>, kind: QuotaKind) {
    assert!(
        matches!(got, Err(AuditError::TenantQuotaExceeded { quota, .. }) if quota == kind),
        "{got:?}"
    );
}

/// Rows of tenant `t` written as the superuser: `live` live leases (each the hop of a run of
/// its own, `{t}-run-{n}`), one expired, one revoked, and `pending` pending approvals of the
/// first run.
fn rows_of(store: &PostgresLeaseStore, t: &str, live: u32, pending: u32) {
    let mut sql = String::new();
    for n in 0..live {
        sql.push_str(&format!(
            "INSERT INTO leases (tenant, id, expires_at) \
             VALUES ('{t}', '{t}-run-{n}', '2100-01-01T00:00:00Z');"
        ));
    }
    sql.push_str(&format!(
        "INSERT INTO leases (tenant, id, expires_at) VALUES ('{t}', '{t}-old', '2000-01-01T00:00:00Z');
         INSERT INTO leases (tenant, id, expires_at, revoked_at, revoke_reason) \
         VALUES ('{t}', '{t}-gone', '2100-01-01T00:00:00Z', '2000-01-01T00:00:00Z', 'r');"
    ));
    for n in 0..pending {
        sql.push_str(&format!(
            "INSERT INTO approvals (tenant, id, chain_id, lease, call_hash, server, tool, \
             arguments, labels, decision_id, chain, created_at, expires_at, state) \
             VALUES ('{t}', '{t}-approval-{n}', '{t}-run-0', '{t}-run-0', 'h{n}', 's', 't', \
             '{{}}', '[]', 'd', '[]', '2000-01-01T00:00:00Z', '2100-01-01T00:00:00Z', 'pending');"
        ));
    }
    store.execute_batch(&sql).unwrap();
}

/// The counts of live leases and pending approvals read only the tenant's own rows, by their
/// own filter: as the superuser (no row-level security), tenant `aa` at its caps takes its
/// last place while tenant `bb` holds more than both caps. A count without its `tenant = $1`
/// would see `bb`'s rows and refuse the first write.
#[test]
fn the_counts_keep_to_their_tenant_by_their_own_filter() {
    let Some(base) = base("the_counts_keep_to_their_tenant_by_their_own_filter") else {
        return;
    };
    let schema = Schema::new(base);
    let store = &schema.admin;
    let superuser = store
        .with_raw_tx(|tx| {
            tx.value_i64("SELECT count(*) FROM pg_roles WHERE rolname = current_user AND rolsuper")
        })
        .unwrap();
    assert_eq!(superuser, 1, "the test login is a superuser");
    rows_of(store, "aa", 2, 1);
    rows_of(store, "bb", 6, 5);
    let aa = tenant("aa");
    LeaseRegistryIn::tenant_quotas(store).serve(
        &[(aa.clone(), TenantQuota::new(Some(3), Some(2)))],
        TenantQuota::none(),
    );
    LeaseRegistryIn::register_issued(store, &aa, &issued("aa-new")).unwrap();
    over(
        LeaseRegistryIn::register_issued(store, &aa, &issued("aa-more")),
        QuotaKind::LiveLeases,
    );
    // The hop of the approvals, written as the superuser (the lease quota is spent).
    store
        .execute_batch(
            "INSERT INTO leases (tenant, id, parent, expires_at) \
             VALUES ('aa', 'aa-hop', 'aa-run-1', '2100-01-01T00:00:00Z')",
        )
        .unwrap();
    ApprovalStoreIn::create_approval(store, &aa, &approval(1, "aa-run-1", "aa-hop")).unwrap();
    over(
        ApprovalStoreIn::create_approval(store, &aa, &approval(2, "aa-run-1", "aa-hop")),
        QuotaKind::PendingApprovals,
    );
}

/// Migration 16 on a populated schema at version 15: no table is rewritten (each keeps its
/// file node), every single-use marker there is the default tenant's, the indexes are built,
/// the markers have no row-level security, and the counts read the rows written before.
#[test]
fn migration_16_builds_the_quota_indexes_and_rewrites_nothing() {
    let Some(base) = base("migration_16_builds_the_quota_indexes_and_rewrites_nothing") else {
        return;
    };
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgquota");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 15).unwrap();
    assert_eq!(at.version, 15);
    let s = config.schema.clone();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    admin
        .execute_batch(&format!(
            "SET search_path TO {s};
             INSERT INTO leases (id, expires_at) \
                 SELECT 'l' || g, '2030-01-01T00:00:00Z' FROM generate_series(1, 5000) g;
             INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
                 labels, decision_id, chain, created_at, expires_at, state) \
                 SELECT 'a' || g, 'l1', 'l1', 'h' || g, 's', 't', '{{}}', '[]', 'd', '[]', \
                 '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'denied' \
                 FROM generate_series(1, 5000) g;
             INSERT INTO used_credentials (key, expires_at) \
                 SELECT int8send(g), 2000000000 FROM generate_series(1, 5000) g;
             INSERT INTO leases (tenant, id, expires_at) VALUES \
                 ('team-a', 'ta-1', '2100-01-01T00:00:00Z'), \
                 ('team-a', 'ta-2', '2100-01-01T00:00:00Z');
             RESET search_path;"
        ))
        .unwrap();
    let tables = ["leases", "approvals", "used_credentials"];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!((done.version, done.migrated_from), (16, Some(15)));
    assert_eq!(filenodes(), before, "migration 16 rewrote a table");
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.used_credentials WHERE tenant = 'default'"
        )),
        5000
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_indexes WHERE schemaname = '{s}' AND indexname IN \
             ('leases_tenant_expiry_idx', 'leases_tenant_offset_idx', \
              'approvals_tenant_state_idx', 'used_credentials_tenant_idx')"
        )),
        4
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_class WHERE oid = '{s}.used_credentials'::regclass \
             AND (relrowsecurity OR relforcerowsecurity)"
        )),
        0
    );
    // The leases written before are counted.
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let store = PostgresLeaseStore::open(&config, &fence).unwrap();
    let team = tenant("team-a");
    LeaseRegistryIn::tenant_quotas(&store).serve(
        &[(team.clone(), TenantQuota::new(Some(3), None))],
        TenantQuota::none(),
    );
    LeaseRegistryIn::register_issued(&store, &team, &issued("ta-3")).unwrap();
    over(
        LeaseRegistryIn::register_issued(&store, &team, &issued("ta-4")),
        QuotaKind::LiveLeases,
    );
    drop(store);
    let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    drop_schema(&dropper, &config);
    drop_schema(&admin, &admin_config);
}

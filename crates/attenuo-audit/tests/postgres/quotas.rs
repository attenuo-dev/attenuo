//! Each tenant's quotas on Postgres (ADR-0039 section 8), against a real server: the counts
//! keep to their tenant by their own `tenant = $1` filter, which row-level security would
//! hide if it were dropped, so they are checked here as the superuser, whom row-level security
//! does not hold; and migration 16 builds the indexes the counts read and gives the markers
//! their tenant without rewriting a table, on a populated schema.

use attenuo_audit::{
    Approval, ApprovalState, ApprovalStoreIn, AuditError, Fence, IssuedLease, LeaseRegistryIn,
    PostgresAudit, PostgresLeaseStore, QuotaKind, TenantQuota,
};
use attenuo_core::{LeaseId, TenantId};
use serde_json::json;
use time::Duration;

use crate::common::chain;
use crate::{base, drop_schema, fresh, hold, sqlstate, t0, Schema};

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
        untrusted_args_left_out: 0,
        index_incomplete: false,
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
/// file node), every single-use marker there is the default tenant's, the indexes are built
/// with their columns, collation and conditions, the markers have no row-level security, and
/// the counts read the rows written before, another tenant's among them, with expiries in
/// other offsets and an expired approval still `pending`.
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
    let text = |sql: &str| admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    // Expiries written ten hours behind and ahead of UTC, half an hour after `t0`.
    let offset = |hours: i8| {
        (t0() + Duration::minutes(30))
            .to_offset(time::UtcOffset::from_hms(hours, 0, 0).unwrap())
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let (west, east) = (offset(-10), offset(10));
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
             INSERT INTO leases (tenant, id, parent, expires_at) VALUES \
                 ('team-a', 'ta-1', NULL, '2100-01-01T00:00:00Z'), \
                 ('team-a', 'ta-2', 'ta-1', '{west}'), \
                 ('team-a', 'ta-old', NULL, '2000-01-01T00:00:00Z');
             INSERT INTO leases (tenant, id, expires_at, revoked_at, revoke_reason) VALUES \
                 ('team-a', 'ta-gone', '2100-01-01T00:00:00Z', '2000-01-01T00:00:00Z', 'r');
             INSERT INTO approvals (tenant, id, chain_id, lease, call_hash, server, tool, \
                 arguments, labels, decision_id, chain, created_at, expires_at, state) VALUES \
                 ('team-a', 'ta-a1', 'ta-1', 'ta-2', 'h1', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '2100-01-01T00:00:00Z', 'pending'), \
                 ('team-a', 'ta-a2', 'ta-1', 'ta-2', 'h2', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '{east}', 'pending'), \
                 ('team-a', 'ta-a3', 'ta-1', 'ta-2', 'h3', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '2000-01-02T00:00:00Z', 'pending');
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
    // Up to the latest version: migration 17 rewrites none of these tables either.
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(15))
    );
    assert_eq!(filenodes(), before, "migration 16 rewrote a table");
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.used_credentials WHERE tenant = 'default'"
        )),
        5000
    );
    // Each index with its columns, its collation and its condition, as the counts'
    // statements need them.
    for (index, def) in [
        (
            "leases_tenant_expiry_idx",
            "ON {s}.leases USING btree (tenant, expires_at COLLATE \"C\") \
             WHERE (revoked_at IS NULL)",
        ),
        (
            "leases_tenant_offset_idx",
            "ON {s}.leases USING btree (tenant) \
             WHERE ((\"right\"(expires_at, 1) <> 'Z'::text) AND (revoked_at IS NULL))",
        ),
        (
            "approvals_tenant_pending_idx",
            "ON {s}.approvals USING btree (tenant, expires_at COLLATE \"C\") \
             WHERE (state = 'pending'::text)",
        ),
        (
            "approvals_tenant_pending_offset_idx",
            "ON {s}.approvals USING btree (tenant) \
             WHERE ((state = 'pending'::text) AND (\"right\"(expires_at, 1) <> 'Z'::text))",
        ),
        (
            "used_credentials_tenant_idx",
            "ON {s}.used_credentials USING btree (tenant, expires_at)",
        ),
    ] {
        let got = text(&format!(
            "SELECT indexdef FROM pg_indexes WHERE schemaname = '{s}' AND indexname = '{index}'"
        ));
        assert_eq!(
            got,
            format!("CREATE INDEX {index} {}", def.replace("{s}", &s)),
            "{index}"
        );
    }
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_class WHERE oid = '{s}.used_credentials'::regclass \
             AND (relrowsecurity OR relforcerowsecurity)"
        )),
        0
    );
    // The rows written before are counted: two live leases and two pending approvals of
    // `team-a` (the expired lease, the revoked one and the expired approval hold no place).
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let store = PostgresLeaseStore::open(&config, &fence).unwrap();
    let team = tenant("team-a");
    LeaseRegistryIn::tenant_quotas(&store).serve(
        &[(team.clone(), TenantQuota::new(Some(3), Some(2)))],
        TenantQuota::none(),
    );
    LeaseRegistryIn::register_issued(&store, &team, &issued("ta-3")).unwrap();
    over(
        LeaseRegistryIn::register_issued(&store, &team, &issued("ta-4")),
        QuotaKind::LiveLeases,
    );
    over(
        ApprovalStoreIn::create_approval(&store, &team, &approval(9, "ta-1", "ta-2")),
        QuotaKind::PendingApprovals,
    );
    drop(store);
    let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    drop_schema(&dropper, &config);
    drop_schema(&admin, &admin_config);
}

/// The counts read through the partial indexes of migration 16, which hold only the leases
/// not revoked and the approvals still pending, and from the second of `now` on: a tenant's
/// revoked leases, expired leases and expired approvals (which stay `pending`) are not read.
/// Each plan is taken with sequential scans off, so it names the index the statement can use
/// whatever the planner would pick for tables this small; a statement that lost one of the
/// indexes' conditions could use none and would show a sequential scan.
#[test]
fn the_counts_read_only_the_partial_indexes_of_what_may_count() {
    let Some(base) = base("the_counts_read_only_the_partial_indexes_of_what_may_count") else {
        return;
    };
    let schema = Schema::new(base);
    let store = &schema.admin;
    rows_of(store, "aa", 3, 2);
    store
        .execute_batch("ANALYZE leases; ANALYZE approvals")
        .unwrap();
    let plans = store
        .with_tenant_tx_for_tests(&tenant("aa"), |tx| tx.quota_count_plans("aa", t0()))
        .unwrap();
    let [leases, approvals] = &plans[..] else {
        panic!("{plans:?}")
    };
    let uses = |plan: &[String], index: &str| plan.iter().any(|l| l.contains(index));
    for (plan, indexes) in [
        (
            leases,
            &["leases_tenant_expiry_idx", "leases_tenant_offset_idx"],
        ),
        (
            approvals,
            &[
                "approvals_tenant_pending_idx",
                "approvals_tenant_pending_offset_idx",
            ],
        ),
    ] {
        for index in indexes {
            assert!(uses(plan, index), "{index} not used: {plan:#?}");
        }
        assert!(!plan.iter().any(|l| l.contains("Seq Scan")), "{plan:#?}");
    }
}

/// A write counted against a quota that waits past `lock_timeout` for the quota's lock (held
/// here by another transaction) is refused as busy (`QUOTA_BUSY`, which the server answers
/// `503`), not as a fault of the store, and writes nothing: an issuance and a renewal that
/// would make a lease live again (the lock of the leases), and a new approval (that of the
/// approvals).
#[test]
fn a_write_that_waits_too_long_for_the_quota_lock_is_busy() {
    let Some(base) = base("a_write_that_waits_too_long_for_the_quota_lock_is_busy") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|c| c.lock_timeout = std::time::Duration::from_millis(200));
    rows_of(&schema.admin, "aa", 1, 0);
    schema
        .admin
        .execute_batch(
            "INSERT INTO leases (tenant, id, parent, expires_at) \
             VALUES ('aa', 'aa-hop', 'aa-run-0', '2100-01-01T00:00:00Z')",
        )
        .unwrap();
    let aa = tenant("aa");
    LeaseRegistryIn::tenant_quotas(&store).serve(
        &[(aa.clone(), TenantQuota::new(Some(10), Some(10)))],
        TenantQuota::none(),
    );
    let busy = |what: &str, got: Result<(), AuditError>| {
        assert!(
            matches!(got, Err(AuditError::Overloaded(why)) if why == attenuo_audit::QUOTA_BUSY),
            "{what}: {got:?}"
        );
    };
    let key = |part: &str| {
        PostgresLeaseStore::lock_key(&schema.config.schema, "tenant_quota", &["aa", part])
    };
    let old = LeaseId::new("aa-old");
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &schema.admin,
            format!("SELECT pg_advisory_xact_lock({})", key("leases")),
            false,
        );
        busy(
            "an issuance",
            LeaseRegistryIn::register_issued(&store, &aa, &issued("aa-new")),
        );
        busy(
            "a renewal that makes a lease live again",
            LeaseRegistryIn::renew(&store, &aa, &old, t0() + Duration::days(1), t0()),
        );
        held.finish();
        let held = hold(
            scope,
            &schema.admin,
            format!("SELECT pg_advisory_xact_lock({})", key("approvals")),
            false,
        );
        busy(
            "a new approval",
            ApprovalStoreIn::create_approval(&store, &aa, &approval(1, "aa-run-0", "aa-hop"))
                .map(|_| ()),
        );
        held.finish();
    });
    // Nothing was written: each goes through once the lock is free.
    LeaseRegistryIn::register_issued(&store, &aa, &issued("aa-new")).unwrap();
    LeaseRegistryIn::renew(&store, &aa, &old, t0() + Duration::days(1), t0()).unwrap();
    ApprovalStoreIn::create_approval(&store, &aa, &approval(1, "aa-run-0", "aa-hop")).unwrap();
}

/// With the default timeouts (`lock_timeout` and `statement_timeout` both 5 s), a write that
/// waits for the tenant's quota lock ends at the statement's timeout as often as at the
/// lock's: either way it is `QUOTA_BUSY` (a 503), and writes nothing.
#[test]
fn a_wait_for_the_quota_lock_with_the_default_timeouts_is_busy() {
    let Some(base) = base("a_wait_for_the_quota_lock_with_the_default_timeouts_is_busy") else {
        return;
    };
    let schema = Schema::new(base);
    let defaults = attenuo_audit::PostgresConfig::new("");
    let store = schema.open(|c| {
        c.lock_timeout = defaults.lock_timeout;
        c.statement_timeout = defaults.statement_timeout;
        c.io_timeout = defaults.io_timeout;
    });
    let aa = tenant("aa");
    LeaseRegistryIn::tenant_quotas(&store).serve(
        &[(aa.clone(), TenantQuota::new(Some(10), None))],
        TenantQuota::none(),
    );
    let key =
        PostgresLeaseStore::lock_key(&schema.config.schema, "tenant_quota", &["aa", "leases"]);
    let gate = schema.open(|c| c.idle_in_transaction_timeout = std::time::Duration::from_secs(60));
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &gate,
            format!("SELECT pg_advisory_xact_lock({key})"),
            false,
        );
        let got = LeaseRegistryIn::register_issued(&store, &aa, &issued("aa-new"));
        assert!(
            matches!(&got, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::QUOTA_BUSY),
            "{got:?}"
        );
        held.finish();
    });
    LeaseRegistryIn::register_issued(&store, &aa, &issued("aa-new")).unwrap();
}

/// Each migration step runs under bounds of its own, not the session's: a config whose
/// `statement_timeout` is one millisecond still builds the indexes of migration 16 on a
/// populated schema. A lock another session holds on a table the step changes (a node of the
/// old build still writing) is waited for only the config's `lock_timeout`: the step fails
/// with the lock's error, leaves the schema at version 15, and runs once the lock is free.
#[test]
fn a_migration_step_is_bounded_by_its_own_timeouts_not_the_sessions() {
    let Some(base) = base("a_migration_step_is_bounded_by_its_own_timeouts_not_the_sessions")
    else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base;
    config.schema = fresh("pgstep");
    PostgresLeaseStore::migrate_to_for_tests(&config, 15).unwrap();
    let s = config.schema.clone();
    schema
        .admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, expires_at) \
             SELECT 'l' || g, '2100-01-01T00:00:00Z' FROM generate_series(1, 50000) g; \
             INSERT INTO {s}.approvals (id, chain_id, lease, call_hash, server, tool, \
             arguments, labels, decision_id, chain, created_at, expires_at, state) \
             SELECT 'a' || g, 'l1', 'l1', 'h' || g, 's', 't', '{{}}', '[]', 'd', '[]', \
             '2026-01-01T00:00:00Z', '2100-01-01T00:00:00Z', 'pending' \
             FROM generate_series(1, 50000) g"
        ))
        .unwrap();
    let version = || {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!("SELECT max(version) FROM {s}.schema_migrations"))
            })
            .unwrap()
    };
    let mut quick = config.clone();
    quick.lock_timeout = std::time::Duration::from_millis(200);
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &schema.admin,
            format!("LOCK TABLE {s}.leases IN ROW EXCLUSIVE MODE"),
            true,
        );
        let started = std::time::Instant::now();
        let err = PostgresLeaseStore::migrate(&quick).unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("55P03"), "{err:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        held.finish();
    });
    assert_eq!(version(), 15);
    let mut tight = config.clone();
    tight.statement_timeout = std::time::Duration::from_millis(1);
    let done = PostgresLeaseStore::migrate(&tight).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(15))
    );
    schema
        .admin
        .execute_batch(&format!("DROP SCHEMA {s} CASCADE"))
        .unwrap();
}

/// A write counted against a quota is the first write of its change unit, so that its quota
/// lock comes before every row lock of the unit (after only the epoch fence's share lock): an
/// issuance after another write of the unit, for a tenant with a cap, fails a debug build's
/// check and writes nothing. First in its unit, it goes through, and a write of the default
/// tenant (which has no cap and takes no quota lock) may come later in its unit.
#[test]
fn a_write_counted_against_a_quota_comes_first_in_its_unit() {
    use attenuo_audit::RecordedChangesIn;
    let Some(base) = base("a_write_counted_against_a_quota_comes_first_in_its_unit") else {
        return;
    };
    let schema = Schema::new(base);
    rows_of(&schema.admin, "aa", 1, 0);
    let aa = tenant("aa");
    let quotas = attenuo_audit::TenantQuotas::new();
    quotas.serve(
        &[(aa.clone(), TenantQuota::new(Some(10), Some(10)))],
        TenantQuota::none(),
    );
    let log = PostgresAudit::open(&schema.config, &schema.fence)
        .unwrap()
        .with_tenant_quotas(quotas);
    let run = LeaseId::new("aa-run-0");
    let late = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let unit = log.begin_change(&aa);
        unit.hold_run(&run).unwrap();
        let got = unit.register_issued(&issued("aa-late"));
        unit.commit().map_err(|e| e.error).and(got)
    }));
    let count = |id: &str| {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!("SELECT count(*) FROM leases WHERE id = '{id}'"))
            })
            .unwrap()
    };
    if cfg!(debug_assertions) {
        let message = late.expect_err("a debug build checks the order");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.contains("must be the first write of its unit"),
            "{message}"
        );
        assert_eq!(count("aa-late"), 0, "nothing was written");
    }
    let unit = log.begin_change(&aa);
    unit.register_issued(&issued("aa-first")).unwrap();
    unit.hold_run(&run).unwrap();
    unit.commit().map_err(|e| e.error).unwrap();
    assert_eq!(count("aa-first"), 1);
    let default = TenantId::default_tenant();
    let unit = log.begin_change(&default);
    unit.register_issued(&issued("dt-run")).unwrap();
    unit.register_issued(&issued("dt-second")).unwrap();
    unit.commit().map_err(|e| e.error).unwrap();
    assert_eq!(count("dt-second"), 1);
}

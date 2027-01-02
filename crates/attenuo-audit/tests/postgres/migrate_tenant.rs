//! ADR-0039 fact 2, checked on the Postgres the tests run on: migration 11 adds the `tenant`
//! column with a constant default to every lease-store table without rewriting any of them.
//! A table that is rewritten gets a new file, so `pg_relation_filenode` of each table is read
//! on a populated schema at version 10, again after migrations 11 to the current one, and must
//! not change. The rows there before become the default tenant's. Migration 13 (row-level
//! security) changes the catalogue only: it is checked the same way from version 12, and
//! migration 14 (the tenants' audit chains: new tables only) from version 13. Migration 30 (what
//! a run's span index does not hold) is checked from version 29, with the values it gives.
//!
//! CI runs this on Postgres 17 (the `test-postgres` job's `17-alpine` image); the version the
//! test ran on is printed. Postgres 11 and later keep a constant default in the catalog.

use attenuo_audit::{Fence, PostgresLeaseStore, RunState};

use crate::{base, drop_schema, fresh};

/// Every table that migration 11 gives a `tenant` column, and the two of the sweep state.
const TABLES: &[&str] = &[
    "leases",
    "lease_bindings",
    "lease_subjects",
    "lease_resources",
    "lease_cnf",
    "hop_limits",
    "run_labels",
    "run_spans",
    "run_span_counts",
    "approvals",
    "budget_counters",
    "budget_charges",
    "user_windows",
    "user_window_charges",
    "lease_sessions",
    "lease_prune_state",
    "lease_prune_runs",
];

/// Rows put in each of the large tables before the step.
const ROWS: i64 = 20_000;

#[test]
fn migration_11_rewrites_no_table() {
    let Some(base) = base("migration_11_rewrites_no_table") else {
        return;
    };
    // A schema at the current version, only for a connection of the tests' superuser.
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    // The schema under test, stopped at version 10.
    let mut config = base;
    config.schema = fresh("pgfact");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 10).unwrap();
    assert_eq!(at.version, 10);
    let s = &config.schema;
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let version = int("SELECT current_setting('server_version_num')::bigint");
    eprintln!("migration_11_rewrites_no_table: Postgres {version}");
    assert!(version >= 110_000, "Postgres {version} is older than 11");
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, parent, expires_at) \
                 SELECT 'l' || g, CASE WHEN g > 1 THEN 'l' || (g / 2) END, \
                 '2030-01-01T00:00:00Z' FROM generate_series(1, {ROWS}) g;
             INSERT INTO {s}.lease_sessions (session, server, chain_id, bound_at) \
                 SELECT 's' || g, 'github', 'l1', '2030-01-01T00:00:00Z' \
                 FROM generate_series(1, {ROWS}) g;
             INSERT INTO {s}.run_spans (chain_id, hash, seq) \
                 SELECT 'l1', int8send(g), g FROM generate_series(1, {ROWS}) g;
             INSERT INTO {s}.budget_charges \
                 (decision_id, lease, cap, kind, arg, value, amount, at) \
                 SELECT 'd' || g, 'l1', 0, 'calls', '', '', 1, '2030-01-01T00:00:00Z' \
                 FROM generate_series(1, {ROWS}) g;
             INSERT INTO {s}.lease_prune_runs (top, top_parent, deleting) \
                 VALUES ('l1', NULL, false);"
        ))
        .unwrap();
    let filenodes = || -> Vec<i64> {
        TABLES
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    PostgresLeaseStore::migrate(&config).unwrap();
    let after = filenodes();
    for ((t, b), a) in TABLES.iter().zip(&before).zip(&after) {
        assert_eq!(b, a, "table {t} was rewritten by migration 11");
    }
    // Every row is the default tenant's, and the sweep state is the default tenant's row.
    for t in ["leases", "lease_sessions", "run_spans", "budget_charges"] {
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM {s}.{t} WHERE tenant = 'default'"
            )),
            ROWS,
            "{t}"
        );
    }
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.lease_prune_state WHERE tenant = 'default' \
             AND cursor IS NULL AND sweep IS NULL"
        )),
        1
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.lease_prune_runs WHERE tenant = 'default'"
        )),
        1
    );
    let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    drop_schema(&dropper, &config);
    drop_schema(&admin, &admin_config);
}

/// Migration 13 on a populated schema at version 12: row-level security is on and forced on
/// every tenant table, with both policies; no table is rewritten; every row is kept with its
/// tenant (read by the superuser, whom row-level security does not hold).
#[test]
fn migration_13_turns_row_level_security_on_and_keeps_every_row() {
    let Some(base) = base("migration_13_turns_row_level_security_on_and_keeps_every_row") else {
        return;
    };
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgrls");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 12).unwrap();
    assert_eq!(at.version, 12);
    let s = &config.schema;
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (tenant, id, parent, expires_at) \
                 SELECT CASE WHEN g % 2 = 0 THEN 'default' ELSE 'team-a' END, 'l' || g, NULL, \
                 '2030-01-01T00:00:00Z' FROM generate_series(1, 1000) g;"
        ))
        .unwrap();
    let secured = || {
        int(&format!(
            "SELECT count(*) FROM pg_class c WHERE c.relnamespace = '{s}'::regnamespace \
             AND c.relrowsecurity AND c.relforcerowsecurity"
        ))
    };
    assert_eq!(secured(), 0);
    let filenodes = || -> Vec<i64> {
        TABLES
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, 13).unwrap();
    assert_eq!(done.version, 13);
    assert_eq!(done.migrated_from, Some(12));
    assert_eq!(filenodes(), before, "migration 13 rewrote a table");
    assert_eq!(secured(), i64::try_from(TABLES.len()).unwrap());
    for t in TABLES {
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM pg_policy p WHERE p.polrelid = '{s}.{t}'::regclass"
            )),
            2,
            "{t}"
        );
    }
    for tenant in ["default", "team-a"] {
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM {s}.leases WHERE tenant = '{tenant}'"
            )),
            500
        );
    }
    // A schema at version 13 is dropped through the other schema's handle: this build opens
    // no handle on it.
    drop_schema(&admin, &config);
    drop_schema(&admin, &admin_config);
}

/// Migration 14 on a populated schema at version 13: the tables of the tenants' audit chains
/// are made, empty, with row-level security forced and both policies; no table that was there
/// is rewritten, the default chain's included; every row is kept; the default chain and a
/// tenant's chain both start at once, each from its own genesis.
#[test]
fn migration_14_adds_the_tenant_chains_and_rewrites_nothing() {
    use attenuo_audit::{AuditChainsIn, AuditSink, ChainOptions, PostgresAudit};
    let Some(base) = base("migration_14_adds_the_tenant_chains_and_rewrites_nothing") else {
        return;
    };
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgchains");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 13).unwrap();
    assert_eq!(at.version, 13);
    let s = &config.schema;
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (tenant, id, parent, expires_at) \
                 SELECT CASE WHEN g % 2 = 0 THEN 'default' ELSE 'team-a' END, 'l' || g, NULL, \
                 '2030-01-01T00:00:00Z' FROM generate_series(1, 100) g;"
        ))
        .unwrap();
    let mut tables: Vec<&str> = TABLES.to_vec();
    tables.extend(["audit", "audit_head", "checkpoints", "audit_anchors"]);
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let rows_before = int(&format!("SELECT count(*) FROM {s}.leases"));
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, 14).unwrap();
    assert_eq!(done.version, 14);
    assert_eq!(done.migrated_from, Some(13));
    assert_eq!(filenodes(), before, "migration 14 rewrote a table");
    assert_eq!(
        int(&format!("SELECT count(*) FROM {s}.leases")),
        rows_before
    );
    for t in [
        "chain_meta",
        "tenant_audit_heads",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
    ] {
        assert_eq!(int(&format!("SELECT count(*) FROM {s}.{t}")), 0, "{t}");
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM pg_class c WHERE c.oid = '{s}.{t}'::regclass \
                 AND c.relrowsecurity AND c.relforcerowsecurity"
            )),
            1,
            "{t}"
        );
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM pg_policy p WHERE p.polrelid = '{s}.{t}'::regclass"
            )),
            2,
            "{t}"
        );
    }
    // This build opens schema 15 only.
    PostgresLeaseStore::migrate(&config).unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let log = PostgresAudit::open(&config, &fence).unwrap();
    assert_eq!(log.append(crate::common::record(9)).unwrap().seq, 1);
    assert!(log.verify_chain().unwrap().ok);
    let tenant = attenuo_core::TenantId::parse("team-a").unwrap();
    let e = log
        .chain_append(&tenant, crate::common::record(10), ChainOptions::default())
        .unwrap();
    assert_eq!(e.seq, 1);
    assert!(log.chain_verify(&tenant).unwrap().ok);
    drop(log);
    let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    drop_schema(&dropper, &config);
    drop_schema(&admin, &admin_config);
}

/// Migration 15 on a populated schema at version 14 (plan PR 5, part 5c): the default chain,
/// a tenant's chain and a pending record are there; no table is rewritten (each keeps its file
/// node); the pending record becomes the default tenant's, under row-level security forced
/// with both policies; every row is kept; the prune guards of a tenant's chain are the twins
/// of the default chain's; a delivery row names no chain.
#[test]
fn migration_15_gives_the_pending_records_their_tenant_and_rewrites_nothing() {
    use attenuo_audit::{AuditChainsIn, AuditSink, ChainOptions, PostgresAudit};
    let Some(base) =
        base("migration_15_gives_the_pending_records_their_tenant_and_rewrites_nothing")
    else {
        return;
    };
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgkeep");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 14).unwrap();
    assert_eq!(at.version, 14);
    let s = &config.schema;
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let text = |sql: &str| admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    // A pending record as a build of schema 14 wrote it (the superuser is not held to
    // row-level security, and the table had none).
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.audit_pending (record_id, record_json, slack, created_at) \
             VALUES ('p1', '{{\"id\":\"p1\"}}', false, '2026-10-24T12:00:00Z')"
        ))
        .unwrap();
    let tables = [
        "audit_pending",
        "audit",
        "checkpoints",
        "audit_anchors",
        "audit_head",
        "checkpoint_deliveries",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "tenant_audit_heads",
        "chain_meta",
    ];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, 15).unwrap();
    assert_eq!((done.version, done.migrated_from), (15, Some(14)));
    assert_eq!(filenodes(), before, "migration 15 rewrote a table");
    assert_eq!(
        text(&format!(
            "SELECT tenant || ':' || record_id FROM {s}.audit_pending"
        )),
        "default:p1"
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_class c WHERE c.oid = '{s}.audit_pending'::regclass \
             AND c.relrowsecurity AND c.relforcerowsecurity"
        )),
        1
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_policy p WHERE p.polrelid = '{s}.audit_pending'::regclass"
        )),
        2
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgname IN \
             ('tenant_audit_delete', 'tenant_checkpoints_delete', 'tenant_audit_anchors_insert', \
              'tenant_audit_anchors_update', 'tenant_audit_anchors_no_delete') \
             AND t.tgrelid::regclass::text LIKE '{s}.%'"
        )),
        5
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_proc p WHERE p.proname = 'tenant_audit_not_pruned' \
             AND p.pronamespace = to_regnamespace('{s}')"
        )),
        0
    );
    // The pending row cannot be drained (it holds no record): it is removed as the owner
    // repairs one, with the tenant named, so the store opens on a clean schema.
    admin
        .execute_batch(&format!(
            "SET session_replication_role = replica; DELETE FROM {s}.audit_pending; \
             SET session_replication_role = DEFAULT"
        ))
        .unwrap();
    // The later steps, so that this build opens the schema.
    PostgresLeaseStore::migrate(&config).unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let log = PostgresAudit::open(&config, &fence).unwrap();
    assert_eq!(log.append(crate::common::record(9)).unwrap().seq, 1);
    let tenant = attenuo_core::TenantId::parse("team-a").unwrap();
    assert_eq!(
        log.chain_append(&tenant, crate::common::record(10), ChainOptions::default())
            .unwrap()
            .seq,
        1
    );
    assert!(log.verify_chain().unwrap().ok);
    assert!(log.chain_verify(&tenant).unwrap().ok);
    drop(log);
    let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    drop_schema(&dropper, &config);
    drop_schema(&admin, &admin_config);
}

/// Migration 30 on a schema at version 29 with a run and an approval: nothing is known of what
/// the run's span index holds, so the run is marked, and the approval shows what it did. No
/// table is rewritten, and a run that starts later is not marked.
#[test]
fn migration_30_marks_every_run_there_is_and_rewrites_no_table() {
    let Some(base) = base("migration_30_marks_every_run_there_is_and_rewrites_no_table") else {
        return;
    };
    let schema = crate::Schema::new(base.clone());
    let mut config = base;
    config.schema = fresh("pgleftout");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 29).unwrap();
    assert_eq!(at.version, 29);
    let s = &config.schema;
    let admin = &schema.admin;
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, expires_at) VALUES ('old', '2030-01-01T00:00:00Z'), \
             ('new', '2030-01-01T00:00:00Z');
             INSERT INTO {s}.run_labels (chain_id, source, decision_id, seq, at) \
             SELECT 'old', 'web/' || i, 'd', i, '2026-01-01T00:00:00Z' \
             FROM generate_series(1, 200) AS i;
             INSERT INTO {s}.approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
             labels, decision_id, chain, created_at, expires_at, state) VALUES \
             ('a', 'old', 'old', 'h', 'mail', 'send', '{{}}', '[]', 'd', '{{}}', \
             '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'expired')"
        ))
        .unwrap();
    let text = |q: String| admin.with_raw_tx(|tx| tx.value_text(&q)).unwrap();
    let files = || {
        text(format!(
            "SELECT pg_relation_filenode('{s}.run_labels'::regclass) || ' ' || \
             pg_relation_filenode('{s}.approvals'::regclass)"
        ))
    };
    let before = files();
    PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(files(), before, "no table is rewritten");
    assert_eq!(
        text(format!(
            "SELECT count(*) || ' ' || bool_and(left_out) FROM {s}.run_labels"
        )),
        "200 true"
    );
    assert_eq!(
        text(format!(
            "SELECT index_incomplete || ' ' || args_left_out FROM {s}.approvals"
        )),
        "false 0"
    );
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let store = PostgresLeaseStore::open(&config, &fence).unwrap();
    let new = attenuo_core::LeaseId::new("new");
    let label = attenuo_audit::RunLabel {
        source: "web/fetch".into(),
        decision_id: "d".into(),
        seq: 1,
        at: time::OffsetDateTime::UNIX_EPOCH,
        left_out: false,
    };
    store.add_label(&new, &label).unwrap();
    assert_eq!(store.labels(&new).unwrap(), [label]);
    drop_schema(admin, &config);
}

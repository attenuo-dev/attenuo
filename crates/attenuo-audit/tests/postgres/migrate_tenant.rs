//! ADR-0039 fact 2, checked on the Postgres the tests run on: migration 11 adds the `tenant`
//! column with a constant default to every lease-store table without rewriting any of them.
//! A table that is rewritten gets a new file, so `pg_relation_filenode` of each table is read
//! on a populated schema at version 10, again after migration 11, and must not change. The
//! rows there before become the default tenant's.
//!
//! CI runs this on Postgres 17 (the `test-postgres` job's `17-alpine` image); the version the
//! test ran on is printed. Postgres 11 and later keep a constant default in the catalog.

use attenuo_audit::{Fence, PostgresLeaseStore};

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

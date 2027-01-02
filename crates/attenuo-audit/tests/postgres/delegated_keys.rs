//! The delegated token keys on Postgres (ADR-0041 section 2, the table `delegated_keys`),
//! against a real server: the forms of a row, the guard that keeps it as it was written, what
//! the runtime role may do, the start-up check of both, the fence and the durability of the
//! writes, and the migration. What the store's methods do is in the conformance suite, row
//! security in `row_security.rs`.
//!
//! The tests of the runtime role need `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for
//! the tests). The test login itself is a superuser: the guard holds it too, row-level
//! security and grants do not.

use attenuo_audit::postgres::privileges::Login;
use attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION;
use attenuo_audit::{AuditError, DelegatedKeysIn, PostgresLeaseStore};
use attenuo_core::TenantId;
use time::Duration;

use crate::audit::{issuer, now, refused_with, sql};
use crate::common::delegated::{insert_sql, refused, row, taken, OTHER_VALUES};
use crate::privileges::TestLogin;
use crate::tenant_chain::ready;
use crate::{base, sqlstate, Schema};

/// Run `stmt` as the runtime role with the tenant `tenant` set, in one transaction.
fn runtime(schema: &Schema, tenant: &str, stmt: &str) -> Result<(), AuditError> {
    sql(
        schema,
        &format!("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"),
    )
}

fn count(schema: &Schema) -> i64 {
    schema
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM delegated_keys"))
        .unwrap()
}

/// The schema holds each column to its form, and the times to their order; a refusal is that
/// of a check, of a missing value or of the guard.
#[test]
fn every_check_of_a_row_holds() {
    let Some(config) = base("every_check_of_a_row_holds") else {
        return;
    };
    let schema = Schema::new(config);
    let taken = taken();
    for (i, changes) in taken.iter().enumerate() {
        let kid = format!("'t{i}'");
        let mut changes: Vec<(&str, &str)> =
            changes.iter().map(|(c, v)| (*c, v.as_str())).collect();
        if !changes.iter().any(|(c, _)| *c == "kid") {
            changes.push(("kid", &kid));
        }
        let stmt = insert_sql(&changes);
        sql(&schema, &stmt).unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    for (column, value) in refused() {
        let stmt = insert_sql(&[(column, &value)]);
        let err = sql(&schema, &stmt).expect_err(&stmt);
        let code = sqlstate(&err).unwrap_or_default();
        assert!(
            ["23514", "23502", "P0001"].contains(&code.as_str()),
            "{stmt}: {err}"
        );
    }
    assert_eq!(count(&schema), taken.len() as i64);
}

/// The guard keeps a row as written, for the superuser too: no column but `withdrawn_at`
/// changes, that one once and never back, and no row is deleted, truncated or written twice.
#[test]
fn a_row_is_kept_but_for_its_withdrawal() {
    let Some(config) = base("a_row_is_kept_but_for_its_withdrawal") else {
        return;
    };
    let schema = Schema::new(config);
    sql(&schema, &insert_sql(&[])).unwrap();
    for (column, value) in OTHER_VALUES {
        for with in ["", "withdrawn_at = '2026-12-11T00:00:00Z', "] {
            refused_with(
                sql(
                    &schema,
                    &format!("UPDATE delegated_keys SET {with}{column} = {value}"),
                ),
                "P0001",
                "only withdrawn_at of a delegated key changes",
            );
        }
    }
    let (delete, truncate) = ("DELETE FROM delegated_keys", "TRUNCATE delegated_keys");
    refused_with(sql(&schema, delete), "P0001", "never deleted");
    refused_with(sql(&schema, truncate), "P0001", "TRUNCATE");
    refused_with(
        sql(&schema, &insert_sql(&[("node", "'node-b'")])),
        "23505",
        "delegated_keys_pkey",
    );

    let set = |value: &str| {
        sql(
            &schema,
            &format!("UPDATE delegated_keys SET withdrawn_at = {value}"),
        )
    };
    refused_with(set("'2026-02-30T00:00:00Z'"), "P0001", "is not a time");
    set("NULL").unwrap();
    set("'2026-12-11T00:00:00Z'").unwrap();
    set("'2026-12-11T00:00:00Z'").unwrap();
    for value in ["NULL", "'2026-12-12T00:00:00Z'"] {
        refused_with(set(value), "P0001", "withdrawn_at never changes");
    }
    refused_with(sql(&schema, delete), "P0001", "never deleted");
    let row = schema
        .admin
        .with_raw_tx(|tx| tx.value_text("SELECT node || ' ' || withdrawn_at FROM delegated_keys"))
        .unwrap();
    assert_eq!(row, "node-a 2026-12-11T00:00:00Z");
}

/// The runtime role inserts a row of its tenant and withdraws it, and has no grant for anything
/// else; the prune role has none at all.
#[test]
fn the_runtime_role_inserts_and_withdraws_only() {
    let Some(schema) = ready("the_runtime_role_inserts_and_withdraws_only") else {
        return;
    };
    runtime(&schema, "acme", &insert_sql(&[])).unwrap();
    let withdraw = "UPDATE delegated_keys SET withdrawn_at = '2026-12-11T00:00:00Z'";
    runtime(&schema, "acme", withdraw).unwrap();
    for (column, value) in OTHER_VALUES {
        refused_with(
            runtime(
                &schema,
                "acme",
                &format!("UPDATE delegated_keys SET {column} = {value}"),
            ),
            "42501",
            "permission denied",
        );
    }
    for stmt in ["DELETE FROM delegated_keys", "TRUNCATE delegated_keys"] {
        refused_with(runtime(&schema, "acme", stmt), "42501", "permission denied");
    }
    refused_with(
        runtime(&schema, "zeta", &insert_sql(&[("kid", "'k2'")])),
        "42501",
        "row-level security",
    );
    for stmt in ["SELECT 1 FROM delegated_keys", &insert_sql(&[]), withdraw] {
        refused_with(
            sql(
                &schema,
                &format!("SET LOCAL ROLE attenuo_prune; SET LOCAL attenuo.tenant = 'acme'; {stmt}"),
            ),
            "42501",
            "permission denied",
        );
    }
    assert_eq!(count(&schema), 1);
}

/// A store opened with a login of the runtime role does all the trait asks for with the grants
/// of the migration, and the start-up check names each privilege it holds beyond them.
#[test]
fn a_runtime_login_has_what_the_store_needs_and_no_more() {
    let Some(schema) = ready("a_runtime_login_has_what_the_store_needs_and_no_more") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = PostgresLeaseStore::open(&login.config, &schema.fence).expect("open the store");
    let issuer = issuer();
    for name in ["default", "acme"] {
        let tenant = if name == "default" {
            TenantId::default_tenant()
        } else {
            TenantId::parse(name).unwrap()
        };
        let r = row(&issuer, &tenant, now());
        assert!(store.insert_delegated_key(&tenant, &r).unwrap(), "{name}");
        assert_eq!(
            store.delegated_keys_in_force(&tenant, now()).unwrap(),
            std::slice::from_ref(&r),
            "{name}"
        );
        assert_eq!(
            store.withdraw_delegated_keys(&tenant, now()).unwrap(),
            std::slice::from_ref(&r.kid),
            "{name}"
        );
        let back = store.delegated_key(&tenant, &r.kid).unwrap().unwrap();
        assert_eq!(back.withdrawn_at, Some(now()), "{name}");
    }
    for (grant, held) in [
        ("DELETE", "DELETE delegated_keys"),
        (
            "UPDATE (verify_until)",
            "UPDATE delegated_keys(verify_until)",
        ),
    ] {
        login.sql(&format!("GRANT {grant} ON {{s}}.delegated_keys TO {{r}}"));
        let err = login.check(Login::Runtime).unwrap_err();
        assert!(err.contains(held), "{grant}: {err}");
        login.sql(&format!(
            "REVOKE {grant} ON {{s}}.delegated_keys FROM {{r}}"
        ));
    }
    login.check(Login::Runtime).expect("nothing more is held");
}

/// Both writes are fenced: a node that no longer leads writes no row and withdraws none, and
/// still reads.
#[test]
fn a_node_that_was_replaced_writes_nothing() {
    let Some(config) = base("a_node_that_was_replaced_writes_nothing") else {
        return;
    };
    let schema = Schema::new(config);
    let tenant = TenantId::default_tenant();
    let issuer = issuer();
    let old = &schema.admin;
    let r = row(&issuer, &tenant, now());
    assert!(old.insert_delegated_key(&tenant, &r).unwrap());
    // The lease runs out, and another node takes it.
    sql(
        &schema,
        "UPDATE cluster_lease SET lease_until = '-infinity' WHERE id = 1",
    )
    .unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&schema.config).unwrap();
    let new = PostgresLeaseStore::open(&schema.config, &fence).unwrap();
    assert!(matches!(
        old.insert_delegated_key(&tenant, &row(&issuer, &tenant, now())),
        Err(AuditError::LeaderFenced { .. })
    ));
    assert!(matches!(
        old.withdraw_delegated_keys(&tenant, now()),
        Err(AuditError::LeaderFenced { .. })
    ));
    for store in [old, &new] {
        assert_eq!(
            store.delegated_keys_in_force(&tenant, now()).unwrap(),
            std::slice::from_ref(&r)
        );
    }
    assert_eq!(
        new.withdraw_delegated_keys(&tenant, now()).unwrap(),
        [r.kid]
    );
}

/// Both writes commit with `synchronous_commit = on`, whatever the login's default says; a
/// withdrawal that fails at one row withdraws none.
#[test]
fn the_writes_are_durable_and_whole() {
    let Some(schema) = ready("the_writes_are_durable_and_whole") else {
        return;
    };
    let login = TestLogin::new(
        &schema,
        "SUPERUSER",
        &["ALTER ROLE {r} SET synchronous_commit = local"],
    );
    // Opened before the triggers of this test, which a store that opens would refuse.
    let store = &PostgresLeaseStore::open(&login.config, &schema.fence).unwrap();
    schema
        .admin
        .execute_batch(
            "CREATE TABLE seen (what TEXT, sync TEXT);
             CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 INSERT INTO seen VALUES (TG_OP, current_setting('synchronous_commit'));
                 RETURN NULL;
             END $$;
             CREATE TRIGGER note AFTER INSERT OR UPDATE ON delegated_keys
                 FOR EACH ROW EXECUTE FUNCTION note();",
        )
        .unwrap();
    let default = store
        .with_raw_tx(|tx| {
            tx.value_text("SELECT reset_val FROM pg_settings WHERE name = 'synchronous_commit'")
        })
        .unwrap();
    assert_eq!(default, "local", "the login's default");
    let tenant = TenantId::default_tenant();
    let issuer = issuer();
    let r = row(&issuer, &tenant, now());
    assert!(store.insert_delegated_key(&tenant, &r).unwrap());
    assert_eq!(
        store.withdraw_delegated_keys(&tenant, now()).unwrap(),
        [r.kid]
    );
    let seen = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT string_agg(what || ' ' || sync, ', ' ORDER BY what) FROM seen")
        })
        .unwrap();
    assert_eq!(seen, "INSERT on, UPDATE on");

    for _ in 0..3 {
        let r = row(&issuer, &tenant, now() + Duration::hours(1));
        assert!(store.insert_delegated_key(&tenant, &r).unwrap());
    }
    schema
        .admin
        .execute_batch(
            "CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 IF (SELECT count(*) FROM seen WHERE what = 'UPDATE') >= 3 THEN
                     RAISE EXCEPTION 'no more';
                 END IF;
                 RETURN NULL;
             END $$;
             CREATE TRIGGER z_fails AFTER UPDATE ON delegated_keys
                 FOR EACH ROW EXECUTE FUNCTION fails();",
        )
        .unwrap();
    let err = store.withdraw_delegated_keys(&tenant, now()).unwrap_err();
    assert!(err.to_string().contains("no more"), "{err}");
    assert_eq!(
        store.delegated_keys_in_force(&tenant, now()).unwrap().len(),
        3
    );
}

/// The migration on a schema of version 22 that holds rows: one new table, empty, with its
/// index, and no table of that version rewritten, by it or by the steps after it; a build of the
/// version before does not run on it.
#[test]
fn the_migration_adds_one_table_and_rewrites_none() {
    let Some(base) = base("the_migration_adds_one_table_and_rewrites_none") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base.clone();
    config.schema = crate::fresh("pgdelegated");
    let before = 22;
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, before).unwrap();
    assert_eq!(at.version, before);
    let s = &config.schema;
    let admin = &schema.admin;
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, expires_at) VALUES ('l', '2030-01-01T00:00:00Z');
             INSERT INTO {s}.console_accounts (id, issuer, external_id, user_name, \
             user_name_key, state, created_at, updated_at) VALUES \
             ('a', 'i', 'e', 'n', 'n', 'inactive', 1, 1)"
        ))
        .unwrap();
    // Each table with the name of its file, which a rewrite changes. Without the tables that
    // this step and the later ones add or drop.
    let files = || {
        admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!(
                    "SELECT string_agg(c.relname || '=' || pg_relation_filenode(c.oid), ' ' \
                     ORDER BY c.relname) FROM pg_class c WHERE c.relkind = 'r' \
                     AND c.relnamespace = '{s}'::regnamespace \
                     AND c.relname NOT IN ('delegated_keys', 'cluster_in_force_entries', \
                     'encryption_replaced', 'console_used_sign_ins', 'console_logins', \
                     'key_history', 'user_connections')"
                ))
            })
            .unwrap()
    };
    let old_files = files();
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (POSTGRES_SCHEMA_VERSION, Some(before))
    );
    assert_eq!(files(), old_files);
    let text = |q: &str| admin.with_raw_tx(|tx| tx.value_text(q)).unwrap();
    assert_eq!(
        text(&format!(
            "SELECT (SELECT count(*) FROM {s}.delegated_keys) || ' ' || \
             (SELECT count(*) FROM {s}.leases) || ' ' || \
             (SELECT string_agg(id || ' ' || state, ', ') FROM {s}.console_accounts)"
        )),
        "0 1 a inactive"
    );
    let index = text(&format!(
        "SELECT pg_get_indexdef('{s}.delegated_keys_in_force_idx'::regclass)"
    ));
    assert!(index.ends_with("(tenant, verify_until)"), "{index}");
    assert_eq!(
        text(&format!(
            "SELECT compatible_from::text FROM {s}.schema_migrations \
             WHERE version = 23"
        )),
        "23",
        "a build of the version before is refused"
    );
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    PostgresLeaseStore::open(&config, &fence).expect("the store opens after the migration");
    crate::drop_schema(admin, &config);
}

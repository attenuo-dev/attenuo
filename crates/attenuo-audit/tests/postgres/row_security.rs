//! Row-level security on the tenant tables (ADR-0039 section 7, R2; plan PR 4; schema 13),
//! against a real server.
//!
//! These tests show that the policies hold even where a statement's own `tenant = $n`
//! filter is wrong or missing: raw SQL run as the runtime role with tenant A set reads only
//! A's rows, cannot change or delete B's, cannot write a row for B, and cannot move one of
//! A's rows to B; with no tenant set (or an empty one) it reads and writes nothing, not even
//! the default tenant's rows; in platform scope it reads every row and writes none. Every
//! tenant table is checked, one by one. They also show that the store sets the tenant itself,
//! from the handle, in its own transactions, that a pooled connection keeps no tenant after
//! its transaction, and that a schema whose row-level security was weakened is refused at
//! open, table by table, and that the audit prune still counts the live runs of every tenant.
//!
//! The tests run as the group roles of `roles.sql`, so they need
//! `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for the tests), as the privilege tests
//! do. The test login itself is a superuser, which row-level security does not hold.

use attenuo_audit::{
    AuditError, AuditLog, AuditRetention, AuditSink, LeaseRegistryIn, PlanBound, PostgresAudit,
    PostgresConfig, PostgresLeaseStore, PruneGuard,
};
use attenuo_core::{LeaseId, TenantId};

use crate::audit::{issuer, limits, prune_record, roles_ready};
use crate::common::record;
use crate::{base, sqlstate, t0, Schema};

/// Every table with a `tenant` column, with an insert of one row for tenant `{t}` under the
/// key `{k}` (the rows each table needs, nothing more).
const TABLES: &[(&str, &str)] = &[
    (
        "leases",
        "INSERT INTO leases (tenant, id, expires_at) VALUES ('{t}', '{k}', '2030-01-01T00:00:00Z')",
    ),
    (
        "lease_bindings",
        "INSERT INTO lease_bindings (tenant, id, binding) VALUES ('{t}', '{k}', 'b')",
    ),
    (
        "lease_subjects",
        "INSERT INTO lease_subjects (tenant, id, subject) VALUES ('{t}', '{k}', 's')",
    ),
    (
        "lease_resources",
        "INSERT INTO lease_resources (tenant, id, resources) VALUES ('{t}', '{k}', '[]')",
    ),
    (
        "lease_cnf",
        "INSERT INTO lease_cnf (tenant, id) VALUES ('{t}', '{k}')",
    ),
    (
        "hop_limits",
        "INSERT INTO hop_limits (tenant, lease, limits) VALUES ('{t}', '{k}', '[]')",
    ),
    (
        "run_labels",
        "INSERT INTO run_labels (tenant, chain_id, source, decision_id, seq, at) \
         VALUES ('{t}', '{k}', 'src', 'd', 1, '2030-01-01T00:00:00Z')",
    ),
    (
        "run_spans",
        "INSERT INTO run_spans (tenant, chain_id, hash, seq) \
         VALUES ('{t}', '{k}', decode('00', 'hex'), 1)",
    ),
    (
        "run_span_counts",
        "INSERT INTO run_span_counts (tenant, chain_id, spans) VALUES ('{t}', '{k}', 1)",
    ),
    (
        "approvals",
        "INSERT INTO approvals (tenant, id, chain_id, lease, call_hash, server, tool, \
         arguments, labels, decision_id, chain, created_at, expires_at, state) \
         VALUES ('{t}', '{k}', 'c', 'l', 'h', 's', 't', '{{}}', '[]', 'd', '[]', \
         '2030-01-01T00:00:00Z', '2030-01-01T00:00:00Z', 'pending')",
    ),
    (
        "budget_counters",
        "INSERT INTO budget_counters (tenant, lease, cap, kind, arg, value, used) \
         VALUES ('{t}', '{k}', 0, 'calls', '', '', 1)",
    ),
    (
        "budget_charges",
        "INSERT INTO budget_charges (tenant, decision_id, lease, cap, kind, arg, value, amount, \
         at) VALUES ('{t}', '{k}', '{k}', 0, 'calls', '', '', 1, '2030-01-01T00:00:00Z')",
    ),
    (
        "user_windows",
        "INSERT INTO user_windows (tenant, \"user\", window_kind, window_start, tool, measure, \
         used) VALUES ('{t}', '{k}', 'day', 0, 't', 'calls', 1)",
    ),
    (
        "user_window_charges",
        "INSERT INTO user_window_charges (tenant, decision_id, \"user\", window_kind, \
         window_start, tool, measure, amount, at) \
         VALUES ('{t}', '{k}', '{k}', 'day', 0, 't', 'calls', 1, '2030-01-01T00:00:00Z')",
    ),
    (
        "lease_sessions",
        "INSERT INTO lease_sessions (tenant, session, server, chain_id, bound_at) \
         VALUES ('{t}', '{k}', 'srv', 'c', '2030-01-01T00:00:00Z')",
    ),
    (
        "lease_prune_state",
        "INSERT INTO lease_prune_state (tenant) VALUES ('{t}') ON CONFLICT (tenant) DO NOTHING",
    ),
    (
        "lease_prune_runs",
        "INSERT INTO lease_prune_runs (tenant, top, deleting) VALUES ('{t}', '{k}', false)",
    ),
    (
        "notice_outbox",
        "INSERT INTO notice_outbox (tenant, event_id, kind, approval_id, body, created_at) \
         VALUES ('{t}', '{k}', 'approval.requested', 'a', decode('00', 'hex'), 0)",
    ),
    (
        "tenant_export_cursors",
        "INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, created_at, \
         blind_key) VALUES ('{t}', '{k}', 0, '2030-01-01T00:00:00Z', \
         decode(repeat('00', 32), 'hex'))",
    ),
    (
        "encryption_keys",
        "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
         kek_version, wrapped, commitment, state, created_at) VALUES ('{t}', '{k}', 'dek', \
         'local', 'r', 1, decode('00', 'hex'), repeat('0', 64), 'active', \
         '2030-01-01T00:00:00Z')",
    ),
    (
        "encryption_state",
        "INSERT INTO encryption_state (tenant) VALUES ('{t}') ON CONFLICT (tenant) DO NOTHING",
    ),
    (
        "encryption_forget",
        "INSERT INTO encryption_forget (tenant, generation) VALUES ('{t}', 1) \
         ON CONFLICT (tenant) DO NOTHING",
    ),
    (
        "delegated_keys",
        "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, not_after, \
         verify_until, certificate, created_at) VALUES ('{t}', '{k}', 'n', 'a', 0, 1, 1, \
         '{{}}', '2030-01-01T00:00:00Z')",
    ),
    (
        "key_history",
        "INSERT INTO key_history (tenant, n, event, kid, public_key, source, at, first_known) \
         VALUES ('{t}', (SELECT coalesce(max(h.n), 0) + 1 FROM key_history h WHERE h.tenant = '{t}'), \
         'audit', 'ciq9EumaU2fzda65ZyqOBw', decode(repeat('00', 32), 'hex'), 'file', 0, false)",
    ),
    (
        "user_connections",
        "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, credential, \
         state, version, created_at, updated_at) VALUES ('{t}', md5('{k}'), 'p', \
         't1:' || md5('{k}'), '{\"ct\":\"', '{\"ct\":\"', 'connected', 1, \
         '2030-01-01T00:00:00Z', '2030-01-01T00:00:00Z')",
    ),
];

/// The tables the runtime role may not delete from (no grant): a delete there is refused
/// whatever the tenant, so the checks of a delete do not fit them.
const NO_DELETE: &[&str] = &[
    "tenant_export_cursors",
    "encryption_keys",
    "encryption_state",
    "encryption_forget",
    "delegated_keys",
    "key_history",
];

/// The tables whose rows are only ever added: the runtime role has no grant to change any
/// column, and a guard refuses it too. With both out of the way for a while, the checks of a
/// change hold their policies to the tenant as they do for the rest.
const ONLY_ADDED: &[&str] = &["key_history"];

/// The tables keyed by the tenant alone: a tenant's second row is its first one.
const ONE_ROW_A_TENANT: &[&str] = &["lease_prune_state", "encryption_state", "encryption_forget"];

/// The tables whose `tenant` the runtime role has no grant to change (those since schema 21): a
/// move to another tenant is refused for that, before any policy or trigger is asked.
const TENANT_KEPT_BY_GRANT: &[&str] = &[
    "encryption_keys",
    "encryption_state",
    "encryption_forget",
    "delegated_keys",
    "key_history",
    "user_connections",
];

/// The tables whose guard trigger refuses a row moved to another tenant before the policy is
/// checked (a `BEFORE` trigger runs first): the move is refused, by the trigger.
const TENANT_KEPT_BY_TRIGGER: &[&str] = &["tenant_export_cursors"];

/// The tables of the tenants' audit chains (schema 14). Their triggers keep them append-only
/// and each row on its own tenant's chain, so the raw-SQL checks of [`TABLES`] do not fit
/// them; `tenant_chain.rs` checks row-level security on them
/// (`the_chain_tables_keep_to_their_tenant`).
const CHAIN_TABLES: &[&str] = &[
    "chain_meta",
    "tenant_audit_heads",
    "tenant_audit",
    "tenant_checkpoints",
    "tenant_audit_anchors",
];

/// The tables with a `tenant` column whose rows are the platform's, not a tenant's (schema
/// 18): one policy, `platform_rows`, lets only the platform scope read or write them.
const PLATFORM_TABLES: &[&str] = &["tenant_names"];

/// The insert of `table`'s row for tenant `t` under key `k`.
fn insert(table: &str, t: &str, k: &str) -> String {
    let (_, sql) = TABLES.iter().find(|(n, _)| *n == table).expect("listed");
    sql.replace("{t}", t)
        .replace("{k}", k)
        .replace("{{}}", "{}")
}

/// The role of the tests that act as a schema's owner under row-level security: a member of
/// the test login (the owner of every schema the tests make), not a superuser, without
/// `BYPASSRLS`. Made when missing, by `admin` (a superuser's handle); needs a cluster made for
/// the tests.
pub(crate) fn owner_member_role(admin: &PostgresLeaseStore) -> &'static str {
    const ROLE: &str = "attenuo_rls_owner";
    admin
        .execute_batch(&format!(
            "DO $$ BEGIN \
             IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN \
             CREATE ROLE {ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE; \
             END IF; \
             IF NOT pg_has_role('{ROLE}', current_user, 'MEMBER') THEN \
             EXECUTE format('GRANT %I TO {ROLE}', current_user); END IF; END $$"
        ))
        .unwrap_or_else(|e| panic!("the role {ROLE}: {e}"));
    ROLE
}

/// A fresh schema, migrated while the roles of `roles.sql` exist (so the runtime role has
/// its grants), or `None` after saying why `test` is skipped.
fn ready(test: &str) -> Option<Schema> {
    let config = base(test)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "{test}: skipped, it runs as the roles of roles.sql; set \
             ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
        );
        return None;
    }
    if !roles_ready(test, &config) {
        return None;
    }
    Some(Schema::new(config))
}

/// What a raw transaction is set up with before its statement: the role is always
/// `attenuo_runtime`.
#[derive(Clone, Copy, Debug)]
enum As {
    /// `attenuo.tenant` set to this.
    Tenant(&'static str),
    /// `attenuo.tenant` reset to the session's value in the transaction (`SET LOCAL ... TO
    /// DEFAULT`): what a transaction that never set it reads.
    Reset,
    /// `attenuo.tenant` set to the empty string.
    Empty,
    /// `attenuo.scope` set to `platform`, no tenant.
    Platform,
    /// Both: `attenuo.scope` is `platform` and `attenuo.tenant` is this.
    PlatformAnd(&'static str),
}

impl As {
    fn setup(self) -> String {
        let role = "SET LOCAL ROLE attenuo_runtime;";
        match self {
            Self::Tenant(t) => format!("{role} SET LOCAL attenuo.tenant = '{t}';"),
            Self::Reset => format!("{role} SET LOCAL attenuo.tenant TO DEFAULT;"),
            Self::Empty => format!("{role} SET LOCAL attenuo.tenant = '';"),
            Self::Platform => format!("{role} SET LOCAL attenuo.scope = 'platform';"),
            Self::PlatformAnd(t) => format!(
                "{role} SET LOCAL attenuo.scope = 'platform'; SET LOCAL attenuo.tenant = '{t}';"
            ),
        }
    }
}

/// The count `sql` (a `SELECT count(*) ...`) answers, run as [`As`] says, on a pooled
/// connection on which no transaction-local setting outlived its transaction.
fn count(store: &PostgresLeaseStore, who: As, sql: &str) -> i64 {
    store
        .with_raw_tx(|tx| {
            tx.batch(&who.setup())?;
            tx.value_i64(sql)
        })
        .unwrap_or_else(|e| panic!("{who:?} {sql}: {e}"))
}

/// How many rows the statement `stmt` changed, run as [`As`] says; undone (a savepoint) so
/// that the next check starts from the same rows.
fn changed(store: &PostgresLeaseStore, who: As, stmt: &str) -> Result<i64, AuditError> {
    store.with_raw_tx(|tx| {
        tx.batch(&who.setup())?;
        tx.batch("SAVEPOINT rls_check")?;
        tx.batch(&format!(
            "DO $rls$ DECLARE n bigint; BEGIN {stmt}; GET DIAGNOSTICS n = ROW_COUNT; \
             PERFORM set_config('attenuo.test_rows', n::text, true); END $rls$"
        ))?;
        let n = tx.value_i64("current_setting('attenuo.test_rows')::bigint")?;
        tx.batch("ROLLBACK TO SAVEPOINT rls_check")?;
        Ok(n)
    })
}

/// The statement is refused by a row-level security policy (`42501`, "violates row-level
/// security policy").
fn refused_by_policy(r: Result<i64, AuditError>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{what}: {e}");
    assert!(e.to_string().contains("row-level security"), "{what}: {e}");
}

/// The count of every row of `table`, read by the superuser (row-level security does not
/// hold it).
fn all_rows(schema: &Schema, table: &str) -> i64 {
    schema
        .admin
        .with_raw_tx(|tx| tx.value_i64(&format!("SELECT count(*) FROM {table}")))
        .unwrap()
}

/// The statement every table takes to change its rows: `run_spans` has no `UPDATE` grant (a
/// trigger refuses it too), so a delete stands in for it there; the tables of the customer-held
/// keys, of the delegated ones and of the connections of users have an `UPDATE` grant on some
/// columns only, so one of those is written there.
fn update_all(table: &str, filter: &str) -> String {
    let column = match table {
        "run_spans" => return format!("DELETE FROM {table} WHERE {filter}"),
        "encryption_keys" => "state",
        "encryption_state" => "values_sealed_at",
        "delegated_keys" => "withdrawn_at",
        // See `ONLY_ADDED`.
        "key_history" => "source",
        // A forget marker moves up by exactly one.
        "encryption_forget" => {
            return format!("UPDATE {table} SET generation = generation + 1 WHERE {filter}")
        }
        // Each change counts the version up by one.
        "user_connections" => {
            return format!("UPDATE {table} SET version = version + 1 WHERE {filter}")
        }
        _ => "tenant",
    };
    format!("UPDATE {table} SET {column} = {column} WHERE {filter}")
}

/// The tests' lists are every tenant table of the schema: each table the store keeps with a
/// `tenant` column, no more, no fewer.
#[test]
fn every_tenant_table_is_checked() {
    let Some(schema) = ready("every_tenant_table_is_checked") else {
        return;
    };
    let found = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text(
                "SELECT string_agg(c.relname::text, ',' ORDER BY c.relname) \
                 FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid \
                 WHERE c.relnamespace = to_regnamespace(current_schema()) AND c.relkind = 'r' \
                 AND a.attname = 'tenant' AND NOT a.attisdropped",
            )
        })
        .unwrap();
    let mut want: Vec<&str> = TABLES.iter().map(|(t, _)| *t).collect();
    want.extend(CHAIN_TABLES);
    // Schema 15: the pending records, which go to their own tenant's chain.
    want.push("audit_pending");
    // Schema 16: the tenant that recorded each single-use marker, a label for its count and
    // no filter: the markers are one set for the whole store, so the table has no
    // row-level security (`the_replay_markers_are_one_set_for_every_tenant`).
    want.push("used_credentials");
    // Schema 18: the names tenants were served under, a platform table keyed by the tenant
    // name, which only the platform scope reads or writes
    // (`the_tenant_names_are_the_platforms_alone`).
    want.extend(PLATFORM_TABLES);
    // Schema 21: the customer-held keys, each tenant's sealing time and forget marker, in
    // [`TABLES`] with the rest; so are the delegated keys and the key history.
    // The bytes a rewrap replaced: the runtime role has no grant on the table at all
    // (`what_was_replaced_is_out_of_reach_of_the_servers_logins` and
    // `what_was_replaced_keeps_to_its_tenant` in `replaced_keys.rs`).
    want.push("encryption_replaced");
    want.sort_unstable();
    assert_eq!(found, want.join(","));
}

/// The single-use markers are one set for every tenant (ADR-0039 section 7): the table has
/// no row-level security, so a tenant's transaction meets the live marker another tenant's
/// request recorded under the same key, and the runtime role reads every marker whatever
/// tenant it set. Each marker keeps the tenant that recorded it.
#[test]
fn the_replay_markers_are_one_set_for_every_tenant() {
    use attenuo_audit::{ReplayOutcome, ReplayStore};
    let Some(schema) = ready("the_replay_markers_are_one_set_for_every_tenant") else {
        return;
    };
    let store = &schema.admin;
    let security = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_i64(
                "SELECT count(*) FROM pg_class WHERE oid = 'used_credentials'::regclass \
                 AND (relrowsecurity OR relforcerowsecurity)",
            )
        })
        .unwrap();
    assert_eq!(security, 0, "no row-level security on the markers");
    let (aa, bb) = (
        TenantId::parse("aa").unwrap(),
        TenantId::parse("bb").unwrap(),
    );
    assert_eq!(
        store
            .use_all_once_for(&aa, &[("shared-key", 2_000_000_000)], 1_800_000_000, 100)
            .unwrap(),
        ReplayOutcome::Recorded
    );
    assert_eq!(
        store
            .use_all_once_for(&bb, &[("shared-key", 2_000_000_000)], 1_800_000_000, 100)
            .unwrap(),
        ReplayOutcome::Replayed,
        "used once anywhere"
    );
    for who in [As::Tenant("bb"), As::Platform, As::Reset] {
        assert_eq!(
            count(store, who, "SELECT count(*) FROM used_credentials"),
            1,
            "{who:?}"
        );
    }
    let tenant = schema
        .admin
        .with_raw_tx(|tx| tx.value_text("SELECT tenant FROM used_credentials"))
        .unwrap();
    assert_eq!(tenant, "aa");
}

/// The heart of R2, on every tenant table: raw SQL as the runtime role, whose `WHERE` names
/// no tenant or the wrong one, reads and writes only the rows of the tenant its transaction
/// set; nothing at all when it set none or an empty one, not even the default tenant's; and
/// reads every row and writes none in platform scope.
#[test]
fn raw_sql_as_the_runtime_role_stays_in_its_tenant() {
    let Some(schema) = ready("raw_sql_as_the_runtime_role_stays_in_its_tenant") else {
        return;
    };
    let store = &schema.admin;
    // ADR-0039 fact 4: a setting never set reads as NULL with `missing_ok`, not an error; a
    // policy compares a tenant with NULL and keeps nothing.
    assert_eq!(
        count(
            store,
            As::Reset,
            "SELECT count(*) WHERE current_setting('attenuo.never_set_here', true) IS NULL"
        ),
        1
    );
    for (table, _) in TABLES {
        for (t, k) in [("aa", "ka"), ("bb", "kb"), ("default", "kd")] {
            store.execute_batch(&insert(table, t, k)).unwrap();
        }
        let total = all_rows(&schema, table);
        let of = |t: &str| {
            schema
                .admin
                .with_raw_tx(|tx| {
                    tx.value_i64(&format!(
                        "SELECT count(*) FROM {table} WHERE tenant = '{t}'"
                    ))
                })
                .unwrap()
        };
        assert_eq!(of("aa"), 1, "{table}");
        assert_eq!(of("bb"), 1, "{table}");

        // Tenant A: no filter at all reads A's rows only; a filter on B reads nothing.
        let a = As::Tenant("aa");
        assert_eq!(
            count(store, a, &format!("SELECT count(*) FROM {table}")),
            1,
            "{table}"
        );
        assert_eq!(
            count(
                store,
                a,
                &format!("SELECT count(*) FROM {table} WHERE tenant = 'bb'")
            ),
            0,
            "{table}"
        );
        let only_added = ONLY_ADDED.contains(table);
        if only_added {
            let e = changed(store, a, &update_all(table, "true")).expect_err(table);
            assert!(e.to_string().contains("permission denied"), "{table}: {e}");
            store
                .execute_batch(&format!(
                    "GRANT UPDATE (source) ON {table} TO attenuo_runtime; \
                     ALTER TABLE {table} DISABLE TRIGGER USER"
                ))
                .unwrap();
        }
        // B's rows cannot be changed or deleted, with or without a filter.
        assert_eq!(
            changed(store, a, &update_all(table, "tenant = 'bb'")).unwrap(),
            0,
            "{table}"
        );
        assert_eq!(
            changed(store, a, &update_all(table, "true")).unwrap(),
            1,
            "{table}"
        );
        if NO_DELETE.contains(table) {
            let e = changed(store, a, &format!("DELETE FROM {table}")).expect_err(table);
            assert!(e.to_string().contains("permission denied"), "{table}: {e}");
        } else {
            assert_eq!(
                changed(
                    store,
                    a,
                    &format!("DELETE FROM {table} WHERE tenant = 'bb'")
                )
                .unwrap(),
                0,
                "{table}"
            );
            assert_eq!(
                changed(store, a, &format!("DELETE FROM {table}")).unwrap(),
                1,
                "{table}"
            );
        }
        // A row for B cannot be written, and one of A's cannot be moved to B.
        refused_by_policy(
            changed(store, a, &insert(table, "bb", "kb2")),
            &format!("{table}: insert for another tenant"),
        );
        if TENANT_KEPT_BY_TRIGGER.contains(table) {
            let e = changed(
                store,
                a,
                &format!("UPDATE {table} SET tenant = 'bb' WHERE tenant = 'aa'"),
            )
            .expect_err(table);
            assert!(e.to_string().contains("only moves forward"), "{table}: {e}");
            // The trigger runs before the policy; with it off for a moment (as the owner, in
            // this test's own schema), the policy's own check of an update refuses the move
            // as well.
            schema
                .admin
                .execute_batch(&format!("ALTER TABLE {table} DISABLE TRIGGER USER"))
                .unwrap();
            let moved = changed(
                store,
                a,
                &format!("UPDATE {table} SET tenant = 'bb' WHERE tenant = 'aa'"),
            );
            schema
                .admin
                .execute_batch(&format!("ALTER TABLE {table} ENABLE TRIGGER USER"))
                .unwrap();
            refused_by_policy(moved, &format!("{table}: a row moved to another tenant"));
        } else if TENANT_KEPT_BY_GRANT.contains(table) {
            let e = changed(
                store,
                a,
                &format!("UPDATE {table} SET tenant = 'bb' WHERE tenant = 'aa'"),
            )
            .expect_err(table);
            assert!(e.to_string().contains("permission denied"), "{table}: {e}");
            // With the grant given for a moment and the triggers off (as the owner, in this
            // test's own schema), the policy's own check of an update refuses the move.
            schema
                .admin
                .execute_batch(&format!(
                    "GRANT UPDATE (tenant) ON {table} TO attenuo_runtime; \
                     ALTER TABLE {table} DISABLE TRIGGER USER"
                ))
                .unwrap();
            let moved = changed(
                store,
                a,
                &format!("UPDATE {table} SET tenant = 'bb' WHERE tenant = 'aa'"),
            );
            let triggers = if only_added { "DISABLE" } else { "ENABLE" };
            schema
                .admin
                .execute_batch(&format!(
                    "REVOKE UPDATE (tenant) ON {table} FROM attenuo_runtime; \
                     ALTER TABLE {table} {triggers} TRIGGER USER"
                ))
                .unwrap();
            refused_by_policy(moved, &format!("{table}: a row moved to another tenant"));
        } else if table != &"run_spans" {
            refused_by_policy(
                changed(
                    store,
                    a,
                    &format!("UPDATE {table} SET tenant = 'bb' WHERE tenant = 'aa'"),
                ),
                &format!("{table}: a row moved to another tenant"),
            );
        }
        // Its own rows it may write.
        assert_eq!(changed(store, a, &insert(table, "aa", "ka2")).unwrap(), {
            // Some tables are keyed by the tenant: A's row is there already.
            i64::from(!ONE_ROW_A_TENANT.contains(table))
        });

        // No tenant set, or an empty one: nothing is read or written, the default tenant's
        // rows included.
        for who in [As::Reset, As::Empty] {
            assert_eq!(
                count(store, who, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table} {who:?}"
            );
            assert_eq!(
                changed(store, who, &update_all(table, "true")).unwrap(),
                0,
                "{table} {who:?}"
            );
            if !NO_DELETE.contains(table) {
                assert_eq!(
                    changed(store, who, &format!("DELETE FROM {table}")).unwrap(),
                    0,
                    "{table} {who:?}"
                );
            }
            for t in ["default", "aa", ""] {
                refused_by_policy(
                    changed(store, who, &insert(table, t, "kn")),
                    &format!("{table} {who:?}: insert for {t:?}"),
                );
            }
        }

        // Platform scope: every row is read, none is changed, deleted or written.
        let p = As::Platform;
        assert_eq!(
            count(store, p, &format!("SELECT count(*) FROM {table}")),
            total,
            "{table}"
        );
        assert_eq!(
            changed(store, p, &update_all(table, "true")).unwrap(),
            0,
            "{table}"
        );
        if !NO_DELETE.contains(table) {
            assert_eq!(
                changed(store, p, &format!("DELETE FROM {table}")).unwrap(),
                0,
                "{table}"
            );
        }
        for t in ["default", "aa"] {
            refused_by_policy(
                changed(store, p, &insert(table, t, "kp")),
                &format!("{table} platform: insert for {t}"),
            );
        }
        // Platform scope and a tenant: every row read, that tenant's only written.
        let pa = As::PlatformAnd("aa");
        assert_eq!(
            count(store, pa, &format!("SELECT count(*) FROM {table}")),
            total
        );
        assert_eq!(
            changed(store, pa, &update_all(table, "true")).unwrap(),
            1,
            "{table}"
        );

        // Nothing above was kept.
        assert_eq!(all_rows(&schema, table), total, "{table}");
    }
}

/// The store sets the tenant itself, from the handle, in the transactions it begins: a
/// statement there with no tenant condition reads that tenant's rows only; the store's
/// transactions with no tenant read none; its platform scope reads them all. A connection the
/// pool gets back keeps neither setting, so the next transaction on it (or a read outside
/// one) does not inherit the last tenant.
#[test]
fn the_store_sets_the_tenant_and_a_pooled_connection_keeps_none() {
    let Some(schema) = ready("the_store_sets_the_tenant_and_a_pooled_connection_keeps_none") else {
        return;
    };
    let store = schema.open(|c: &mut PostgresConfig| {
        c.session_role = Some("attenuo_runtime".into());
        c.pool_size = 1;
    });
    let a = TenantId::parse("team-a").unwrap();
    let b = TenantId::parse("team-b").unwrap();
    let exp = t0() + time::Duration::days(3650);
    store
        .register(&a, &LeaseId("la".into()), None, exp)
        .unwrap();
    store
        .register(&b, &LeaseId("lb".into()), None, exp)
        .unwrap();
    store
        .register(
            &TenantId::default_tenant(),
            &LeaseId("ld".into()),
            None,
            exp,
        )
        .unwrap();
    // One connection only: every call below reuses the connection the last one used.
    assert_eq!(
        store.session_row_settings_for_tests().unwrap(),
        (Some(String::new()), Some(String::new())),
        "a transaction-local setting is empty once its transaction ended"
    );
    let ids = |tx: &mut attenuo_audit::postgres::TestTx<'_, '_>| {
        tx.value_text("SELECT coalesce(string_agg(id, ',' ORDER BY id), '') FROM leases")
    };
    assert_eq!(store.with_tenant_tx_for_tests(&a, ids).unwrap(), "la");
    assert_eq!(store.with_tenant_tx_for_tests(&b, ids).unwrap(), "lb");
    assert_eq!(
        store
            .with_tenant_tx_for_tests(&TenantId::default_tenant(), ids)
            .unwrap(),
        "ld"
    );
    // The store's own transaction with no tenant, right after one of tenant B on the same
    // connection.
    assert_eq!(store.with_raw_tx(ids).unwrap(), "");
    assert_eq!(store.with_platform_tx_for_tests(ids).unwrap(), "la,lb,ld");
    let (tenant, scope) = store.session_row_settings_for_tests().unwrap();
    assert!(tenant.as_deref().unwrap_or("").is_empty(), "{tenant:?}");
    assert!(scope.as_deref().unwrap_or("").is_empty(), "{scope:?}");
    // A write of B under A's id is refused, and A's lease is unchanged.
    let held = store
        .register(
            &b,
            &LeaseId("la".into()),
            None,
            exp + time::Duration::days(1),
        )
        .expect_err("another tenant's id");
    assert!(matches!(held, AuditError::HeldByOtherTenant(_)), "{held}");
    assert_eq!(store.with_tenant_tx_for_tests(&a, ids).unwrap(), "la");
}

/// A schema whose row-level security was weakened on any one tenant table, or on a platform
/// table (schema 18), is refused at open: security not forced, turned off, a policy dropped, a
/// policy widened, or a policy added. Each is put back after its check.
#[test]
fn a_weakened_table_is_refused_at_open() {
    let Some(schema) = ready("a_weakened_table_is_refused_at_open") else {
        return;
    };
    let open = || PostgresLeaseStore::open(&schema.config, &schema.fence).map(|_| ());
    open().expect("the migrated schema opens");
    let refused = |what: &str, needle: &str| {
        let e = open().expect_err(what).to_string();
        assert!(
            e.contains("row-level security is not as the migration made it"),
            "{what}: {e}"
        );
        assert!(e.contains(needle), "{what}: {e}");
    };
    for (table, _) in TABLES {
        let weaken = |sql: &str, undo: &str, needle: &str| {
            schema.admin.execute_batch(sql).unwrap();
            refused(&format!("{table}: {sql}"), needle);
            schema.admin.execute_batch(undo).unwrap();
        };
        weaken(
            &format!("ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"),
            &format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY"),
            &format!("row-level security is not forced on {table}"),
        );
        weaken(
            &format!("ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"),
            &format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"),
            &format!("row-level security is off on {table}"),
        );
        weaken(
            &format!("DROP POLICY tenant_rows ON {table}"),
            &format!(
                "CREATE POLICY tenant_rows ON {table} AS PERMISSIVE FOR ALL TO PUBLIC \
                 USING (tenant = NULLIF(current_setting('attenuo.tenant', true), '')) \
                 WITH CHECK (tenant = NULLIF(current_setting('attenuo.tenant', true), ''))"
            ),
            &format!("policy tenant_rows on {table} is missing"),
        );
    }
    for table in PLATFORM_TABLES {
        let weaken = |sql: &str, undo: &str, needle: &str| {
            schema.admin.execute_batch(sql).unwrap();
            refused(&format!("{table}: {sql}"), needle);
            schema.admin.execute_batch(undo).unwrap();
        };
        weaken(
            &format!("ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"),
            &format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY"),
            &format!("row-level security is not forced on {table}"),
        );
        weaken(
            &format!("ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"),
            &format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"),
            &format!("row-level security is off on {table}"),
        );
        let platform_rows = format!(
            "CREATE POLICY platform_rows ON {table} AS PERMISSIVE FOR ALL TO PUBLIC \
             USING (current_setting('attenuo.scope', true) = 'platform') \
             WITH CHECK (current_setting('attenuo.scope', true) = 'platform')"
        );
        weaken(
            &format!("DROP POLICY platform_rows ON {table}"),
            &platform_rows,
            &format!("policy platform_rows on {table} is missing"),
        );
        // Widened to the tenants' scope too.
        weaken(
            &format!(
                "ALTER POLICY platform_rows ON {table} USING (current_setting('attenuo.scope', \
                 true) = 'platform' OR tenant = current_setting('attenuo.tenant', true))"
            ),
            &format!("DROP POLICY platform_rows ON {table}; {platform_rows}"),
            &format!("policy platform_rows on {table} differs"),
        );
        weaken(
            &format!("CREATE POLICY open_rows ON {table} FOR SELECT USING (true)"),
            &format!("DROP POLICY open_rows ON {table}"),
            &format!("policy open_rows on {table} was not made by the migration"),
        );
    }
    open().expect("put back");
    let table = "budget_counters";
    // The empty setting made to match the default tenant.
    schema
        .admin
        .execute_batch(&format!(
            "ALTER POLICY tenant_rows ON {table} USING (tenant = COALESCE(NULLIF(\
             current_setting('attenuo.tenant', true), ''), 'default'))"
        ))
        .unwrap();
    refused(
        "a default for no tenant",
        &format!("policy tenant_rows on {table} differs"),
    );
    schema
        .admin
        .execute_batch(&format!(
            "ALTER POLICY tenant_rows ON {table} USING (tenant = NULLIF(\
             current_setting('attenuo.tenant', true), ''))"
        ))
        .unwrap();
    open().expect("put back");
    // The write check dropped: a row could be written for any tenant.
    schema
        .admin
        .execute_batch(&format!(
            "DROP POLICY tenant_rows ON {table}; CREATE POLICY tenant_rows ON {table} \
             FOR ALL TO PUBLIC USING (tenant = NULLIF(current_setting('attenuo.tenant', true), \
             ''))"
        ))
        .unwrap();
    refused(
        "no WITH CHECK",
        &format!("policy tenant_rows on {table} differs"),
    );
    // The platform policy widened to writes.
    schema
        .admin
        .execute_batch(&format!(
            "DROP POLICY tenant_rows ON {table}; CREATE POLICY tenant_rows ON {table} \
             FOR ALL TO PUBLIC USING (tenant = NULLIF(current_setting('attenuo.tenant', true), \
             '')) WITH CHECK (tenant = NULLIF(current_setting('attenuo.tenant', true), '')); \
             DROP POLICY platform_read ON {table}; CREATE POLICY platform_read ON {table} \
             FOR ALL TO PUBLIC USING (current_setting('attenuo.scope', true) = 'platform')"
        ))
        .unwrap();
    refused(
        "platform writes",
        &format!("policy platform_read on {table} differs"),
    );
    schema
        .admin
        .execute_batch(&format!(
            "DROP POLICY platform_read ON {table}; CREATE POLICY platform_read ON {table} \
             FOR SELECT TO PUBLIC USING (current_setting('attenuo.scope', true) = 'platform')"
        ))
        .unwrap();
    open().expect("put back");
    // A policy of someone else's added: permissive policies add up, so it would widen.
    schema
        .admin
        .execute_batch(&format!(
            "CREATE POLICY open_rows ON {table} FOR SELECT USING (true)"
        ))
        .unwrap();
    refused(
        "an extra policy",
        "policy open_rows on budget_counters was not made by the migration",
    );
    schema
        .admin
        .execute_batch(&format!("DROP POLICY open_rows ON {table}"))
        .unwrap();
    open().expect("put back");
}

/// The names of tenants (schema 18) are the platform's: a transaction of the runtime role in
/// a tenant's scope, with no setting or with an empty one, sees none of them and changes or
/// writes none, even the row named after its own tenant; the platform scope reads and writes
/// them.
#[test]
fn the_tenant_names_are_the_platforms_alone() {
    let Some(schema) = ready("the_tenant_names_are_the_platforms_alone") else {
        return;
    };
    let store = &schema.admin;
    store
        .execute_batch(
            "INSERT INTO tenant_names (tenant, state, changed_at) VALUES \
             ('aa', 'served', now()), ('bb', 'served', now())",
        )
        .unwrap();
    assert_eq!(all_rows(&schema, "tenant_names"), 2);
    let insert =
        "INSERT INTO tenant_names (tenant, state, changed_at) VALUES ('cc', 'served', now())";
    for who in [
        As::Tenant("aa"),
        As::Tenant("default"),
        As::Reset,
        As::Empty,
    ] {
        assert_eq!(
            count(store, who, "SELECT count(*) FROM tenant_names"),
            0,
            "{who:?}"
        );
        assert_eq!(
            count(
                store,
                who,
                "SELECT count(*) FROM tenant_names WHERE tenant = 'aa'"
            ),
            0,
            "{who:?}"
        );
        assert_eq!(
            changed(
                store,
                who,
                "UPDATE tenant_names SET state = 'retired', changed_at = now()"
            )
            .unwrap(),
            0,
            "{who:?}"
        );
        refused_by_policy(changed(store, who, insert), &format!("{who:?} insert"));
    }
    for who in [As::Platform, As::PlatformAnd("aa")] {
        assert_eq!(
            count(store, who, "SELECT count(*) FROM tenant_names"),
            2,
            "{who:?}"
        );
        assert_eq!(
            changed(
                store,
                who,
                "UPDATE tenant_names SET state = 'retired', changed_at = now()"
            )
            .unwrap(),
            2,
            "{who:?}"
        );
        assert_eq!(changed(store, who, insert).unwrap(), 1, "{who:?}");
    }
    assert_eq!(all_rows(&schema, "tenant_names"), 2, "every change undone");
}

/// The audit prune's floor counts the live runs of every tenant: the audit chain is shared, so
/// a prune must not delete the first records of a run that any tenant still holds. The prune
/// login reads `leases` in platform scope; without it, row-level security would hide every
/// lease and the floor would vanish.
#[test]
fn the_audit_prune_sees_the_live_runs_of_every_tenant() {
    let Some(schema) = ready("the_audit_prune_sees_the_live_runs_of_every_tenant") else {
        return;
    };
    // The log's own handle runs as a member of the owner (the date rule of the appends holds
    // every role but the owner's), and its prune login as `attenuo_prune`: neither is a
    // superuser nor has `BYPASSRLS`, so row-level security holds both.
    let mut writer = schema.config.clone();
    writer.session_role = Some(owner_member_role(&schema.admin).into());
    let mut prune_login = schema.config.clone();
    prune_login.session_role = Some("attenuo_prune".into());
    let issuer = issuer();
    let log = PostgresAudit::open(&writer, &schema.fence)
        .expect("open the log")
        .with_checkpointing(issuer.detached_signer(), 2)
        .with_prune_login(&prune_login)
        .expect("the prune login");
    for i in 0..20 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    // The records are of chain `l1`; its root lease is another tenant's than the default.
    let team = TenantId::parse("team-a").unwrap();
    schema
        .admin
        .register(
            &team,
            &LeaseId("l1".into()),
            None,
            t0() + time::Duration::days(3650),
        )
        .unwrap();
    let plan = log.prune_plan(PlanBound::Through(20), &limits()).unwrap();
    assert_eq!(
        plan.guards.limited_by,
        Some(PruneGuard::LiveRun.code()),
        "{plan:?}"
    );
    let err = log
        .prune_through_expecting(20, None, &Default::default(), &limits(), &prune_record)
        .expect_err("a live run of another tenant");
    assert!(
        matches!(
            err,
            AuditError::PruneRefused {
                guard: PruneGuard::LiveRun,
                ..
            }
        ),
        "{err:?}"
    );
    // A run another tenant starts after the prune's first look and before its write: the
    // write reads the floor again, in platform scope too.
    schema.admin.execute_batch("DELETE FROM leases").unwrap();
    let racer = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let other = TenantId::parse("team-b").unwrap();
    log.on_next_prune_signed(move || {
        racer
            .register(
                &other,
                &LeaseId("l1".into()),
                None,
                t0() + time::Duration::days(3650),
            )
            .unwrap();
    });
    let err = log
        .prune_through_expecting(20, None, &Default::default(), &limits(), &prune_record)
        .expect_err("a run started during the prune");
    assert!(
        matches!(
            err,
            AuditError::PruneRefused {
                guard: PruneGuard::LiveRun,
                ..
            }
        ),
        "{err:?}"
    );
    // With the run gone, the same prune goes through: nothing else held it.
    schema.admin.execute_batch("DELETE FROM leases").unwrap();
    log.prune_through_expecting(20, None, &Default::default(), &limits(), &prune_record)
        .expect("no live run left");
}

/// The tables the store upserts (`Tx::upsert`), with each one's conflict target and the
/// first column of its key, which holds `{k}` in [`TABLES`].
const UPSERTED: &[(&str, &str, &str)] = &[
    ("leases", "id", "id"),
    ("hop_limits", "lease", "lease"),
    ("run_labels", "chain_id, source", "chain_id"),
    ("run_span_counts", "chain_id", "chain_id"),
    ("budget_counters", "lease, cap, kind, arg, value", "lease"),
    (
        "user_windows",
        "\"user\", window_kind, window_start, tool, measure",
        "\"user\"",
    ),
    ("lease_prune_runs", "top", "top"),
];

/// A write under a key another tenant holds, in the two statements of the store's upsert,
/// changes nothing and raises nothing, on every table the store upserts, so the store answers
/// `HeldByOtherTenant` from the row counts whatever order Postgres checks things in. The
/// single-statement shape it replaced, `ON CONFLICT ... DO UPDATE`, is refused by the policy
/// (`42501`) as soon as its `WHERE` does not stop it first: shown here without the `WHERE`,
/// which is the order Postgres 17 takes even with it.
#[test]
fn an_upsert_under_another_tenants_key_changes_nothing_and_raises_nothing() {
    let Some(schema) =
        ready("an_upsert_under_another_tenants_key_changes_nothing_and_raises_nothing")
    else {
        return;
    };
    let store = &schema.admin;
    let a = As::Tenant("aa");
    for (table, target, key) in UPSERTED {
        store.execute_batch(&insert(table, "bb", "kb")).unwrap();
        let before = all_rows(&schema, table);
        let row_of_a = insert(table, "aa", "kb");
        refused_by_policy(
            changed(
                store,
                a,
                &format!(
                    "{row_of_a} ON CONFLICT ({target}) DO UPDATE SET tenant = excluded.tenant"
                ),
            ),
            &format!("{table}: DO UPDATE on another tenant's row"),
        );
        assert_eq!(
            changed(
                store,
                a,
                &format!("{row_of_a} ON CONFLICT ({target}) DO NOTHING")
            )
            .unwrap(),
            0,
            "{table}: the insert"
        );
        assert_eq!(
            changed(
                store,
                a,
                &format!("UPDATE {table} SET tenant = tenant WHERE {key} = 'kb' AND tenant = 'aa'")
            )
            .unwrap(),
            0,
            "{table}: the update"
        );
        assert_eq!(all_rows(&schema, table), before, "{table}");
        let of_b = schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT count(*) FROM {table} WHERE {key} = 'kb' AND tenant = 'bb'"
                ))
            })
            .unwrap();
        assert_eq!(of_b, 1, "{table}: B's row is B's");
    }
}

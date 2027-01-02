//! The connections of users on Postgres (ADR-0046 section 8, the table `user_connections`),
//! against a real server: the forms of a row, the guard that keeps whose it is and counts its
//! version, what the runtime role may do, the start-up check of both, the fence, the durability
//! and the order of the writes, and the migration. What the store's methods do is in the
//! conformance suite, row security in `row_security.rs`.
//!
//! The tests of the runtime role need `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for
//! the tests). The test login itself is a superuser: the guard holds it too, row-level
//! security and grants do not.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_audit::postgres::privileges::Login;
use attenuo_audit::postgres::{CommitFault, Fence, POSTGRES_SCHEMA_VERSION};
use attenuo_audit::value_seal::testing::{Call, TestSealing};
use attenuo_audit::{
    AuditError, ConnectionChange, ListedUser, PostgresLeaseStore, PutConnection, PutError,
    SealingFault, UserConnectionsIn,
};
use attenuo_core::TenantId;

use crate::audit::{now, refused_with, sql};
use crate::common::connections::{
    all, credential, delete_provider, failed_commits, failed_take_backs, id, ids, insert_sql,
    refused, taken, user, CommitFails, MARK, OTHER_VALUES, REPLACE,
};
use crate::logs::logged;
use crate::privileges::TestLogin;
use crate::tenant_chain::ready;
use crate::{base, fresh, sqlstate, Schema};

/// Run `stmt` as the runtime role with the tenant `tenant` set, in one transaction.
fn runtime(schema: &Schema, tenant: &str, stmt: &str) -> Result<(), AuditError> {
    sql(
        schema,
        &format!("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"),
    )
}

fn text(schema: &Schema, query: &str) -> String {
    schema.admin.with_raw_tx(|tx| tx.value_text(query)).unwrap()
}

fn count(schema: &Schema) -> String {
    text(schema, "SELECT count(*)::text FROM user_connections")
}

fn sealed(store: PostgresLeaseStore) -> PostgresLeaseStore {
    store.with_value_sealing(Arc::new(TestSealing::default()))
}

/// The schema holds each column to its form: a refusal is that of a check, of a missing value or
/// of the guard. A clear user or token is in no column that is sealed.
#[test]
fn every_check_of_a_connection_holds() {
    let Some(config) = base("every_check_of_a_connection_holds") else {
        return;
    };
    let schema = Schema::new(config);
    for (column, value) in taken() {
        sql(&schema, "DELETE FROM user_connections").unwrap();
        let stmt = insert_sql(&[(column, &value)]);
        sql(&schema, &stmt).unwrap_or_else(|e| panic!("{column}: {e}"));
    }
    sql(&schema, "DELETE FROM user_connections").unwrap();
    for (column, value) in refused() {
        let stmt = insert_sql(&[(column, &value)]);
        let err = sql(&schema, &stmt).expect_err(column);
        let code = sqlstate(&err).unwrap_or_default();
        // 22021: in a database with the encoding SQL_ASCII a character is refused before the check.
        assert!(
            ["23514", "23502", "P0001", "22021"].contains(&code.as_str()),
            "{column}: {err}"
        );
    }
    // The order of the sign-ins begins at 1, also for the superuser.
    for position in ["0", "-1"] {
        let stmt = at_position(position);
        refused_with(sql(&schema, &stmt), "23514", "position");
    }
    assert_eq!(count(&schema), "0");
}

/// The insert of a row that says its own place in the order of the sign-ins.
fn at_position(position: &str) -> String {
    insert_sql(&[("id", "'00000000000000000000000000000002'")])
        .replace("(tenant,", "(position, tenant,")
        .replace(
            "VALUES (",
            &format!("OVERRIDING SYSTEM VALUE VALUES ({position}, "),
        )
}

/// The guard keeps whose a row is, for the superuser too, and counts each change: a change to
/// the user, the provider, the tenant, the id or the time of the sign-in is refused, with and
/// without the change a store makes, and so is one that leaves the version or goes past it. A
/// row whose user has to sign in again is only deleted.
#[test]
fn a_connection_changes_by_its_credential_and_version_only() {
    let Some(config) = base("a_connection_changes_by_its_credential_and_version_only") else {
        return;
    };
    let schema = Schema::new(config);
    sql(&schema, &insert_sql(&[])).unwrap();
    for (column, value) in OTHER_VALUES {
        for stmt in [
            format!("UPDATE user_connections SET {column} = {value}"),
            format!("{REPLACE}, {column} = {value}"),
        ] {
            refused_with(sql(&schema, &stmt), "P0001", "whose a user connection is");
        }
    }
    let position = "UPDATE user_connections SET version = 2, position = DEFAULT";
    refused_with(
        sql(&schema, position),
        "P0001",
        "whose a user connection is",
    );
    for version in ["version", "version + 2", "version - 1", "1"] {
        let stmt = format!("UPDATE user_connections SET version = {version}");
        refused_with(sql(&schema, &stmt), "P0001", "goes up by one");
    }
    // One per user and provider in the tenant, and one per id.
    for (name, other) in [
        ("user_connections_pkey", ("provider", "'gitlab'")),
        (
            "user_connections_tenant_user_tag_provider_key",
            ("id", "'00000000000000000000000000000002'"),
        ),
    ] {
        refused_with(sql(&schema, &insert_sql(&[other])), "23505", name);
    }
    sql(&schema, REPLACE).unwrap();
    // The state and the credential go together.
    for half in ["credential = NULL", "state = 'sign_in_needed'"] {
        let stmt = format!("UPDATE user_connections SET version = version + 1, {half}");
        let constraint = "user_connections_credential_state";
        refused_with(sql(&schema, &stmt), "23514", constraint);
    }
    let time = "UPDATE user_connections SET version = version + 1, \
                updated_at = '2026-02-30T00:00:00Z'";
    refused_with(sql(&schema, time), "P0001", "is not a time");
    sql(&schema, MARK).unwrap();
    let back = format!("{REPLACE}, state = 'connected'");
    for stmt in [&back, "UPDATE user_connections SET version = version + 1"] {
        refused_with(sql(&schema, stmt), "P0001", "is only deleted");
    }
    let row = "SELECT state || ' ' || version || ' ' || updated_at FROM user_connections";
    assert_eq!(text(&schema, row), "sign_in_needed 3 2026-12-12T00:00:00Z");
    sql(&schema, "DELETE FROM user_connections").unwrap();
}

/// The runtime role signs a user of its tenant in, changes the credential and deletes the row,
/// and has no grant for anything else: not the columns that say whose a row is, nor the order of
/// the sign-ins. The prune role has none at all.
#[test]
fn the_runtime_role_writes_a_connection_and_not_whose_it_is() {
    let Some(schema) = ready("the_runtime_role_writes_a_connection_and_not_whose_it_is") else {
        return;
    };
    runtime(&schema, "acme", &insert_sql(&[])).unwrap();
    runtime(&schema, "acme", REPLACE).unwrap();
    for (column, value) in OTHER_VALUES.into_iter().chain([("position", "DEFAULT")]) {
        refused_with(
            runtime(
                &schema,
                "acme",
                &format!("UPDATE user_connections SET {column} = {value}"),
            ),
            "42501",
            "permission denied",
        );
    }
    let ordered = at_position("1");
    for stmt in ["TRUNCATE user_connections", &ordered] {
        refused_with(runtime(&schema, "acme", stmt), "42501", "permission denied");
    }
    // Another tenant writes no row of this one, and changes none.
    refused_with(
        runtime(&schema, "zeta", &insert_sql(&[])),
        "42501",
        "row-level security",
    );
    for stmt in [REPLACE, "DELETE FROM user_connections"] {
        runtime(&schema, "zeta", stmt).unwrap();
    }
    let row = "SELECT version::text FROM user_connections";
    assert_eq!(text(&schema, row), "2");
    for stmt in [
        "SELECT 1 FROM user_connections",
        &insert_sql(&[]),
        REPLACE,
        "DELETE FROM user_connections",
    ] {
        refused_with(
            sql(
                &schema,
                &format!("SET LOCAL ROLE attenuo_prune; SET LOCAL attenuo.tenant = 'acme'; {stmt}"),
            ),
            "42501",
            "permission denied",
        );
    }
    runtime(&schema, "acme", MARK).unwrap();
    runtime(&schema, "acme", "DELETE FROM user_connections").unwrap();
    assert_eq!(count(&schema), "0");
}

/// A store opened with a login of the runtime role does all the trait asks for with the grants
/// of the migration, for the default tenant and another one, and the start-up check names each
/// privilege it holds beyond them.
#[test]
fn a_runtime_login_has_what_connections_need_and_no_more() {
    let Some(schema) = ready("a_runtime_login_has_what_connections_need_and_no_more") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = sealed(PostgresLeaseStore::open(&login.config, &schema.fence).unwrap());
    for t in [TenantId::default_tenant(), TenantId::parse("acme").unwrap()] {
        let put = |provider: &str| {
            store
                .put_user_connection(&t, id(), provider, &user("u"), &credential("one"), now())
                .unwrap()
                .at
        };
        store.ready_to_store_connection(&t).unwrap();
        let (one, two) = (put("github"), put("gitlab"));
        let three = put("slack");
        let got =
            store.replace_connection_credential(&t, "github", &one, &credential("two"), now());
        assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
        let got = store.user_connection(&t, "github", &user("u")).unwrap();
        assert_eq!(got.unwrap().credential.unwrap().token(), "two");
        let got = store.mark_connection_sign_in_needed(&t, &two, now());
        assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
        assert_eq!(all(&store, &t).len(), 3);
        assert_eq!(store.connections_of_user(&t, &user("u")).unwrap().len(), 3);
        let got = store.connection_by_id(&t, &one.id).unwrap();
        assert_eq!(got.unwrap().credential.unwrap().token(), "two");
        assert!(store.delete_connection(&t, &two.id).unwrap().is_some());
        assert_eq!(delete_provider(&store, &t, "slack"), [three.id]);
        let gone = store.delete_user_connections(&t, &user("u")).unwrap();
        assert_eq!(ids(&gone), [one.id]);
    }
    for (grant, held) in [
        ("TRUNCATE", "TRUNCATE user_connections"),
        ("UPDATE (tenant)", "UPDATE user_connections(tenant)"),
        ("UPDATE (id)", "UPDATE user_connections(id)"),
        ("UPDATE (provider)", "UPDATE user_connections(provider)"),
        ("UPDATE (user_info)", "UPDATE user_connections(user_info)"),
        ("UPDATE (created_at)", "UPDATE user_connections(created_at)"),
        ("UPDATE (user_tag)", "UPDATE user_connections(user_tag)"),
        ("UPDATE (position)", "UPDATE user_connections(position)"),
        ("INSERT (position)", "INSERT user_connections(position)"),
    ] {
        login.sql(&format!("GRANT {grant} ON {{s}}.user_connections TO {{r}}"));
        let err = login.check(Login::Runtime).unwrap_err();
        assert!(err.contains(held), "{grant}: {err}");
        login.sql(&format!(
            "REVOKE {grant} ON {{s}}.user_connections FROM {{r}}"
        ));
    }
    login.check(Login::Runtime).expect("nothing more is held");
}

/// The runtime role can delete a row and store it again under another provider's name, with its
/// id, tag and sealed values, which no guard and no grant stops. The row opens for nobody then:
/// the token never goes to the other provider.
#[test]
fn a_row_the_runtime_role_stores_under_another_provider_does_not_open() {
    let Some(schema) = ready("a_row_the_runtime_role_stores_under_another_provider_does_not_open")
    else {
        return;
    };
    let store = sealed(schema.open(|_| {}));
    let t = &TenantId::default_tenant();
    let who = user("u");
    let at = store
        .put_user_connection(t, id(), "github", &who, &credential("one"), now())
        .unwrap()
        .at;
    let update = "UPDATE user_connections SET provider = 'gitlab'";
    refused_with(
        runtime(&schema, t.as_str(), update),
        "42501",
        "permission denied",
    );
    let row = text(
        &schema,
        "SELECT format('%L, %L, %L, %L, %L', tenant, id, user_tag, user_info, credential) \
         FROM user_connections",
    );
    runtime(
        &schema,
        t.as_str(),
        &format!(
            "DELETE FROM user_connections; \
             INSERT INTO user_connections (tenant, id, user_tag, user_info, credential, provider, \
             state, version, created_at, updated_at) VALUES ({row}, 'gitlab', 'connected', 1, \
             '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z')"
        ),
    )
    .unwrap();
    assert_eq!(
        text(&schema, "SELECT id || provider FROM user_connections"),
        format!("{}gitlab", at.id)
    );
    for got in [
        store.user_connection(t, "gitlab", &who),
        store.connection_by_id(t, &at.id),
    ] {
        let refused = matches!(
            got,
            Err(AuditError::Sealing {
                kind: SealingFault::Refused,
                ..
            })
        );
        assert!(refused, "{got:?}");
    }
    assert!(store.connections_of_user(t, &who).is_err());
    assert_eq!(all(&store, t)[0].user, ListedUser::Refused);
    assert!(store.user_connection(t, "github", &who).unwrap().is_none());
}

/// The answer to a commit does not arrive: the transaction was made or it was not, and the store
/// cannot tell. A deletion says that connections may be gone, a sign-in is taken back and says
/// so of what it may have replaced, and a change is an error whose outcome a read shows.
#[test]
fn an_answer_to_a_commit_that_does_not_arrive_is_no_no() {
    let Some(config) = base("an_answer_to_a_commit_that_does_not_arrive_is_no_no") else {
        return;
    };
    let schema = Schema::new(config);
    for (fault, stands) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::NotReplicated, true),
        (CommitFault::LostBeforeCommit, false),
    ] {
        let keys = Arc::new(TestSealing::default());
        let open = || Arc::new(schema.open(|_| {}).with_value_sealing(keys.clone()));
        let (store, other) = (open(), open());
        let failing = store.clone();
        let how = CommitFails {
            stands,
            fail: Arc::new(move |_| failing.fail_next_write_commit(fault)),
            work: Arc::new(|| {}),
        };
        for t in [TenantId::default_tenant(), TenantId::parse("acme").unwrap()] {
            failed_commits(&*store, &t, &how);
            failed_take_backs(&*store, other.clone(), &keys, &t, &how);
        }
        sql(&schema, "DELETE FROM user_connections").unwrap();
    }
}

/// `url` with the database `name` in place of its own.
pub(crate) fn with_database(url: &str, name: &str) -> String {
    if url.contains("://") {
        let (start, old) = url.rsplit_once('/').expect("a URL names its database");
        let options = old.find('?').map_or("", |at| &old[at..]);
        format!("{start}/{name}{options}")
    } else {
        let kept: Vec<&str> = url
            .split_whitespace()
            .filter(|kv| !kv.starts_with("dbname="))
            .collect();
        format!("{} dbname={name}", kept.join(" "))
    }
}

/// In a database whose collation compares digits as numbers, the list is still in the order of the
/// ids' bytes and goes by the index of the primary key, page by page, and a step of a provider's
/// deletion goes by its own. Neither sorts the tenant's rows.
#[test]
fn the_list_goes_by_an_index_whatever_the_collation() {
    let Some(schema) = ready("the_list_goes_by_an_index_whatever_the_collation") else {
        return;
    };
    let name = fresh("pgcollation");
    let made = schema.admin.execute_batch(&format!(
        "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C' \
         LOCALE_PROVIDER icu ICU_LOCALE 'en-u-kn-true'"
    ));
    if let Err(e) = made {
        // A server built without ICU has no other collation that is always there.
        assert_eq!(sqlstate(&e).as_deref(), Some("0A000"), "{e}");
        eprintln!("the_list_goes_by_an_index_whatever_the_collation: skipped, no ICU: {e}");
        return;
    }
    let mut config = schema.config.clone();
    config.url = with_database(&config.url, &name);
    let plans = std::panic::catch_unwind(|| {
        let there = Schema::new(config);
        let sorted = "SELECT ('9a' < '10')::text || ('9a' COLLATE \"C\" < '10')::text";
        assert_eq!(
            text(&there, sorted),
            "truefalse",
            "it has another collation"
        );
        let t = &TenantId::parse("acme").unwrap();
        let store = there
            .open(|_| {})
            .with_value_sealing(Arc::new(TestSealing::default()));
        for n in 0..40 {
            let who = user(&format!("u{n}"));
            store
                .put_user_connection(t, id(), "github", &who, &credential("one"), now())
                .unwrap();
        }
        let (mut ids, mut after) = (Vec::new(), None);
        loop {
            let page = store.list_connections(t, after.as_deref(), 7).unwrap();
            ids.extend(page.connections.into_iter().map(|c| c.id));
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(ids.len(), 40);
        assert!(ids.is_sorted(), "{ids:?}");
        drop(store);
        there
            .admin
            .execute_batch(
                "CREATE FUNCTION plan(q TEXT) RETURNS TEXT LANGUAGE plpgsql \
                 SET enable_seqscan = off SET enable_bitmapscan = off AS $$ \
                 DECLARE line TEXT; whole TEXT := ''; BEGIN \
                 FOR line IN EXECUTE 'EXPLAIN ' || q LOOP whole := whole || line || E'\\n'; \
                 END LOOP; RETURN whole; END $$",
            )
            .unwrap();
        let plan = |q: &str| text(&there, &format!("SELECT plan('{}')", q.replace('\'', "''")));
        [
            plan(
                "SELECT id, provider FROM user_connections WHERE tenant = 'acme' AND id > 'a' \
                 ORDER BY id LIMIT 5",
            ),
            plan(
                "SELECT id FROM user_connections WHERE tenant = 'acme' AND provider = 'p' \
                 ORDER BY id LIMIT 5",
            ),
        ]
    });
    schema
        .admin
        .execute_batch(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .unwrap();
    let plans = plans.unwrap_or_else(|why| std::panic::resume_unwind(why));
    let by = [
        ("user_connections_pkey", "(id > 'a'::text)"),
        ("user_connections_provider_idx", "(provider = 'p'::text)"),
    ];
    for (plan, (index, condition)) in plans.iter().zip(by) {
        let cond = plan.lines().find(|l| l.contains("Index Cond"));
        assert!(plan.contains(index), "{plan}");
        assert!(cond.is_some_and(|c| c.contains(condition)), "{plan}");
        assert!(!plan.contains("Sort"), "{plan}");
    }
}

/// The node that no longer leads writes nothing, and it reads no credential either: the new
/// leader may have replaced it, and the provider then ends the older one's whole grant.
#[test]
fn a_node_that_was_replaced_neither_writes_nor_reads_a_connection() {
    let Some(config) = base("a_node_that_was_replaced_neither_writes_nor_reads_a_connection")
    else {
        return;
    };
    let schema = Schema::new(config);
    let t = &TenantId::default_tenant();
    let keys = Arc::new(TestSealing::default());
    let old = schema.open(|_| {}).with_value_sealing(keys.clone());
    let who = user("u");
    let at = old
        .put_user_connection(t, id(), "github", &who, &credential("one"), now())
        .unwrap()
        .at;
    // The lease runs out, and another node takes it.
    sql(
        &schema,
        "UPDATE cluster_lease SET lease_until = '-infinity' WHERE id = 1",
    )
    .unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&schema.config).unwrap();
    let new = PostgresLeaseStore::open(&schema.config, &fence)
        .unwrap()
        .with_value_sealing(keys);
    let two = credential("two");
    // Ready is asked for as a write is, not as a read.
    let ready = old.ready_to_store_connection(t);
    assert!(
        matches!(ready, Err(AuditError::LeaderFenced { .. })),
        "{ready:?}"
    );
    let put = old.put_user_connection(t, id(), "github", &who, &two, now());
    assert!(matches!(put, Err(PutError::NotStored(_))), "{put:?}");
    let refused = [
        put.err().map(AuditError::from),
        old.replace_connection_credential(t, "github", &at, &two, now())
            .err(),
        old.user_connection(t, "github", &who).err(),
        old.connection_by_id(t, &at.id).err(),
        old.connections_of_user(t, &who).err(),
        old.list_connections(t, None, 10).err(),
        old.delete_connection(t, &at.id).err(),
        old.delete_provider_connections(t, "github", 10).err(),
    ];
    for e in refused {
        let e = e.expect("the node does not lead");
        assert!(
            matches!(
                e,
                AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. }
            ),
            "{e:?}"
        );
    }
    let got = new.user_connection(t, "github", &who).unwrap().unwrap();
    assert_eq!(got.at, at);
    assert_eq!(got.credential.unwrap().token(), "one");
}

/// The node is replaced during a deletion, after its last write: it then reads through the tenant's
/// connections for an index key that is out. That read is fenced too, and the deletion is no
/// success: what it does not see, the new leader may have.
#[test]
fn a_node_that_is_replaced_during_a_deletion_does_not_say_that_nothing_is_left() {
    let Some(config) =
        base("a_node_that_is_replaced_during_a_deletion_does_not_say_that_nothing_is_left")
    else {
        return;
    };
    let schema = Schema::new(config);
    let t = &TenantId::default_tenant();
    let keys = Arc::new(TestSealing::default());
    let old = schema.open(|_| {}).with_value_sealing(keys.clone());
    let put = |who: &str| {
        old.put_user_connection(t, id(), "github", &user(who), &credential("one"), now())
            .unwrap()
            .at
    };
    put("another");
    let sealer = keys.sealer(t.as_str());
    sealer.rotate_index();
    let at = put("someone");
    sealer.break_index("ix-1", Some(SealingFault::Withdrawn));
    let (looks, config) = (AtomicUsize::new(0), schema.config.clone());
    keys.on_call(move |_, call| {
        if matches!(call, Call::Lookup { .. }) && looks.fetch_add(1, Ordering::SeqCst) == 1 {
            let config = config.clone();
            let led = std::thread::spawn(move || {
                let admin = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
                admin
                    .execute_batch(
                        "UPDATE cluster_lease SET lease_until = '-infinity' WHERE id = 1",
                    )
                    .unwrap();
                attenuo_audit::postgres::lead_for_tests(&config).unwrap()
            });
            led.join().unwrap();
        }
        Ok(())
    });
    let got = old.delete_user_connections(t, &user("someone"));
    match got {
        Err(AuditError::ConnectionsDeletedInPart { deleted, error, .. }) => {
            assert_eq!(ids(&deleted), [at.id]);
            assert!(
                matches!(
                    *error,
                    AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. }
                ),
                "{error:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Another transaction deletes connections that a step of a provider's deletion has found and not
/// deleted yet. The step then deletes fewer than it may, and says all the same that there may be
/// more: a caller that stopped there would leave the rest.
#[test]
fn a_step_that_was_overtaken_does_not_say_that_nothing_is_left() {
    let Some(config) = base("a_step_that_was_overtaken_does_not_say_that_nothing_is_left") else {
        return;
    };
    let schema = Schema::new(config);
    let store = Arc::new(sealed(schema.open(|_| {})));
    let t = TenantId::default_tenant();
    let put = |n: usize| {
        let who = user(&format!("user-{n}"));
        let put = store.put_user_connection(&t, id(), "github", &who, &credential("one"), now());
        put.unwrap().at.id
    };
    let mut at: Vec<String> = (0..3).map(put).collect();
    // A step takes them in the order of their ids.
    at.sort();
    let step = schema
        .admin
        .with_raw_tx(|tx| {
            tx.batch(&format!(
                "DELETE FROM user_connections WHERE id IN ('{}', '{}')",
                at[0], at[1]
            ))?;
            let (store, t) = (store.clone(), t.clone());
            let step =
                std::thread::spawn(move || store.delete_provider_connections(&t, "github", 2));
            // Until the step waits for the rows this transaction holds. Asked on another connection:
            // a transaction sees the activity as it was when it first looked.
            let waits =
                "SELECT count(*)::text FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                         AND query LIKE 'DELETE FROM user_connections%id = ANY%'";
            while text(&schema, waits) == "0" {
                assert!(!step.is_finished(), "it did not wait");
                std::thread::yield_now();
            }
            Ok(step)
        })
        .unwrap();
    let step = step.join().unwrap().unwrap();
    assert_eq!((step.deleted.len(), step.more), (0, true));
    assert_eq!(delete_provider(&*store, &t, "github"), [at[2].clone()]);
}

/// Holds the commit of each transaction that inserts or changes a connection, as a slow disk or a
/// standby does: a deferred trigger waits there for a lock that the test has.
struct SlowCommits<'a> {
    schema: &'a Schema,
    /// Holds the lock. No timeout of its own ends it.
    holder: PostgresLeaseStore,
}

/// The lock of [`SlowCommits`], which the test's schema has to itself.
const GATE: &str = "hashtextextended(current_schema(), 46)";

impl<'a> SlowCommits<'a> {
    /// To be called once the stores of the test are open, which would refuse the trigger.
    fn new(schema: &'a Schema) -> Self {
        let long = std::time::Duration::from_secs(120);
        let holder = schema.open(|c| {
            c.io_timeout = long;
            c.idle_in_transaction_timeout = long;
            c.transaction_timeout = long;
        });
        let trigger = format!(
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql SET lock_timeout = '120s' \
             AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared({GATE}); RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER slow AFTER INSERT OR UPDATE ON user_connections
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow();"
        );
        schema.admin.execute_batch(&trigger).unwrap();
        Self { schema, holder }
    }

    /// Run `f` while commits are held. They go on when it has returned.
    fn while_held<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        self.holder
            .with_raw_tx(|tx| {
                tx.batch(&format!("SELECT pg_advisory_xact_lock({GATE})"))?;
                let pid = tx.value_text("SELECT pg_backend_pid()::text")?;
                Ok(f(&pid))
            })
            .unwrap()
    }

    /// Until `call` waits for a transaction whose commit is held by the transaction `pid`, after
    /// `others` that do and whose callers gave up. One that ended before, without waiting, is a
    /// failure.
    fn until_it_waits<T>(&self, pid: &str, others: usize, call: &std::thread::JoinHandle<T>) {
        let waits = format!(
            "SELECT (count(DISTINCT w.pid) > {others})::text FROM pg_stat_activity w \
             CROSS JOIN LATERAL unnest(pg_blocking_pids(w.pid)) AS c \
             WHERE {pid} = ANY (pg_blocking_pids(c))"
        );
        while text(self.schema, &waits) == "false" {
            assert!(!call.is_finished(), "it did not wait");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// The server is still at the commit of a sign-in when its caller gives up. The sign-in waits for
/// that commit and takes its connection back, and names what it had replaced. When that takes too
/// long as well, it says that connections may be gone and logs that one may stay. Each deletion
/// then waits for the commit too: it finds the connection, or fails, and never says that there is
/// none while one can still come.
#[test]
fn a_deletion_waits_for_the_commit_of_a_sign_in_that_gave_up() {
    use std::time::Duration;
    let Some(config) = base("a_deletion_waits_for_the_commit_of_a_sign_in_that_gave_up") else {
        return;
    };
    let schema = Schema::new(config);
    let keys = Arc::new(TestSealing::default());
    let open = |seconds: u64| {
        let store = schema.open(|c| {
            c.io_timeout = Duration::from_secs(seconds);
            c.lock_timeout = Duration::from_secs(60);
            c.statement_timeout = Duration::from_secs(60);
        });
        Arc::new(store.with_value_sealing(keys.clone()))
    };
    let (store, gives_up) = (open(60), open(2));
    let t = TenantId::default_tenant();
    let who = user("someone");
    let put = |s: &PostgresLeaseStore, text: &str| {
        s.put_user_connection(&t, id(), "github", &who, &credential(text), now())
    };
    let named = |got: Result<PutConnection, PutError>| match got.map_err(AuditError::from) {
        Err(AuditError::ConnectionsDeletedInPart { deleted, .. }) => ids(&deleted),
        other => panic!("{other:?}"),
    };
    let slow = SlowCommits::new(&schema);

    // It takes its own connection back, once the commit has ended.
    let one = put(&store, "one").unwrap().at;
    let call = slow.while_held(|pid| {
        let (s, t, who) = (gives_up.clone(), t.clone(), who.clone());
        let call = std::thread::spawn(move || {
            s.put_user_connection(&t, id(), "github", &who, &credential("two"), now())
        });
        slow.until_it_waits(pid, 0, &call);
        call
    });
    let got = call.join().unwrap();
    assert!(matches!(got, Err(PutError::NotStored(_))), "{got:?}");
    assert_eq!(named(got), [one.id]);
    assert_eq!(count(&schema), "0");

    // It cannot, and a deletion that comes after it waits.
    type Deletion = fn(&PostgresLeaseStore, &TenantId) -> Result<Vec<String>, AuditError>;
    let deletions: [Deletion; 2] = [
        |s, t| {
            s.delete_user_connections(t, &user("someone"))
                .map(|d| ids(&d))
        },
        |s, t| {
            s.delete_provider_connections(t, "github", 5)
                .map(|d| ids(&d.deleted))
        },
    ];
    // With an older connection of the user, which the sign-in replaces, and without one.
    for (delete, older) in deletions.into_iter().flat_map(|d| [(d, true), (d, false)]) {
        if older {
            put(&store, "one").unwrap();
        }
        let call = slow.while_held(|pid| {
            let (got, log) = logged(|| put(&gives_up, "two"));
            assert!(matches!(got, Err(PutError::NotKnown(_))), "{got:?}");
            if older {
                assert_eq!(named(got), [""; 0], "it does not know");
            } else {
                let e = AuditError::from(got.unwrap_err());
                let in_part = matches!(e, AuditError::ConnectionsDeletedInPart { .. });
                assert!(!in_part, "{e:?}");
            }
            assert!(
                log.contains("ERROR") && log.contains("not known whether"),
                "{log}"
            );
            // The wait has an end, and is no answer then.
            store.set_transaction_timeouts(Some((
                Duration::from_millis(200),
                Duration::from_secs(60),
            )));
            let got = delete(&store, &t);
            assert!(
                matches!(&got, Err(e) if sqlstate(e).as_deref() == Some("55P03")),
                "{got:?}"
            );
            store.set_transaction_timeouts(None);
            let (s, t) = (store.clone(), t.clone());
            let call = std::thread::spawn(move || delete(&s, &t));
            // The taking back waits still, though its caller gave up.
            slow.until_it_waits(pid, 1, &call);
            call
        });
        assert_eq!(call.join().unwrap().unwrap().len(), 1);
        assert_eq!(count(&schema), "0");
    }
}

/// The server is still at the commit of a new credential when its caller gives up. A read then
/// answers the older one. The same call again waits for the commit, and says that the connection
/// was changed: the credential is not stored twice, and a read answers it.
#[test]
fn a_change_made_again_waits_for_the_commit_that_was_given_up() {
    use std::time::Duration;
    let Some(config) = base("a_change_made_again_waits_for_the_commit_that_was_given_up") else {
        return;
    };
    let schema = Schema::new(config);
    let keys = Arc::new(TestSealing::default());
    let open = |seconds: u64| {
        let store = schema.open(|c| {
            c.io_timeout = Duration::from_secs(seconds);
            c.lock_timeout = Duration::from_secs(60);
            c.statement_timeout = Duration::from_secs(60);
        });
        Arc::new(store.with_value_sealing(keys.clone()))
    };
    let (store, gives_up) = (open(60), open(2));
    let t = TenantId::default_tenant();
    let slow = SlowCommits::new(&schema);
    let one = store
        .put_user_connection(&t, id(), "github", &user("u"), &credential("one"), now())
        .unwrap()
        .at;
    let token = || {
        let got = store.connection_by_id(&t, &one.id).unwrap().unwrap();
        got.credential.map(|c| c.token().to_owned())
    };
    let replace = |s: &PostgresLeaseStore| {
        s.replace_connection_credential(&t, "github", &one, &credential("two"), now())
    };
    let call = slow.while_held(|pid| {
        replace(&gives_up).unwrap_err();
        assert_eq!(token().as_deref(), Some("one"));
        let (s, t, one) = (store.clone(), t.clone(), one.clone());
        let call = std::thread::spawn(move || {
            s.replace_connection_credential(&t, "github", &one, &credential("two"), now())
        });
        slow.until_it_waits(pid, 0, &call);
        call
    });
    assert_eq!(call.join().unwrap().unwrap(), ConnectionChange::Changed);
    assert_eq!(token().as_deref(), Some("two"));
}

/// Every write commits with `synchronous_commit = on`, whatever the login's default says: a
/// provider that replaced a refresh token takes the older one no more. A sign-in holds the lock
/// that puts the sign-ins of its tenant in order, and so does each deletion, which has to see what
/// a sign-in that came before it stores. A change of one row needs no lock but that row's.
#[test]
fn the_writes_are_durable_and_sign_ins_take_their_turn() {
    let Some(schema) = ready("the_writes_are_durable_and_sign_ins_take_their_turn") else {
        return;
    };
    let login = TestLogin::new(
        &schema,
        "SUPERUSER",
        &["ALTER ROLE {r} SET synchronous_commit = local"],
    );
    // Opened before the triggers of this test, which a store that opens would refuse.
    let store = sealed(PostgresLeaseStore::open(&login.config, &schema.fence).unwrap());
    schema
        .admin
        .execute_batch(
            "CREATE TABLE seen (n BIGINT GENERATED ALWAYS AS IDENTITY, what TEXT);
             CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 INSERT INTO seen (what) VALUES (TG_OP || ' ' ||
                     current_setting('synchronous_commit') || ' ' ||
                     (SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
                      AND pid = pg_backend_pid()));
                 RETURN NULL;
             END $$;
             CREATE TRIGGER note AFTER INSERT OR UPDATE OR DELETE ON user_connections
                 FOR EACH ROW EXECUTE FUNCTION note();",
        )
        .unwrap();
    let default = store
        .with_raw_tx(|tx| {
            tx.value_text("SELECT reset_val FROM pg_settings WHERE name = 'synchronous_commit'")
        })
        .unwrap();
    assert_eq!(default, "local", "the login's default");
    let t = &TenantId::default_tenant();
    let put = |provider: &str| {
        store
            .put_user_connection(t, id(), provider, &user("u"), &credential("one"), now())
            .unwrap()
            .at
    };
    let one = put("github");
    let got = store.replace_connection_credential(t, "github", &one, &credential("two"), now());
    let Ok(ConnectionChange::Done(two)) = got else {
        panic!("{got:?}");
    };
    let got = store.mark_connection_sign_in_needed(t, &two, now());
    assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
    assert!(store.delete_connection(t, &one.id).unwrap().is_some());
    let two = put("github");
    assert_eq!(delete_provider(&store, t, "github"), [two.id]);
    let three = put("github");
    let gone = store.delete_user_connections(t, &user("u")).unwrap();
    assert_eq!(ids(&gone), [three.id]);
    // One that only asks whether a write can be made writes nothing.
    store.ready_to_store_connection(t).unwrap();
    let seen = "SELECT string_agg(what, ', ' ORDER BY n) FROM seen";
    assert_eq!(
        text(&schema, seen),
        "INSERT on 1, UPDATE on 0, UPDATE on 0, DELETE on 1, INSERT on 1, DELETE on 1, \
         INSERT on 1, DELETE on 1"
    );
}

/// The migration on a schema of each earlier version that this build can still be brought to by
/// itself (the checks after a step ask for guards that version 10 completed): one new table,
/// empty, and the rows of the others kept. Users can sign in then. From the version before, no
/// table is rewritten, and a build of that version does not run on the new one.
#[test]
fn the_migration_adds_the_connections_table_and_rewrites_none() {
    let Some(base) = base("the_migration_adds_the_connections_table_and_rewrites_none") else {
        return;
    };
    const FIRST: u32 = 10;
    let schema = Schema::new(base.clone());
    let admin = &schema.admin;
    for before in FIRST..POSTGRES_SCHEMA_VERSION {
        let mut config = base.clone();
        config.schema = crate::fresh("pgconnections");
        let at = PostgresLeaseStore::migrate_to_for_tests(&config, before).unwrap();
        assert_eq!(at.version, before);
        let s = &config.schema;
        admin
            .execute_batch(&format!(
                "SET search_path = {s}; \
                 INSERT INTO leases (id, expires_at) VALUES ('l', '2030-01-01T00:00:00Z'); \
                 INSERT INTO lease_bindings (id, binding) VALUES ('l', 'b'); \
                 RESET search_path;"
            ))
            .unwrap_or_else(|e| panic!("{before}: {e}"));
        // Each table with the name of its file, which a rewrite changes.
        let files = || {
            text(
                &schema,
                &format!(
                    "SELECT string_agg(c.relname || '=' || pg_relation_filenode(c.oid), ' ' \
                     ORDER BY c.relname) FROM pg_class c WHERE c.relkind = 'r' \
                     AND c.relnamespace = '{s}'::regnamespace AND c.relname <> 'user_connections'"
                ),
            )
        };
        let old_files = files();
        let done = PostgresLeaseStore::migrate(&config).unwrap();
        assert_eq!(
            (done.version, done.migrated_from),
            (POSTGRES_SCHEMA_VERSION, Some(before))
        );
        if before + 1 == POSTGRES_SCHEMA_VERSION {
            assert_eq!(files(), old_files);
        }
        assert_eq!(
            text(
                &schema,
                &format!(
                    "SELECT (SELECT count(*) FROM {s}.user_connections) || ' ' || \
                     (SELECT string_agg(id, ',') FROM {s}.leases) || ' ' || \
                     (SELECT string_agg(binding, ',') FROM {s}.lease_bindings)"
                )
            ),
            "0 l b",
            "{before}"
        );
        assert_eq!(
            text(
                &schema,
                &format!(
                    "SELECT compatible_from::text FROM {s}.schema_migrations \
                     WHERE version = {POSTGRES_SCHEMA_VERSION}"
                )
            ),
            POSTGRES_SCHEMA_VERSION.to_string(),
            "a build of the version before is refused"
        );
        let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
        let store = sealed(PostgresLeaseStore::open(&config, &fence).expect("the store opens"));
        let t = &TenantId::default_tenant();
        store
            .put_user_connection(t, id(), "github", &user("u"), &credential("one"), now())
            .unwrap();
        assert_eq!(all(&store, t).len(), 1);
        crate::drop_schema(admin, &config);
    }
}

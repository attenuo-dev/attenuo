//! The start-up checks of plan PR 11 against a real server: the privilege check of ADR-0037
//! section 8 on real logins (`privileges::check_login`), and a pooler in transaction mode
//! refused by both pooler checks (section 9) while a session-mode pooler passes.
//!
//! The privilege tests make login roles of their own (unique names, dropped at the end) and
//! need the roles of `roles.sql`, so they run only with `ATTENUO_TEST_POSTGRES_THROWAWAY=1`.
//! The pooler test needs PgBouncer: `ATTENUO_TEST_PGBOUNCER_URL` (a database in transaction
//! mode) and `ATTENUO_TEST_PGBOUNCER_SESSION_URL` (session mode), both in front of the test
//! database, with the same login and password as `ATTENUO_TEST_POSTGRES_URL`; without them it
//! says why and passes, unless `ATTENUO_REQUIRE_PGBOUNCER=1`.

use attenuo_audit::postgres::privileges::{check_backend_pid, check_login, Login};
use attenuo_audit::{PasswordSource, PostgresConfig, PostgresLeaseStore};

use crate::audit::roles_ready;
use crate::{base, fresh, replace_user, write_secret, Schema};

pub(crate) const PGBOUNCER_ENV: &str = "ATTENUO_TEST_PGBOUNCER_URL";
const PGBOUNCER_SESSION_ENV: &str = "ATTENUO_TEST_PGBOUNCER_SESSION_URL";
pub(crate) const REQUIRE_PGBOUNCER_ENV: &str = "ATTENUO_REQUIRE_PGBOUNCER";

/// A login role made for one test, with a password in a private file; dropped with the
/// test.
pub(crate) struct TestLogin<'a> {
    schema: &'a Schema,
    name: String,
    pub(crate) config: PostgresConfig,
    _dir: tempfile::TempDir,
}

impl<'a> TestLogin<'a> {
    /// `CREATE ROLE <fresh> LOGIN ... <extra>`, then each statement of `grants` with `{r}`
    /// for the role's name and `{s}` for the schema's.
    pub(crate) fn new(schema: &'a Schema, extra: &str, grants: &[&str]) -> Self {
        let name = fresh("privtest");
        let password = fresh("pw");
        schema
            .admin
            .execute_batch(&format!(
                "CREATE ROLE {name} LOGIN {extra} PASSWORD '{password}'"
            ))
            .unwrap();
        let login = Self::adopt(schema, name, &password);
        for g in grants {
            login.sql(g);
        }
        login
    }

    fn adopt(schema: &'a Schema, name: String, password: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        write_secret(&file, password);
        let mut config = PostgresConfig::new(replace_user(&schema.config.url, &name));
        config.password = PasswordSource::File(file);
        config.schema.clone_from(&schema.config.schema);
        config.tls = schema.config.tls.clone();
        Self {
            schema,
            name,
            config,
            _dir: dir,
        }
    }

    pub(crate) fn sql(&self, stmt: &str) {
        let stmt = stmt
            .replace("{r}", &self.name)
            .replace("{s}", &self.schema.config.schema);
        let _one = shared_acls();
        self.schema.admin.execute_batch(&stmt).unwrap();
    }

    pub(crate) fn check(&self, login: Login) -> Result<Vec<String>, String> {
        check_login(&self.config, login)
            .map(|r| r.warnings)
            .map_err(|e| e.to_string())
    }
}

/// Held while a test changes the privileges of rows every test of the module shares (the
/// database `attenuo_test`, the schema `public`, a parameter): Postgres refuses two such
/// changes to one catalog row at once with "tuple concurrently updated", and the tests run on
/// parallel threads.
fn shared_acls() -> std::sync::MutexGuard<'static, ()> {
    static ACLS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ACLS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Drop for TestLogin<'_> {
    fn drop(&mut self) {
        let schema = &self.schema.config.schema;
        let _one = shared_acls();
        let _ = self.schema.admin.execute_batch(&format!(
            "REVOKE ALL ON SCHEMA {schema} FROM {r}; \
             REVOKE ALL ON SCHEMA public FROM {r}; \
             REVOKE ALL ON DATABASE {db} FROM {r}; \
             REASSIGN OWNED BY {r} TO CURRENT_USER; DROP OWNED BY {r}; DROP ROLE {r}",
            r = self.name,
            db = "attenuo_test",
        ));
    }
}

/// The schema and the roles of `roles.sql`, or `None` after saying why `test` is skipped.
fn ready(test: &str) -> Option<Schema> {
    let base = base(test)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "{test}: skipped, it makes login roles; set ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a \
             cluster made for the tests"
        );
        return None;
    }
    if !roles_ready(test, &base) {
        return None;
    }
    let schema = Schema::new(base);
    // The test's grants name the database it runs on.
    schema
        .admin
        .execute_batch(
            "DO $$ BEGIN IF current_database() <> 'attenuo_test' THEN \
             RAISE EXCEPTION 'the privilege tests expect the database attenuo_test'; END IF; END $$",
        )
        .unwrap();
    // As the migration role's schema would be: the group roles may use it, nothing more.
    let s = &schema.config.schema;
    schema
        .admin
        .execute_batch(&format!(
            "REVOKE ALL ON SCHEMA {s} FROM PUBLIC; \
             GRANT USAGE ON SCHEMA {s} TO attenuo_runtime, attenuo_prune"
        ))
        .unwrap();
    Some(schema)
}

/// A login made as `roles.sql` makes the runtime logins passes; a superuser does not.
#[test]
fn a_runtime_login_passes_and_a_superuser_is_refused() {
    let Some(schema) = ready("a_runtime_login_passes_and_a_superuser_is_refused") else {
        return;
    };
    let runtime = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    assert_eq!(runtime.check(Login::Runtime), Ok(vec![]));
    // The tests' own login is a superuser.
    let e = check_login(&schema.config, Login::Runtime)
        .unwrap_err()
        .to_string();
    assert!(e.contains("is a superuser"), "{e}");
    assert!(e.contains("[store] url"), "{e}");
}

/// Each privilege that steps around the triggers or the role split refuses the start, on its
/// own, for a login that is otherwise a plain runtime login.
#[test]
fn each_privilege_refuses_a_runtime_login() {
    let Some(schema) = ready("each_privilege_refuses_a_runtime_login") else {
        return;
    };
    let cases: &[(&str, &[&str], &str)] = &[
        ("BYPASSRLS", &[], "has BYPASSRLS"),
        ("CREATEDB", &[], "has CREATEDB"),
        ("CREATEROLE", &[], "has CREATEROLE"),
        ("", &["GRANT CREATE ON SCHEMA {s} TO {r}"], "may CREATE in"),
        (
            "",
            &["GRANT CREATE ON SCHEMA public TO {r}"],
            "may CREATE in public",
        ),
        ("", &["GRANT TEMP ON DATABASE attenuo_test TO {r}"], "TEMP"),
        ("", &["ALTER TABLE {s}.leases OWNER TO {r}"], "owns a table"),
        ("", &["ALTER SCHEMA {s} OWNER TO {r}"], "owns the schema"),
        (
            "",
            &["GRANT SET ON PARAMETER session_replication_role TO {r}"],
            "session_replication_role",
        ),
    ];
    for (attr, grants, needle) in cases {
        // Grants that need the role to exist first run after it is made.
        let login = TestLogin::new(&schema, &format!("{attr} IN ROLE attenuo_runtime"), grants);
        let e = login.check(Login::Runtime).expect_err(needle);
        assert!(e.contains(needle), "{needle}: {e}");
        // Ownership is given back before the role is dropped.
        login.sql("ALTER TABLE {s}.leases OWNER TO CURRENT_USER");
        login.sql("ALTER SCHEMA {s} OWNER TO CURRENT_USER");
    }
    // A member of the owner of a table is refused as the owner is.
    let owner = TestLogin::new(&schema, "", &[]);
    owner.sql("ALTER TABLE {s}.leases OWNER TO {r}");
    let member = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    member.sql(&format!("GRANT {} TO {}", owner.name, member.name));
    let e = member.check(Login::Runtime).unwrap_err();
    assert!(e.contains("owns a table"), "{e}");
    owner.sql("ALTER TABLE {s}.leases OWNER TO CURRENT_USER");
}

/// The prune login must be a member of `attenuo_prune`; a runtime login that is one gets a
/// warning, not a refusal.
#[test]
fn the_prune_login_needs_the_prune_role() {
    let Some(schema) = ready("the_prune_login_needs_the_prune_role") else {
        return;
    };
    let prune = TestLogin::new(&schema, "IN ROLE attenuo_prune", &[]);
    assert_eq!(prune.check(Login::Prune), Ok(vec![]));
    let runtime = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let e = runtime.check(Login::Prune).unwrap_err();
    assert!(e.contains("not a member of attenuo_prune"), "{e}");
    assert!(e.contains("[store] prune_url"), "{e}");
    let both = TestLogin::new(&schema, "IN ROLE attenuo_runtime, attenuo_prune", &[]);
    let w = both.check(Login::Runtime).unwrap();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("role split protects nothing"), "{w:?}");
}

/// The tests that use the pooler, one at a time: another test's clients change which of its
/// sessions a statement reaches.
pub(crate) fn the_pooler() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A pooler in transaction mode is refused by the store's open (the marker check) and by the
/// backend id check; the same pooler in session mode passes both.
#[test]
fn a_transaction_pooler_is_refused_and_a_session_pooler_passes() {
    let Some(base) = base("a_transaction_pooler_is_refused_and_a_session_pooler_passes") else {
        return;
    };
    let (Ok(tx_url), Ok(session_url)) = (
        std::env::var(PGBOUNCER_ENV),
        std::env::var(PGBOUNCER_SESSION_ENV),
    ) else {
        let required = std::env::var(REQUIRE_PGBOUNCER_ENV).is_ok_and(|v| v == "1");
        assert!(
            !required,
            "{REQUIRE_PGBOUNCER_ENV}=1 but {PGBOUNCER_ENV} or {PGBOUNCER_SESSION_ENV} is not set"
        );
        eprintln!(
            "a_transaction_pooler_is_refused_and_a_session_pooler_passes: skipped, \
             {PGBOUNCER_ENV} and {PGBOUNCER_SESSION_ENV} are not set"
        );
        return;
    };
    let schema = Schema::new(base);
    let _pooler = the_pooler();
    let through = |url: &str| {
        let mut c = schema.config.clone();
        c.url = url.to_owned();
        // PgBouncer listens on loopback without TLS here.
        c.tls = attenuo_audit::TlsSetting::Disable;
        c
    };
    let tx = through(&tx_url);
    let e = match PostgresLeaseStore::open(&tx, &schema.fence) {
        Ok(_) => panic!("a transaction pooler was not refused at open"),
        Err(e) => e.to_string(),
    };
    assert!(e.contains("pooler in transaction mode"), "{e}");
    let e = check_backend_pid(&tx).unwrap_err().to_string();
    assert!(e.contains("different backends"), "{e}");
    let session = through(&session_url);
    PostgresLeaseStore::open(&session, &schema.fence).expect("a session-mode pooler is kept");
    check_backend_pid(&session).expect("a session-mode pooler keeps its backend");
}

/// A role default of `synchronous_commit = local` (the runtime login may `ALTER ROLE` itself)
/// does not reach a write transaction of the pool: each one sets it back to `on`, so its
/// commit waits for the synchronous standby (finding C1).
#[test]
fn a_role_default_of_synchronous_commit_local_does_not_reach_a_write() {
    let Some(schema) = ready("a_role_default_of_synchronous_commit_local_does_not_reach_a_write")
    else {
        return;
    };
    let runtime = TestLogin::new(
        &schema,
        "IN ROLE attenuo_runtime",
        &["ALTER ROLE {r} SET synchronous_commit = local"],
    );
    let store = PostgresLeaseStore::open(&runtime.config, &schema.fence).expect("open the store");
    let setting = store
        .with_write_tx(|_, tx| tx.value_text("SELECT current_setting('synchronous_commit')"))
        .unwrap();
    assert_eq!(setting, "on");
}

/// A role default of `session_replication_role = replica` turns every ordinary trigger off,
/// the audit triggers among them, without the login having the right to `SET` it: every
/// connection of the store refuses it, and so does the start-up check. A setting for another
/// database, not in effect here, is refused by the start-up check (finding B1).
#[test]
fn a_session_replication_role_setting_is_refused() {
    let Some(schema) = ready("a_session_replication_role_setting_is_refused") else {
        return;
    };
    let replica = TestLogin::new(
        &schema,
        "IN ROLE attenuo_runtime",
        &["ALTER ROLE {r} SET session_replication_role = replica"],
    );
    let e = match PostgresLeaseStore::open(&replica.config, &schema.fence) {
        Ok(_) => panic!("a store whose login runs as replica was opened"),
        Err(e) => e.to_string(),
    };
    assert!(e.contains("session_replication_role"), "{e}");
    let e = replica.check(Login::Runtime).unwrap_err();
    assert!(e.contains("session_replication_role"), "{e}");
    let elsewhere = TestLogin::new(
        &schema,
        "IN ROLE attenuo_runtime",
        &["ALTER ROLE {r} IN DATABASE postgres SET session_replication_role = replica"],
    );
    PostgresLeaseStore::open(&elsewhere.config, &schema.fence)
        .expect("the setting is not in effect in this database");
    let e = elsewhere.check(Login::Runtime).unwrap_err();
    assert!(e.contains("setting of session_replication_role"), "{e}");
}

/// A role the login reaches only through memberships, two deep and without `INHERIT`, is
/// checked as the login is: a member may `SET ROLE` to it. A managed service's administrator
/// role is refused by its name (finding B2).
#[test]
fn a_privilege_reached_through_memberships_is_refused() {
    let Some(schema) = ready("a_privilege_reached_through_memberships_is_refused") else {
        return;
    };
    let top = TestLogin::new(&schema, "CREATEROLE", &[]);
    let mid = TestLogin::new(&schema, "", &[]);
    mid.sql(&format!(
        "GRANT {} TO {} WITH INHERIT FALSE",
        top.name, mid.name
    ));
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    assert_eq!(login.check(Login::Runtime), Ok(vec![]));
    login.sql(&format!(
        "GRANT {} TO {} WITH INHERIT FALSE",
        mid.name, login.name
    ));
    let e = login.check(Login::Runtime).unwrap_err();
    assert!(e.contains("has CREATEROLE"), "{e}");
    assert!(e.contains(&top.name), "the role is named: {e}");
    // The same reached through a role that grants CREATE on the schema.
    let creator = TestLogin::new(&schema, "", &["GRANT CREATE ON SCHEMA {s} TO {r}"]);
    let second = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    second.sql(&format!(
        "GRANT {} TO {} WITH INHERIT FALSE",
        creator.name, second.name
    ));
    let e = second.check(Login::Runtime).unwrap_err();
    assert!(e.contains("may CREATE in"), "{e}");
    // A managed service's administrator role, refused by name. Made here when the cluster
    // has none (a throwaway cluster), and dropped again.
    let made = schema
        .admin
        .execute_batch(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rds_superuser') \
             THEN CREATE ROLE rds_superuser NOLOGIN; ELSE RAISE EXCEPTION 'exists'; END IF; END $$",
        )
        .is_ok();
    let admin = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    admin.sql("GRANT rds_superuser TO {r} WITH INHERIT FALSE");
    let e = admin.check(Login::Runtime).unwrap_err();
    assert!(e.contains("administrator role rds_superuser"), "{e}");
    admin.sql("REVOKE rds_superuser FROM {r}");
    if made {
        schema
            .admin
            .execute_batch("DROP ROLE rds_superuser")
            .unwrap();
    }
}

/// A table privilege beyond the migration's grants refuses the start (finding B3): `TRIGGER`
/// on an audit table, `TRUNCATE`, `REFERENCES`, a `DELETE` the role split keeps from the
/// runtime login, a column's `UPDATE`, one on a sequence; also when reached through a
/// membership. The prune login's own grants (a column `UPDATE` among them) pass.
#[test]
fn a_table_privilege_beyond_the_grants_is_refused() {
    let Some(schema) = ready("a_table_privilege_beyond_the_grants_is_refused") else {
        return;
    };
    let cases: &[(&str, &str)] = &[
        ("GRANT TRIGGER ON {s}.audit TO {r}", "TRIGGER audit"),
        ("GRANT TRUNCATE ON {s}.leases TO {r}", "TRUNCATE leases"),
        ("GRANT REFERENCES ON {s}.audit TO {r}", "REFERENCES audit"),
        ("GRANT DELETE ON {s}.audit TO {r}", "DELETE audit"),
        (
            "GRANT UPDATE (entry_hash) ON {s}.audit TO {r}",
            "UPDATE audit(entry_hash)",
        ),
        (
            "GRANT INSERT ON {s}.budget_meta TO {r}",
            "INSERT budget_meta",
        ),
    ];
    for (grant, needle) in cases {
        let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[grant]);
        let e = login.check(Login::Runtime).expect_err(needle);
        assert!(e.contains("privileges the migration does not grant"), "{e}");
        assert!(e.contains(needle), "{needle}: {e}");
    }
    // A sequence of the schema, if it has one.
    let sequence: String = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT coalesce((SELECT c.relname::text FROM pg_class c JOIN pg_namespace n \
                 ON n.oid = c.relnamespace WHERE n.nspname = '{}' AND c.relkind = 'S' \
                 ORDER BY 1 LIMIT 1), '')",
                schema.config.schema
            ))
        })
        .unwrap();
    if !sequence.is_empty() {
        let seq = sequence;
        let grant = format!("GRANT UPDATE ON SEQUENCE {{s}}.{seq} TO {{r}}");
        let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[&grant]);
        let e = login.check(Login::Runtime).unwrap_err();
        assert!(e.contains(&format!("UPDATE {seq}")), "{e}");
    }
    // Through a membership without INHERIT, named.
    let holder = TestLogin::new(&schema, "", &["GRANT TRIGGER ON {s}.checkpoints TO {r}"]);
    let member = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    member.sql(&format!(
        "GRANT {} TO {} WITH INHERIT FALSE",
        holder.name, member.name
    ));
    let e = member.check(Login::Runtime).unwrap_err();
    assert!(e.contains("TRIGGER checkpoints"), "{e}");
    assert!(e.contains(&holder.name), "the role is named: {e}");
    // The prune login: its grants pass, a table-wide UPDATE of the anchors does not.
    let prune = TestLogin::new(&schema, "IN ROLE attenuo_prune", &[]);
    assert_eq!(prune.check(Login::Prune), Ok(vec![]));
    prune.sql("GRANT UPDATE ON {s}.audit_anchors TO {r}");
    let e = prune.check(Login::Prune).unwrap_err();
    assert!(e.contains("UPDATE audit_anchors"), "{e}");
}

/// The `tenant` column of schema 11 (ADR-0039, plan PR 3b) needs no grant of its own: a
/// runtime login made as `roles.sql` makes them passes the check, and writes, reads and
/// prunes the rows of a second tenant through the store (the first prune pass of a tenant adds
/// its row of `lease_prune_state`). A grant on the column beyond the migration's, to the
/// prune login, refuses the start, named with the column.
#[test]
fn the_tenant_column_is_covered_by_the_runtime_grants() {
    use std::sync::Arc;

    use attenuo_audit::{LeaseRegistry, RunState, StoreRetention, TenantScoped};
    use attenuo_core::{LeaseId, TenantId};
    use time::{Duration, OffsetDateTime};

    let Some(schema) = ready("the_tenant_column_is_covered_by_the_runtime_grants") else {
        return;
    };
    let runtime = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    assert_eq!(runtime.check(Login::Runtime), Ok(vec![]));
    let raw = Arc::new(PostgresLeaseStore::open(&runtime.config, &schema.fence).unwrap());
    let team_id = TenantId::parse("team-a").unwrap();
    let team = TenantScoped::new(team_id.clone(), raw.clone());
    let now = OffsetDateTime::now_utc();
    let lease = LeaseId::new("team-a-root");
    team.register(&lease, None, now + Duration::hours(1))
        .unwrap();
    assert!(team.record_session("5e55", "github", &lease, now).unwrap());
    assert!(team.is_active(&lease, now).unwrap());
    assert_eq!(team.sessions("5e55").unwrap().len(), 1);
    let default = TenantScoped::new(TenantId::default_tenant(), raw.clone());
    assert!(!default.is_active(&lease, now).unwrap());
    let (later, keep) = (now + Duration::days(400), Duration::days(1));
    let count = |sql: &str| schema.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    assert_eq!(
        raw.prune_sessions(&team_id, later, keep, 100)
            .unwrap()
            .pruned,
        1
    );
    for _ in 0..10 {
        raw.prune_leases(&team_id, later, keep, 100).unwrap();
    }
    raw.prune_run_state(&team_id, later, keep, 100).unwrap();
    raw.prune_user_windows(&team_id, later, keep, 100).unwrap();
    assert_eq!(
        count("SELECT count(*) FROM leases WHERE tenant = 'team-a'"),
        0
    );
    assert_eq!(
        count("SELECT count(*) FROM lease_prune_state WHERE tenant = 'team-a'"),
        1
    );
    let prune = TestLogin::new(&schema, "IN ROLE attenuo_prune", &[]);
    prune.sql("GRANT SELECT (tenant) ON {s}.leases TO {r}");
    let e = prune.check(Login::Prune).unwrap_err();
    assert!(e.contains("SELECT leases(tenant)"), "{e}");
}

/// Row-level security (ADR-0039 section 7): a role or database setting of `attenuo.tenant`
/// or `attenuo.scope` for the login refuses the start, and the store's open refuses a session
/// that starts with one in effect; a schema whose tenant table lost its forced row-level
/// security, or one of its policies, refuses the start of a login that is otherwise plain.
#[test]
fn row_level_security_settings_and_schema_are_checked_for_the_login() {
    let Some(schema) = ready("row_level_security_settings_and_schema_are_checked_for_the_login")
    else {
        return;
    };
    for setting in ["attenuo.tenant = 'team-a'", "attenuo.scope = 'platform'"] {
        let login = TestLogin::new(
            &schema,
            "IN ROLE attenuo_runtime",
            &[&format!("ALTER ROLE {{r}} SET {setting}")],
        );
        let e = login.check(Login::Runtime).expect_err(setting);
        assert!(
            e.contains("setting of attenuo.tenant or attenuo.scope"),
            "{setting}: {e}"
        );
        let e = match PostgresLeaseStore::open(&login.config, &schema.fence) {
            Ok(_) => panic!("a store whose sessions start with {setting} was opened"),
            Err(e) => e.to_string(),
        };
        assert!(
            e.contains("starts its sessions with attenuo.tenant or attenuo.scope"),
            "{e}"
        );
    }
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    assert_eq!(login.check(Login::Runtime), Ok(vec![]));
    for (weaken, undo, needle) in [
        (
            "ALTER TABLE {s}.approvals NO FORCE ROW LEVEL SECURITY",
            "ALTER TABLE {s}.approvals FORCE ROW LEVEL SECURITY",
            "row-level security is not forced on approvals",
        ),
        (
            "DROP POLICY tenant_rows ON {s}.user_windows",
            "CREATE POLICY tenant_rows ON {s}.user_windows AS PERMISSIVE FOR ALL TO PUBLIC \
             USING (tenant = NULLIF(current_setting('attenuo.tenant', true), '')) \
             WITH CHECK (tenant = NULLIF(current_setting('attenuo.tenant', true), ''))",
            "policy tenant_rows on user_windows is missing",
        ),
    ] {
        login.sql(weaken);
        let e = login.check(Login::Runtime).expect_err(needle);
        assert!(e.contains("row-level security of"), "{e}");
        assert!(e.contains(needle), "{e}");
        login.sql(undo);
    }
    assert_eq!(login.check(Login::Runtime), Ok(vec![]));
}

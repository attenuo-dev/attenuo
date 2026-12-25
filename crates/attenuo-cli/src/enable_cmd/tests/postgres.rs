//! The command on a Postgres schema. Needs `ATTENUO_TEST_POSTGRES_URL` (and `PGPASSWORD`), as
//! `tests/store.rs`; without it each test says why and passes, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{
    AuditChainsIn as _, ChainOptions, Fence, LeaderConfig, LeaderLease, LeaderRole, PostgresAudit,
    PostgresConfig, PostgresLeaseStore,
};

use super::*;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";

/// A schema of the test's own, dropped at its end.
pub(crate) struct Schema {
    pub(crate) argv: Vec<String>,
    pub(crate) config: PostgresConfig,
    pub(crate) handle: Option<PostgresLeaseStore>,
}

fn random() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    ring::rand::SystemRandom::new().fill(&mut b).unwrap();
    hex::encode(b)
}

/// The command's flags for a new schema name on the test database, and the config they give.
pub(crate) fn named(test: &str) -> Option<Schema> {
    let Ok(url) = std::env::var(URL_ENV) else {
        let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
        assert!(
            !required,
            "ATTENUO_REQUIRE_POSTGRES=1 but {URL_ENV} is not set"
        );
        eprintln!("{test}: skipped, {URL_ENV} is not set");
        return None;
    };
    let schema = format!("pgclienable_{}", random());
    let mut argv = vec!["--url".into(), url, "--schema".into(), schema];
    if std::env::var_os("PGPASSWORD").is_some() {
        argv.extend(["--password-env".into(), "PGPASSWORD".into()]);
    }
    argv.extend(["--operator".into(), "ops".into()]);
    let mut s = Schema {
        config: PostgresConfig::new(String::new()),
        argv,
        handle: None,
    };
    let Some(AnyStore::Postgres(pg)) = s.args(DRY).store.store() else {
        panic!("not Postgres");
    };
    s.config = crate::store_cmd::postgres_config(&pg);
    Some(s)
}

/// A migrated schema with `n` records whose node stepped down, with a record in the chain of
/// the tenant `acme` when `tenant`.
pub(crate) fn stopped(test: &str, n: usize, tenant: bool) -> Option<Schema> {
    Some(stopped_in(named(test)?, n, tenant))
}

/// [`stopped`], in the schema `s`, by the login of `s`.
fn stopped_in(mut s: Schema, n: usize, tenant: bool) -> Schema {
    PostgresLeaseStore::migrate(&s.config).unwrap();
    s.handle = Some(PostgresLeaseStore::open(&s.config, &Fence::new()).unwrap());
    let mut lease = LeaderLease::new(&s.config, LeaderConfig::new("n1")).unwrap();
    let LeaderRole::Leader { .. } = lease.try_take_over().unwrap() else {
        panic!("not leading a fresh schema");
    };
    let log = PostgresAudit::open(&s.config, &lease.fence()).unwrap();
    for i in 0..n {
        log.append(record(i)).unwrap();
    }
    if tenant {
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        log.chain_append(&acme, record(n), ChainOptions::default())
            .unwrap();
    }
    drop(log);
    lease.step_down().unwrap();
    s
}

/// A login that owns a schema and has no other right: neither a superuser nor `BYPASSRLS`, as
/// `attenuo_migrate`. The login of the tests is a superuser, whom row-level security does not
/// hold. Dropped after the schema is.
pub(crate) struct Owner {
    /// A schema of the tests' own login, to run what the owner may not.
    pub(crate) admin: Schema,
    role: String,
    /// Holds the password.
    _dir: tempfile::TempDir,
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(h) = &self.admin.handle {
            let _ = h.execute_batch(&format!("DROP OWNED BY {0}; DROP ROLE {0}", self.role));
        }
    }
}

/// [`stopped`] with `n` records in a schema of an [`Owner`], who made all that is in it. Makes a
/// login role, so only on a cluster made for the tests.
pub(crate) fn stopped_of_an_owner(test: &str, n: usize) -> Option<(Owner, Schema)> {
    let admin = stopped(test, 0, false)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!("{test}: skipped, it makes a role; set ATTENUO_TEST_POSTGRES_THROWAWAY=1");
        return None;
    }
    let (role, secret) = (format!("cli_owner_{}", random()), random());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    std::fs::write(&file, &secret).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut s = named(test)?;
    admin.sql(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{secret}' NOSUPERUSER NOCREATEDB NOCREATEROLE \
         NOBYPASSRLS; CREATE SCHEMA {} AUTHORIZATION {role}",
        s.config.schema
    ));
    let owner = Owner {
        admin,
        role,
        _dir: dir,
    };
    let (_, at) = s.argv[1].split_once('@').unwrap();
    let url = format!("postgres://{}@{at}", owner.role);
    let schema = s.config.schema.clone();
    let argv = ["--url", &url, "--schema", &schema, "--password-file"];
    s.argv = argv.map(String::from).to_vec();
    s.argv.extend([
        file.to_str().unwrap().into(),
        "--operator".into(),
        "ops".into(),
    ]);
    let Some(AnyStore::Postgres(pg)) = s.args(DRY).store.store() else {
        panic!("not Postgres");
    };
    s.config = crate::store_cmd::postgres_config(&pg);
    Some((owner, stopped_in(s, n, false)))
}

impl Schema {
    fn args(&self, more: &[&str]) -> EnableTenancyArgs {
        let mut argv: Vec<&str> = self.argv.iter().map(String::as_str).collect();
        argv.extend(more);
        args(&argv)
    }

    fn run(&self, more: &[&str]) -> Answer {
        answer(&self.args(more), NOW).unwrap()
    }

    /// Run `sql` with `{schema}` filled in, outside any transaction.
    pub(crate) fn sql(&self, sql: &str) {
        let sql = sql.replace("{schema}", &self.config.schema);
        self.handle.as_ref().unwrap().execute_batch(&sql).unwrap();
    }

    /// Every row of `audit_meta` but the clock's, and the row counts of the log and the chains.
    fn state(&self) -> String {
        self.handle
            .as_ref()
            .unwrap()
            .with_raw_tx(|tx| {
                tx.batch("SET LOCAL attenuo.scope = 'platform'")?;
                tx.value_text(
                    "SELECT (SELECT string_agg(key || '=' || value, ',' ORDER BY key) \
                     FROM audit_meta WHERE key <> 'dpop_max_iat') \
                     || ' ' || (SELECT count(*) FROM audit) \
                     || '/' || (SELECT count(*) FROM tenant_audit) \
                     || '/' || (SELECT count(*) FROM chain_meta)",
                )
            })
            .unwrap()
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        if let Some(h) = &self.handle {
            let _ = h.execute_batch(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE",
                self.config.schema
            ));
        }
    }
}

/// A dry run, a real run and a second run: each report, and what the schema holds after.
#[test]
fn a_schema_is_checked_marked_once_and_reported() {
    let Some(s) = stopped("a_schema_is_checked_marked_once_and_reported", 3, false) else {
        return;
    };
    let before = s.state();
    assert!(!before.contains("tenancy="), "{before}");
    let dry = s.run(DRY);
    assert_eq!(dry.outcome, Outcome::Ok, "{dry:?}");
    report_shape(&dry.json, false);
    assert_eq!(dry.json["state"], "not_enabled");
    assert_eq!(
        dry.json["store"],
        json!({"kind": "postgres", "schema": s.config.schema})
    );
    assert_eq!(s.state(), before, "a dry run writes nothing");
    refusal(&s.run(&[]), "not_acknowledged");
    assert_eq!(s.state(), before);

    let real = s.run(REAL);
    assert_eq!(real.outcome, Outcome::Ok, "{real:?}");
    report_shape(&real.json, true);
    assert_eq!(real.json["written"], true);
    assert_eq!(real.json["state"], "pending");
    assert_eq!(real.json["marker"]["default_head_seq"], 3);
    let after = s.state();
    assert!(after.contains("min_reader_version=2"), "{after}");
    let id = real.json["records"]["platform"]["id"].as_str().unwrap();
    assert!(after.contains("tenancy=") && after.contains(id), "{after}");

    for more in [REAL, DRY] {
        let again = s.run(more);
        assert_eq!(again.outcome, Outcome::Ok);
        report_shape(&again.json, true);
        assert_eq!(again.json["written"], false);
        assert_eq!(again.json["dry_run"], more == DRY);
        assert_eq!(again.json["marker"], real.json["marker"]);
        assert_eq!(
            again.json["checks_passed"],
            json!([
                "not_owner",
                "in_use",
                "schema_not_current",
                "import_pending"
            ])
        );
    }
    assert_eq!(s.state(), after);
}

/// Each refusal of the checks on a schema: exit status 2, its code, nothing written.
#[test]
fn a_schema_the_checks_refuse_is_left_as_it_was() {
    let test = "a_schema_the_checks_refuse_is_left_as_it_was";
    let Some(none) = named(test) else { return };
    for more in [DRY, REAL] {
        refusal(&none.run(more), "schema_not_current");
    }
    let refuses = |s: &Schema, code: &str| {
        let before = s.state();
        for more in [DRY, REAL] {
            refusal(&s.run(more), code);
        }
        assert_eq!(s.state(), before, "{code}");
    };
    refuses(&stopped(test, 1, true).unwrap(), "tenant_rows");

    let s = stopped(test, 3, false).unwrap();
    s.sql(
        "SET session_replication_role = replica; \
         UPDATE {schema}.audit SET prev_hash = entry_hash WHERE seq = 2; \
         SET session_replication_role = origin",
    );
    refuses(&s, "chain_broken");

    let s = stopped(test, 1, false).unwrap();
    s.sql(
        "INSERT INTO {schema}.audit_meta (key, value) \
         VALUES ('import_from_sqlite', '{\"state\":\"pending\"}')",
    );
    refuses(&s, "import_pending");

    let s = stopped(test, 1, false).unwrap();
    let _leads = lead_for_tests(&s.config).unwrap();
    refuses(&s, "in_use");
}

/// A login that does not own the schema is refused by name, on a dry run too. Makes a login
/// role, so only on a cluster made for the tests.
#[test]
fn a_login_that_does_not_own_the_schema_is_named() {
    let test = "a_login_that_does_not_own_the_schema_is_named";
    let Some(s) = stopped(test, 1, false) else {
        return;
    };
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!("{test}: skipped, it makes a role; set ATTENUO_TEST_POSTGRES_THROWAWAY=1");
        return;
    }
    let (role, secret) = (format!("cli_enable_{}", random()), random());
    s.sql(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{secret}'; \
         GRANT USAGE ON SCHEMA {{schema}} TO {role}"
    ));
    let before = s.state();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    std::fs::write(&file, &secret).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (_, at) = s.argv[1].split_once('@').unwrap();
    let url = format!("postgres://{role}@{at}");
    let answers = [DRY, REAL].map(|more| {
        let mut argv = vec![
            "--url",
            &url,
            "--schema",
            &s.config.schema,
            "--password-file",
            file.to_str().unwrap(),
            "--operator",
            "ops",
        ];
        argv.extend(more);
        answer(&args(&argv), NOW)
    });
    s.sql(&format!(
        "REVOKE USAGE ON SCHEMA {{schema}} FROM {role}; DROP ROLE {role}"
    ));
    for a in answers {
        let a = a.unwrap();
        refusal(&a, "not_owner");
        assert!(text(&a).contains(&role), "{a:?}");
        assert!(!text(&a).contains(&secret));
    }
    assert_eq!(s.state(), before);
}

/// A commit that fails is exit status 4 and says to run the command again, which then marks
/// the schema.
#[test]
fn a_commit_not_confirmed_is_run_again() {
    let Some(s) = stopped("a_commit_not_confirmed_is_run_again", 1, false) else {
        return;
    };
    // A deferred trigger runs at the commit, after every statement passed.
    s.sql(
        "CREATE FUNCTION {schema}.fail_commit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'the commit fails'; END $$; \
         CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON {schema}.audit_meta \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {schema}.fail_commit()",
    );
    let a = s.run(REAL);
    assert_eq!(a.outcome, Outcome::Exit(4), "{a:?}");
    assert_eq!(members(&a.json), ["not_confirmed", "ok"]);
    assert!(text(&a).contains("run this command again"), "{a:?}");
    s.sql("DROP TRIGGER fail_commit ON {schema}.audit_meta");
    let again = s.run(REAL);
    assert_eq!(again.outcome, Outcome::Ok, "{again:?}");
    assert_eq!(again.json["written"], true);
}

/// A database that does not answer is exit status 1, and names the schema.
#[test]
fn a_database_that_does_not_answer_is_an_error() {
    let a = args(&[
        "--url",
        "postgres://attenuo@127.0.0.1:1/none",
        "--schema",
        "s1",
        "--operator",
        "ops",
        "--dry-run",
    ]);
    let e = format!("{:#}", answer(&a, NOW).unwrap_err());
    assert!(
        e.starts_with("turning tenancy on for the schema s1: "),
        "{e}"
    );
}

/// `store activate-format 2`, in a build that reads format 2: refused with exit status 1 and
/// the command that activates it while the schema has no marker, no change after it.
#[test]
fn activate_format_2_needs_the_marker() {
    let Some(s) = stopped("activate_format_2_needs_the_marker", 1, false) else {
        return;
    };
    attenuo_audit::read_as_tenancy_build_for_tests(&s.config.schema);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let activate = || {
        // The connection flags, without `--operator ops`.
        let connect = s.argv[..s.argv.len() - 2].iter().map(String::as_str);
        let argv = [
            "attenuo",
            "store",
            "activate-format",
            "--reader-version",
            "2",
        ];
        let Command::Store(cmd) = Cli::try_parse_from(argv.into_iter().chain(connect))
            .unwrap()
            .command
        else {
            panic!("another command");
        };
        runtime.block_on(crate::store_cmd::run(cmd, true))
    };
    let before = s.state();
    let e = format!("{:#}", activate().unwrap_err());
    assert!(e.contains("`attenuo store enable-tenancy`"), "{e}");
    assert_eq!(s.state(), before);
    assert_eq!(s.run(REAL).outcome, Outcome::Ok);
    let marked = s.state();
    assert_eq!(activate().unwrap(), Outcome::Ok);
    assert_eq!(s.state(), marked);
}

//! The command into a Postgres schema. Needs `ATTENUO_TEST_POSTGRES_URL` (and `PGPASSWORD`),
//! as `tests/store.rs`; without it each test says why and passes, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{
    Fence, LeaderConfig, LeaderLease, LeaderRole, PostgresAudit, PostgresConfig, PostgresLeaseStore,
};

use super::*;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";

/// A schema of the test's own with tenancy on and no node, dropped at its end.
struct Schema {
    place: Place,
    config: PostgresConfig,
    handle: PostgresLeaseStore,
}

fn random() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    ring::rand::SystemRandom::new().fill(&mut b).unwrap();
    hex::encode(b)
}

fn enabled(test: &str) -> Option<Schema> {
    let Ok(url) = std::env::var(URL_ENV) else {
        let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
        assert!(
            !required,
            "ATTENUO_REQUIRE_POSTGRES=1 but {URL_ENV} is not set"
        );
        eprintln!("{test}: skipped, {URL_ENV} is not set");
        return None;
    };
    let schema = format!("pgcliimport_{}", random());
    let mut target = vec!["--url".into(), url, "--schema".into(), schema.clone()];
    if std::env::var_os("PGPASSWORD").is_some() {
        target.extend(["--password-env".into(), "PGPASSWORD".into()]);
    }
    // The servers log in as another role, so their URL is not the command's.
    let store = format!(
        "[store]\nbackend = \"postgres\"\nurl = \"postgres://attenuo_app@db.internal/attenuo\"\n\
         schema = \"{schema}\""
    );
    let place = Place::new(|_| target, |_| store);
    let Some(AnyStore::Postgres(pg)) = place.args(&[]).target.store() else {
        panic!("not Postgres");
    };
    let config = crate::store_cmd::postgres_config(&pg);
    PostgresLeaseStore::migrate(&config).unwrap();
    let handle = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
    let s = Schema {
        place,
        config,
        handle,
    };
    s.lead(|log| {
        log.append(record(9)).unwrap();
    });
    let ask = attenuo_audit::EnableCommand {
        operator: "ops".into(),
        dry_run: false,
        at: NOW,
    };
    attenuo_audit::postgres::enable_tenancy(&s.config, &ask).unwrap();
    attenuo_audit::read_as_tenancy_build_for_tests(&s.config.schema);
    s.lead(|log| s.place.enable(log));
    Some(s)
}

impl Schema {
    /// Run `f` on the store as a node that leads it, then step down.
    fn lead(&self, f: impl FnOnce(&PostgresAudit)) {
        let mut lease = LeaderLease::new(&self.config, LeaderConfig::new("n1")).unwrap();
        let LeaderRole::Leader { .. } = lease.try_take_over().unwrap() else {
            panic!("not leading");
        };
        let log = PostgresAudit::open(&self.config, &lease.fence())
            .unwrap()
            .with_checkpointing(self.place.issuer.detached_signer(), 1000);
        f(&log);
        drop(log);
        lease.step_down().unwrap();
    }

    /// Run `sql` with `{schema}` filled in, outside any transaction.
    fn sql(&self, sql: &str) {
        let sql = sql.replace("{schema}", &self.config.schema);
        self.handle.execute_batch(&sql).unwrap();
    }

    /// Every row of `audit_meta` but the clock's, and what the schema holds of `gamma`.
    fn state(&self) -> String {
        self.handle
            .with_raw_tx(|tx| {
                tx.batch("SET LOCAL attenuo.scope = 'platform'")?;
                tx.value_text(
                    "SELECT (SELECT string_agg(key || '=' || value, ',' ORDER BY key) \
                     FROM audit_meta WHERE key <> 'dpop_max_iat') \
                     || ' ' || (SELECT count(*) FROM audit) \
                     || '/' || (SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma') \
                     || '/' || (SELECT count(*) FROM chain_meta)",
                )
            })
            .unwrap()
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let _ = self.handle.execute_batch(&format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.config.schema
        ));
    }
}

#[test]
fn a_file_is_imported_into_a_schema_once_and_its_lines_pin_it() {
    let Some(s) = enabled("a_file_is_imported_into_a_schema_once_and_its_lines_pin_it") else {
        return;
    };
    let store = json!({"kind": "postgres", "schema": s.config.schema});
    let real = checked_imported_once_and_reported(&s.place, &store, || s.state());
    assert!(s.state().contains("tenant_import:gamma="));
    s.lead(|log| the_lines_printed_pin_the_import(&s.place, &real, log));
}

/// Each refusal of a schema: exit status 2, its code, nothing written.
#[test]
fn a_schema_the_checks_refuse_is_left_as_it_was() {
    let Some(s) = enabled("a_schema_the_checks_refuse_is_left_as_it_was") else {
        return;
    };
    let before = s.state();
    let refuses = |code: &str| {
        for more in [&[][..], &["--dry-run"]] {
            refusal(&s.place.run(more), code);
        }
        assert_eq!(s.state(), before, "{code}");
    };
    let leads = lead_for_tests(&s.config).unwrap();
    refuses(codes::IN_USE);
    drop(leads);
    s.sql("UPDATE {schema}.cluster_lease SET lease_until = now() - interval '1 second'");
    let lock = attenuo_audit::postgres::migrate_lock_id_for_tests(&s.config.schema);
    s.handle
        .with_raw_tx(|tx| {
            tx.value_text(&format!("SELECT pg_advisory_xact_lock({lock})::text"))?;
            refuses(codes::IN_USE);
            Ok(())
        })
        .unwrap();

    // A config of servers on a SQLite file, and one of another schema.
    let config = s.place.root.join("attenuo.toml");
    let good = std::fs::read_to_string(&config).unwrap();
    let (head, rest) = good.split_once("[store]").unwrap();
    let (_, tenancy) = rest.split_once("[tenancy]").unwrap();
    std::fs::write(&config, format!("{head}[tenancy]{tenancy}")).unwrap();
    refuses(CONFIG_INVALID);
    std::fs::write(&config, good.replace(&s.config.schema, "another")).unwrap();
    let a = s.place.run(&["--dry-run"]);
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    let w = a.json["warnings"][0].as_str().unwrap();
    assert!(w.contains("[store] schema is another"), "{w}");
}

/// A commit that fails is exit status 4 and says to run the command again, which then
/// imports.
#[test]
fn a_commit_not_confirmed_is_run_again() {
    let Some(s) = enabled("a_commit_not_confirmed_is_run_again") else {
        return;
    };
    // A deferred foreign key is checked at the commit, after every statement passed.
    s.sql(
        "CREATE TABLE {schema}.parent (id TEXT PRIMARY KEY); \
         ALTER TABLE {schema}.audit_meta ADD CONSTRAINT fail_commit FOREIGN KEY (key) \
         REFERENCES {schema}.parent (id) DEFERRABLE INITIALLY DEFERRED NOT VALID",
    );
    let a = s.place.run(&[]);
    assert_eq!(a.outcome, Outcome::Exit(4), "{a:?}");
    assert!(text(&a).contains("run this command again"), "{a:?}");
    s.sql("ALTER TABLE {schema}.audit_meta DROP CONSTRAINT fail_commit");
    assert_eq!(s.place.run(&[]).json["written"], true);
}

/// A database that does not answer is exit status 1, and names the schema.
#[test]
fn a_database_that_does_not_answer_is_an_error() {
    let place = Place::new(
        |_| {
            [
                "--url",
                "postgres://attenuo@127.0.0.1:1/none",
                "--schema",
                "s1",
            ]
            .map(str::to_owned)
            .to_vec()
        },
        |_| "[store]\nbackend = \"postgres\"\nurl = \"postgres://u@h/d\"\nschema = \"s1\"".into(),
    );
    let e = format!("{:#}", place.try_run(&[], &["--dry-run"]).unwrap_err());
    assert!(e.contains("into the schema s1: "), "{e}");
}

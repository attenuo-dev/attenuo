//! The sinks of a sealed chain on a Postgres store: the checks of the parent module, for the
//! default chain and a tenant's.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`:
//! without it these tests print why and pass, unless `ATTENUO_REQUIRE_POSTGRES=1`.

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{Fence, PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore};

use super::*;

/// A schema of its own, dropped at the end of the test.
struct Schema {
    config: PostgresConfig,
    /// The owner's handle, outside the fence the log acts under.
    admin: PostgresLeaseStore,
}

impl Schema {
    fn new(mut config: PostgresConfig) -> Self {
        config.schema = format!("pgexport_{}", uuid::Uuid::new_v4().simple());
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Self { config, admin }
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let drop = format!("DROP SCHEMA {} CASCADE", self.config.schema);
        if let Err(e) = self.admin.execute_batch(&drop) {
            eprintln!("the schema {} is left: {e}", self.config.schema);
        }
    }
}

/// The test database; `None` (after saying why) without one.
fn database(test: &str) -> Option<PostgresConfig> {
    let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_URL") else {
        let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
        assert!(!required, "ATTENUO_TEST_POSTGRES_URL is not set");
        eprintln!("{test}: skipped, ATTENUO_TEST_POSTGRES_URL is not set");
        return None;
    };
    let mut config = PostgresConfig::new(url);
    if std::env::var_os("PGPASSWORD").is_some() {
        config.password = PasswordSource::Env("PGPASSWORD".into());
    }
    Some(config)
}

impl Bed<PostgresAudit> {
    fn on(config: &PostgresConfig) -> Self {
        let schema = Schema::new(config.clone());
        let gate = "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'";
        schema.admin.execute_batch(gate).unwrap();
        attenuo_audit::read_as_sealed_build_for_tests(&schema.config.schema);
        let fence = lead_for_tests(&schema.config).expect("lead it");
        let log = Arc::new(PostgresAudit::open(&schema.config, &fence).unwrap());
        let of: Arc<dyn ChainKeyRecords> = log.clone();
        let rows = PostgresLeaseStore::open(&schema.config, &fence).unwrap();
        let sealing = TestRecordSealing::new(&[dt(), acme()], &rows, Arc::downgrade(&of));
        log.set_record_sealing(sealing.clone()).unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            log,
            sealing,
            metrics: Metrics::new(),
            held: Mutex::default(),
            _schema: Some(Box::new(schema)),
        }
    }
}

#[tokio::test]
async fn each_content_shows_a_sealed_record_as_it_says_on_postgres() {
    let test = "each_content_shows_a_sealed_record_as_it_says_on_postgres";
    let Some(config) = database(test) else {
        return;
    };
    each_content_is_shown(&Bed::on(&config)).await;
}

#[tokio::test]
async fn a_sink_waits_for_a_key_that_cannot_be_had_on_postgres() {
    let test = "a_sink_waits_for_a_key_that_cannot_be_had_on_postgres";
    let Some(config) = database(test) else {
        return;
    };
    a_sink_waits(|| Bed::on(&config)).await;
}

#[tokio::test]
async fn a_record_that_never_opens_goes_out_unopened_on_postgres() {
    let test = "a_record_that_never_opens_goes_out_unopened_on_postgres";
    let Some(config) = database(test) else {
        return;
    };
    goes_out_unopened(|| Bed::on(&config)).await;
}

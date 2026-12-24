//! The Postgres backend of the suite: every case of [`CASES`] on a Postgres database (PR 5 of
//! the ADR-0037 plan).
//!
//! With the crate's `postgres` feature, [`availability`] builds the factory
//! ([`Postgres`](crate::factory::Postgres)) from [`URL_ENV`], with the password from
//! `PGPASSWORD` when it is set: [`Availability::Ready`], or [`Availability::Unreachable`] when
//! it cannot connect. Every case then runs on it, with its skips taken from `skips.rs` like any
//! backend's. Without the feature it answers [`Availability::NotBuilt`].
//!
//! `ATTENUO_REQUIRE_POSTGRES=1` (the `test-postgres-conformance` CI job, `just test-postgres`) makes an
//! unreachable database, or a build without the backend, a failure instead of a skip with a
//! hint, so that CI cannot pass with the Postgres cases quietly not run.

use std::ffi::OsStr;

use crate::factory::Factory;
use crate::{run, CASES};

/// The variable that requires the Postgres cases to run.
pub const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";

/// The variable that names the database the Postgres cases use (a `postgres://` URL).
pub const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";

/// Whether the Postgres cases can run here.
pub enum Availability {
    /// This build has no Postgres backend.
    NotBuilt,
    /// The backend is built, but the database cannot be reached; the text says why.
    Unreachable(String),
    /// The backend is built and connected.
    Ready(Box<dyn Factory>),
}

/// Whether the Postgres cases can run here.
pub fn availability() -> Availability {
    #[cfg(feature = "postgres")]
    {
        match std::env::var(URL_ENV) {
            Err(_) => Availability::Unreachable(format!("{URL_ENV} is not set")),
            Ok(url) => match crate::factory::Postgres::connect(&url) {
                Ok(f) => Availability::Ready(Box::new(f)),
                Err(e) => Availability::Unreachable(e),
            },
        }
    }
    #[cfg(not(feature = "postgres"))]
    {
        Availability::NotBuilt
    }
}

/// The Postgres factory for a test outside the case list (`differences.rs`), or `None` after
/// printing why it does not run, as [`postgres_backend`] decides.
pub fn factory_or_skip(test: &str) -> Option<Box<dyn Factory>> {
    match decide(availability(), required()) {
        Plan::Run(f) => Some(f),
        Plan::Skip(why) => {
            eprintln!("{test}: {why}");
            None
        }
        Plan::Fail(e) => panic!("{e}"),
    }
}

/// What [`postgres_backend`] does.
pub enum Plan {
    /// Run every case on this factory.
    Run(Box<dyn Factory>),
    /// Run nothing, and print why.
    Skip(String),
    /// Fail, with the reason.
    Fail(String),
}

/// What to do with `availability` when `required` is set (or not).
fn decide(availability: Availability, required: bool) -> Plan {
    match availability {
        Availability::Ready(f) => Plan::Run(f),
        // A build without the crate's `postgres` feature: a required run fails, or the
        // `test-postgres-conformance` job would pass with no Postgres case run if its command lost the
        // feature.
        Availability::NotBuilt if required => Plan::Fail(format!(
            "{REQUIRE_ENV}=1 but this build has no Postgres backend: build the tests with \
             `--features postgres`"
        )),
        Availability::NotBuilt => Plan::Skip(
            "conformance: 0 Postgres cases run: this build has no Postgres backend (build the \
             tests with `--features postgres`)"
                .into(),
        ),
        Availability::Unreachable(why) if required => Plan::Fail(format!(
            "{REQUIRE_ENV}=1 but the Postgres database cannot be reached ({why}); set \
             {URL_ENV} to a database the tests may use"
        )),
        Availability::Unreachable(why) => Plan::Skip(format!(
            "conformance: Postgres cases skipped: the database cannot be reached ({why}). Run \
             `just test-postgres` with {URL_ENV} set to run them."
        )),
    }
}

/// Whether the Postgres cases are required: [`REQUIRE_ENV`] unset or empty means no, `1`
/// means yes, and anything else (`true`, `yes`, `0`, or a value that is not UTF-8) is refused,
/// so that a value meant to require them can never be read as not required.
fn required_from(value: Option<&OsStr>) -> Result<bool, String> {
    match value.map(|v| (v, v.to_str())) {
        None | Some((_, Some(""))) => Ok(false),
        Some((_, Some("1"))) => Ok(true),
        Some((other, _)) => Err(format!(
            "{REQUIRE_ENV}={other:?}: set it to 1 to require the Postgres cases, or leave it unset"
        )),
    }
}

fn required() -> bool {
    let value = std::env::var_os(REQUIRE_ENV);
    required_from(value.as_deref()).unwrap_or_else(|e| panic!("{e}"))
}

/// Every case on Postgres, when the backend exists and its database can be reached.
#[test]
fn postgres_backend() {
    let Some(f) = factory_or_skip("conformance") else {
        return;
    };
    run_every_case(&*f);
}

/// Every case on Postgres again, with every value sealed under customer-held keys
/// ([`Sealed`](crate::factory::Sealed)).
#[test]
fn postgres_backend_sealed() {
    let Some(f) = factory_or_skip("conformance, sealed") else {
        return;
    };
    run_every_case(&crate::factory::Sealed(&*f));
}

/// Run every case on `f`, whatever the others do; every failure is named at the end. Every
/// case runs twice, as on the other backends (`main.rs`): for the default tenant, then for
/// another tenant while the default tenant of the same schema holds rows of its own
/// (`factory::OtherTenant`).
fn run_every_case(f: &dyn Factory) {
    let mut failed = Vec::new();
    let other = crate::factory::OtherTenant(f);
    let runs: [(&str, &dyn Factory); 2] = [("default", f), ("other tenant", &other)];
    for (tenant, factory) in runs {
        for case in CASES {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(factory, case)));
            if outcome.is_err() {
                failed.push(format!("{} ({tenant})", case.name));
            }
        }
    }
    eprintln!(
        "conformance: {} Postgres cases run, {} failed",
        2 * CASES.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "Postgres cases failed: {failed:?}");
}

/// The rule [`postgres_backend`] applies: required and unreachable fails, not required and
/// unreachable skips; a build without the backend skips unless required.
#[test]
fn an_unreachable_database_fails_only_when_required() {
    let unreachable = || Availability::Unreachable("connection refused".into());
    let Plan::Fail(err) = decide(unreachable(), true) else {
        panic!("required and unreachable must fail")
    };
    assert!(err.contains("ATTENUO_REQUIRE_POSTGRES=1"), "{err}");
    assert!(err.contains("connection refused"), "{err}");
    assert!(
        matches!(decide(unreachable(), false), Plan::Skip(why) if why.contains("connection refused"))
    );
    assert!(matches!(
        decide(Availability::NotBuilt, false),
        Plan::Skip(_)
    ));
    let ready = decide(Availability::Ready(Box::new(crate::factory::Memory)), true);
    assert!(matches!(ready, Plan::Run(f) if f.name() == "memory"));
}

/// A required run in a build without the Postgres backend fails, naming the feature, so the
/// `test-postgres-conformance` job cannot pass with no Postgres case run if its command loses
/// `--features postgres`.
#[test]
fn not_built_plus_required_fails() {
    let Plan::Fail(err) = decide(Availability::NotBuilt, true) else {
        panic!("a required run with no backend built must fail")
    };
    assert!(err.contains(REQUIRE_ENV), "{err}");
    assert!(err.contains("--features postgres"), "{err}");
}

/// Only `1` requires the Postgres cases; unset or empty does not; any other value, UTF-8 or
/// not, is refused.
#[test]
fn require_env_accepts_only_1() {
    assert_eq!(required_from(None), Ok(false));
    assert_eq!(required_from(Some(OsStr::new(""))), Ok(false));
    assert_eq!(required_from(Some(OsStr::new("1"))), Ok(true));
    for v in ["true", "yes", "0", " 1", "TRUE"] {
        let err = required_from(Some(OsStr::new(v))).unwrap_err();
        assert!(err.contains(REQUIRE_ENV), "{err}");
    }
    // A value that is not UTF-8 is refused too, never read as unset.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let err = required_from(Some(OsStr::from_bytes(b"1\xff"))).unwrap_err();
        assert!(err.contains(REQUIRE_ENV), "{err}");
    }
}

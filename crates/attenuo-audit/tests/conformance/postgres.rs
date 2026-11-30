//! The Postgres backend of the suite: every case of [`CASES`] on a Postgres database, once the
//! backend exists (PR 5 of the ADR-0037 plan).
//!
//! Today this build has no Postgres backend, so [`availability`] answers
//! [`Availability::NotBuilt`] and [`postgres_backend`] runs no case and says so. PR 5 only has
//! to make [`availability`] build its factory (behind the crate's `postgres` feature) from
//! [`URL_ENV`]: answer [`Availability::Ready`] with it, or [`Availability::Unreachable`] when
//! it cannot connect. Every case then runs on it, with its skips taken from `skips.rs` like
//! any backend's.
//!
//! `ATTENUO_REQUIRE_POSTGRES=1` (the `test-postgres` CI job, `just test-postgres`) makes an
//! unreachable database a failure instead of a skip with a hint, so that CI cannot pass
//! with the Postgres cases quietly not run.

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

/// Whether the Postgres cases can run here. PR 5 builds the factory here.
pub fn availability() -> Availability {
    Availability::NotBuilt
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
        Availability::NotBuilt => Plan::Skip(format!(
            "conformance: 0 Postgres cases run: this build has no Postgres backend (it comes in \
             PR 5 of the ADR-0037 plan){}",
            if required {
                format!("; {REQUIRE_ENV}=1 has no backend to require yet")
            } else {
                String::new()
            }
        )),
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

fn required() -> bool {
    std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1")
}

/// Every case on Postgres, when the backend exists and its database can be reached. Each
/// case runs whatever the others do, and every failure is named at the end.
#[test]
fn postgres_backend() {
    let f = match decide(availability(), required()) {
        Plan::Run(f) => f,
        Plan::Skip(why) => {
            eprintln!("{why}");
            return;
        }
        Plan::Fail(e) => panic!("{e}"),
    };
    let mut failed = Vec::new();
    for case in CASES {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&*f, case)));
        if outcome.is_err() {
            failed.push(case.name);
        }
    }
    eprintln!(
        "conformance: {} Postgres cases run, {} failed",
        CASES.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "Postgres cases failed: {failed:?}");
}

/// The rule [`postgres_backend`] applies: required and unreachable fails, not required and
/// unreachable skips, no backend in the build runs nothing either way.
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
    assert!(
        matches!(decide(Availability::NotBuilt, true), Plan::Skip(why) if why.contains("no backend to require"))
    );
    assert!(matches!(
        decide(Availability::NotBuilt, false),
        Plan::Skip(_)
    ));
    let ready = decide(Availability::Ready(Box::new(crate::factory::Memory)), true);
    assert!(matches!(ready, Plan::Run(f) if f.name() == "memory"));
}

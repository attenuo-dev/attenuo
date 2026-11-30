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
        // TRAP for PR 5: today no build has a Postgres backend, so a required run with none
        // built can only skip. Once the backend exists, `NotBuilt` means a build without its
        // feature, and a required run must then fail (`Plan::Fail`), or the `test-postgres`
        // job passes with no Postgres case run if its command loses the feature.
        // `not_built_plus_required_must_fail_once_a_factory_exists` pins today's answer and
        // must be flipped with it.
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
    assert!(matches!(
        decide(Availability::NotBuilt, false),
        Plan::Skip(_)
    ));
    let ready = decide(Availability::Ready(Box::new(crate::factory::Memory)), true);
    assert!(matches!(ready, Plan::Run(f) if f.name() == "memory"));
}

/// Today's answer for a required run in a build with no Postgres backend: skip, saying so,
/// because no build has one yet.
///
/// PR 5 MUST FLIP THIS: once the backend exists, a required run in a build without it must
/// fail (`Plan::Fail`), or the `test-postgres` job passes with no Postgres case run. Change
/// `decide` and this test together, and rename the test to say what it then asserts.
#[test]
fn not_built_plus_required_must_fail_once_a_factory_exists() {
    let plan = decide(Availability::NotBuilt, true);
    assert!(
        matches!(&plan, Plan::Skip(why) if why.contains("no backend to require yet")),
        "a required run with no backend built is a skip until PR 5, and a failure after it"
    );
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

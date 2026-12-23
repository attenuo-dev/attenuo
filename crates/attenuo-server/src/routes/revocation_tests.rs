//! What [`super::record_revocation`] answers and logs when the unit of a revocation fails, on
//! a unit of the SQLite store and a fake of the Postgres store's pending records: no store of
//! a server under test seals values on Postgres.

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use attenuo_audit::{
    Approval, Approver, AuditEntry, AuditError, CommitFault, LeaseRegistry, LeaseSelector,
    PendingRecords, Recorded, RecordedChanges, SealingFault, SelectorRevocation,
};
use attenuo_core::{DecisionRecord, LeaseId};
use serde_json::json;
use time::OffsetDateTime;

use super::record_revocation;
use crate::{AppState, Config};

/// The pending records of a store on which the wait for the drain finds nothing yet.
struct Pending;

impl PendingRecords for Pending {
    fn revoke_recorded(
        &self,
        _: &LeaseId,
        _: &str,
        _: OffsetDateTime,
        _: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        unreachable!("the test's `again` answers")
    }
    fn revoke_selected_recorded(
        &self,
        _: &LeaseSelector,
        _: &str,
        _: OffsetDateTime,
        _: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError> {
        unreachable!("the test's `again` answers")
    }
    fn refund_recorded(
        &self,
        _: &str,
        _: OffsetDateTime,
        _: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        unreachable!("no refund here")
    }
    fn grant_approval_recorded(
        &self,
        _: &str,
        _: &Approver,
        _: OffsetDateTime,
        _: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError> {
        unreachable!("no approval here")
    }
    fn pending_records(&self) -> Result<u64, AuditError> {
        Ok(1)
    }
    fn wait_recorded(
        &self,
        _: &str,
        _: std::time::Duration,
    ) -> Result<Option<AuditEntry>, AuditError> {
        Ok(None)
    }
}

type Leases = Vec<&'static str>;

/// The leases the answer names, or the error, and what was logged.
type Answer = (Result<Leases, AuditError>, String);

/// Record the revocation of `first` by a unit that fails, having written something when
/// `applied`; then `again` with a pending record and, when that fails, `plain`.
fn revoke(
    applied: bool,
    again: Result<Leases, AuditError>,
    plain: Result<Leases, AuditError>,
) -> Answer {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = ":memory:".into();
    let state = AppState::from_config(&cfg).unwrap();
    let now = state.now();
    let tenant = state.tenants().default_tenant();
    let lease = LeaseId("first".into());
    let expires = now + time::Duration::hours(1);
    tenant
        .stores
        .leases
        .register(&lease, None, expires)
        .unwrap();
    let unit = tenant.stores.recorded.begin_change();
    if applied {
        unit.revoke(&lease, "left", now).unwrap();
    }
    state
        .unscoped_audit()
        .fail_next_commit(CommitFault::AutoRolledBack, true);
    let (again, plain) = (Cell::new(Some(again)), Cell::new(Some(plain)));
    logged(|| {
        record_revocation(
            &state,
            Some(&Pending),
            &crate::takeover::who(),
            unit,
            vec!["first"],
            &|v: &Leases| {
                let leases = v.iter().map(|l| LeaseId((*l).into())).collect();
                (leases, json!({"revoked": v}), v.len() as u64)
            },
            &|_, record| {
                let value = again.take().expect("asked once")?;
                let record_id = record(&value).id.to_string();
                Ok(Recorded { value, record_id })
            },
            |a, b| [a, b].concat(),
            &|| plain.take().expect("asked once"),
            now,
        )
        .map(|(v, ..)| v)
    })
}

/// What `f` logs, as text.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // A dispatcher that lives as long as the process keeps tracing's cached interest in these
    // events when another test drops its own.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

fn no_key() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "the key service does not answer".into(),
    }
}

const NOT_COMMITTED: &str = "did not commit";

/// The leases of a first try that committed, or may have, are in the answer of the second try,
/// which does not name them itself, and nothing says that the first try did not commit.
#[test]
fn what_a_first_try_revoked_is_in_the_answer_of_the_second() {
    let (answer, log) = revoke(true, Ok(vec!["second"]), Ok(vec![]));
    assert_eq!(answer.unwrap(), ["first", "second"]);
    assert!(log.contains("committed, or may have"), "{log}");
    assert!(!log.contains(NOT_COMMITTED), "{log}");

    // Without a write there is nothing to join: the second try names every lease.
    let (answer, log) = revoke(false, Ok(vec!["first", "second"]), Ok(vec![]));
    assert_eq!(answer.unwrap(), ["first", "second"]);
    assert!(log.contains(NOT_COMMITTED), "{log}");
}

/// So they are when the second try fails and the revocation is made with no record: the answer
/// names them, and so does the line with the record that could not be written.
#[test]
fn what_a_first_try_revoked_is_in_the_answer_of_a_revocation_with_no_record() {
    let locked = || AuditError::Storage("the database is locked".into());
    let (answer, log) = revoke(true, Err(locked()), Ok(vec!["third"]));
    assert_eq!(answer.unwrap(), ["first", "third"]);
    let line = log
        .lines()
        .find(|l| l.contains("was not audited"))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains(r#"{"revoked":["first","third"]}"#), "{line}");

    let (answer, _) = revoke(false, Err(locked()), Ok(vec!["first", "third"]));
    assert_eq!(answer.unwrap(), ["first", "third"]);
}

/// When every try fails, the error says whether one of them revoked leases, or may have.
#[test]
fn a_revocation_whose_tries_all_fail_says_whether_one_of_them_revoked() {
    let in_part = |applied, again| {
        let (answer, _) = revoke(applied, Err(again), Err(no_key()));
        match answer.unwrap_err() {
            AuditError::RevokedInPart(e) => {
                assert!(matches!(*e, AuditError::Sealing { .. }), "{e}");
                true
            }
            AuditError::Sealing { .. } => false,
            e => panic!("{e}"),
        }
    };
    assert!(!in_part(false, no_key()), "no try revoked anything");
    assert!(in_part(true, no_key()), "the unit did");
    assert!(in_part(false, no_key().after_a_revocation()), "the second");
    let unknown = AuditError::OutcomeUnknown { found: false };
    assert!(in_part(false, unknown), "the second may have");
}

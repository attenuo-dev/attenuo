//! What a store must do once the values of its tenants are sealed (ADR-0040 section 6), beyond
//! answering every case of the suite as before (the `*_sealed` runs of `main.rs`). Each test
//! here changes the stored rows, or the keys, behind the store, on SQLite on a file and on
//! Postgres:
//!
//! - `cells.rs`: every sealed column, moved, changed, cleared and read with no keys; and no
//!   content in clear anywhere in the database;
//! - `keys.rs`: lookups across index keys, and revocations by user while a key is made;
//! - `outage.rs`: what a store does when the key service does not answer, and that it holds
//!   no lock while it asks;
//! - `console.rs`: the console's sessions, which are the platform's rows, in all of these;
//! - `connections.rs`: the connections of users, which are stored sealed or not at all, in all
//!   of these;
//! - `hmac.rs`: the run-limit keys of `budget_meta`, which are the store's own;
//! - `views.rs`: a revoked lease shown while the key of its reason cannot be used;
//! - `takes.rs`: approvals that change after a store opened them, and the keys of a change
//!   unit whose transaction is open.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    Approval, ApprovalLabel, ApprovalMethod, ApprovalState, ApprovalTake, Approver, AuditError,
    ConsoleLimits, ConsoleSession, ConsoleSessionStore, ConsoleSignIn, Holder, HopLimit,
    IssuedLease, NewNotice, SealingFault, SessionPut,
};
use attenuo_core::{LeaseId, Limits, TenantId, UntrustedArg, UntrustedKind};
use serde_json::{json, Map, Value};
use time::macros::datetime;
use time::Duration;

use crate::common::{chain, t0};
use crate::factory::{Db, Factory, Options, OTHER_TENANT};

/// Each test on both backends that keep their rows in a database others can open.
macro_rules! on_both {
    ($($test:ident),* $(,)?) => {
        mod sqlite {
            $(#[test]
            fn $test() {
                super::$test(&crate::factory::Sqlite);
            })*
        }
        #[cfg(feature = "postgres")]
        mod postgres {
            $(#[test]
            fn $test() {
                if let Some(f) = crate::postgres::factory_or_skip(stringify!($test)) {
                    super::$test(&*f);
                }
            })*
        }
    };
}

mod cells;
mod connections;
mod console;
mod hmac;
mod keys;
mod outage;
mod takes;
mod views;

/// The time of the console's calls, in Unix seconds.
const NOW: i64 = 1_800_000_000;

const LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 50,
    max_sessions_per_subject: 3,
};

/// The console's sessions of `db`, the platform's rows whichever tenant it is for.
fn sessions(db: &Db) -> &dyn ConsoleSessionStore {
    &*db.raw
}

/// A new sign-in in progress, as its callback brings it back.
fn sign_in(s: &dyn ConsoleSessionStore) -> ConsoleSignIn {
    static STARTED: AtomicU32 = AtomicU32::new(0);
    let mut state_sha256 = [0x51; 32];
    state_sha256[..4].copy_from_slice(&STARTED.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    ConsoleSignIn {
        state_sha256,
        started_at: NOW,
        counters: s.console_sign_in_counters().unwrap(),
    }
}

/// The user, issuer, call hash and texts of a [`Mark`] all hold its name, so that each value
/// can be told from every other one in the rows.
#[derive(Clone, Copy)]
struct Mark(&'static str);

impl Mark {
    fn of(self, what: &str) -> String {
        format!("MARK-{}-{what}", self.0)
    }

    fn root(self) -> LeaseId {
        LeaseId::new(format!("root-{}", self.0))
    }

    fn hop(self) -> LeaseId {
        LeaseId::new(format!("hop-{}", self.0))
    }

    fn issued(self) -> IssuedLease {
        IssuedLease::new(
            self.root(),
            None,
            t0() + Duration::hours(1),
            "binding",
            self.of("issuer"),
            self.of("subject"),
        )
    }

    fn approval(self) -> Approval {
        let hash = self.0.bytes().fold(7_u64, |h, b| h * 31 + u64::from(b));
        Approval {
            id: format!("00000000-0000-4000-8000-{hash:012}"),
            chain_id: self.root(),
            lease: self.hop(),
            call_hash: self.of("call-hash"),
            server: self.of("server"),
            tool: self.of("tool"),
            arguments: json!({ "text": self.of("arguments") }),
            labels: vec![ApprovalLabel {
                source: self.of("labels"),
                seq: 4,
            }],
            untrusted_args: vec![UntrustedArg {
                arg: self.of("untrusted-args"),
                seq: Some(4),
                kind: UntrustedKind::Leaf,
            }],
            untrusted_args_left_out: 2,
            index_incomplete: true,
            decision_id: format!("d-{}", self.0),
            chain: chain(&self.of("chain"), ("l1", "l2")),
            created_at: t0(),
            expires_at: t0() + Duration::minutes(30),
            state: ApprovalState::Pending,
            approver: None,
            decided_at: None,
            consumed_by: None,
            jkt: None,
            x5t_s256: None,
        }
    }

    fn approver(self) -> Approver {
        Approver {
            subject: self.of("approver"),
            method: ApprovalMethod::IdToken,
        }
    }

    fn hop_limits(self) -> Vec<HopLimit> {
        vec![HopLimit {
            cap: 0,
            server: self.of("limits"),
            tool: "t".into(),
            limits: Limits::default().with_calls(3),
        }]
    }

    fn claims(self) -> Map<String, Value> {
        Map::from_iter([("groups".to_owned(), json!([self.of("claims")]))])
    }

    /// The mark's console session. Its issuer stays clear, and names its row here.
    fn session(self) -> ConsoleSession {
        let id = self.0.as_bytes()[0];
        ConsoleSession {
            id_sha256: [id; 32],
            issuer: self.of("console-issuer"),
            subject: self.of("console-subject"),
            display: self.of("display"),
            claims: self.claims(),
            role: "admin".into(),
            csrf_sha256: [0xc5; 32],
            auth_time: Some(NOW - 5),
            acr: Some("urn:test:mfa".into()),
            created_at: NOW,
            last_seen: NOW,
            expires_at: NOW + 8 * 3600,
            external_id: None,
            client_id: None,
        }
    }

    /// Sign the mark in to the console, by its callback.
    fn sign_in(self, db: &Db) {
        let s = sessions(db);
        let state = sign_in(s);
        let put = s.console_finish_sign_in(&state, &self.session(), None, &LIMITS, NOW);
        assert_eq!(put.unwrap(), SessionPut::Created { ended: 0 });
    }

    fn event(self) -> String {
        format!("event-{}", self.0)
    }

    fn body(self) -> Vec<u8> {
        json!({ "text": self.of("body") }).to_string().into_bytes()
    }

    fn notice<'a>(event_id: &'a str, body: &'a [u8]) -> NewNotice<'a> {
        NewNotice {
            event_id,
            kind: "approval.pending",
            approval_id: "a-1",
            body,
        }
    }

    /// The two leases of the mark's run, the first with its user.
    fn issue(self, db: &Db) {
        db.leases.register_issued(&self.issued()).unwrap();
        let mut hop = self.issued();
        hop.lease = self.hop();
        hop.parent = Some(self.root());
        db.leases.register_issued(&hop).unwrap();
    }

    fn insert_notice(self, db: &Db) -> Result<Option<i64>, AuditError> {
        let (event, body) = (self.event(), self.body());
        db.outbox().outbox_insert(Self::notice(&event, &body), t0())
    }

    fn write_approval_granted(self, db: &Db) {
        let a = self.approval();
        assert!(db.leases.create_approval(&a).unwrap().1);
        db.leases
            .decide_approval(&a.id, true, &self.approver(), t0())
            .unwrap();
    }

    /// One value in every sealed column: the tenant's ([`write_run`](Self::write_run)), and a
    /// console session.
    fn write_all(self, db: &Db) {
        self.write_run(db);
        self.sign_in(db);
    }

    /// One value in every sealed column of a tenant's rows: a run of two leases, its granted
    /// approval, its hop limits, a notice, and the run revoked.
    fn write_run(self, db: &Db) {
        self.issue(db);
        self.write_approval_granted(db);
        db.leases
            .record_hop_limits(&self.root(), &self.hop_limits())
            .unwrap();
        assert!(self.insert_notice(db).unwrap().is_some());
        db.leases
            .revoke(&self.root(), &self.of("reason"), t0())
            .unwrap();
    }

    /// A take of the mark's approval by its hop.
    fn take(self, db: &Db) -> Result<ApprovalTake, AuditError> {
        db.leases.take_approval(
            &self.root(),
            &self.hop(),
            &self.of("call-hash"),
            Holder::NONE,
            "d-take",
            t0(),
        )
    }
}

/// A database whose tenants, and platform, are all encrypted, and their keys.
struct Bed<'a> {
    f: &'a dyn Factory,
    keys: Arc<TestSealing>,
    db: Db,
}

impl<'a> Bed<'a> {
    fn new(f: &'a dyn Factory) -> Self {
        Self::with(f, Options::default())
    }

    fn with(f: &'a dyn Factory, opts: Options) -> Self {
        let keys = Arc::new(TestSealing::default());
        let db = f.open_with(Options {
            sealing: Some(keys.clone()),
            ..opts
        });
        Self { f, keys, db }
    }

    /// Every value of every tenant and of the platform is sealed from now on.
    fn all_sealed(&self) {
        let other = TenantId::parse(OTHER_TENANT).unwrap();
        for t in [TenantId::default_tenant(), TenantId::platform(), other] {
            self.db
                .raw
                .set_values_sealed_at_for_tests(&t, Some(datetime!(2026-12-01 00:00 UTC)))
                .unwrap();
        }
    }

    /// The text of `sql`, or an empty one.
    fn text(&self, sql: &str) -> String {
        self.f.value(&self.db, sql).unwrap_or_default()
    }

    /// The state of the mark's approval as stored, or an empty text when there is none.
    fn state(&self, m: Mark) -> String {
        self.text(&format!(
            "SELECT state FROM approvals WHERE id = '{}'",
            m.approval().id
        ))
    }

    /// How many rows `table` has.
    fn count(&self, table: &str) -> String {
        self.text(&format!("SELECT CAST(count(*) AS TEXT) FROM {table}"))
    }

    /// How many of the mark's two leases are revoked.
    fn revoked(&self, m: Mark) -> String {
        self.text(&format!(
            "SELECT CAST(count(*) AS TEXT) FROM leases WHERE revoked_at IS NOT NULL \
             AND id IN ('{}', '{}')",
            m.root().0,
            m.hop().0
        ))
    }
}

impl Drop for Bed<'_> {
    /// A hook can hold a handle on the store, whose keys hold the hook.
    fn drop(&mut self) {
        self.keys.no_hook();
    }
}

/// Run `f` on a thread of its own and wait for it: a call it makes that waits for a lock the
/// caller holds fails here, and does not hang the test.
fn elsewhere(f: impl FnOnce() -> Result<(), AuditError> + Send + 'static) -> Result<(), String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    match rx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("no answer: a lock is held".into()),
    }
}

/// Whether `r` is refused for what the stored value is.
fn is_refused<T>(r: &Result<T, AuditError>) -> bool {
    matches!(
        r,
        Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            ..
        })
    )
}

/// The error of a revocation by user that had revoked leases and then failed: `None` for any
/// other answer.
fn in_part<T>(r: Result<T, AuditError>) -> Option<AuditError> {
    match r {
        Err(AuditError::RevokedInPart { error, .. }) => Some(*error),
        _ => None,
    }
}

/// Whether `r` failed because the key service did not answer.
fn is_unavailable<T>(r: &Result<T, AuditError>) -> bool {
    matches!(
        r,
        Err(AuditError::Sealing {
            kind: SealingFault::Unavailable,
            ..
        })
    )
}

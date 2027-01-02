//! The leader fence (ADR-0037 section 2; plan PR 7a): one node leads, a standby takes over
//! once the leader's lease runs out by the database's clock, and a node that no longer leads
//! can neither write nor make an enforcement read, even before it notices. Each test runs on a
//! schema of its own; none sleeps: a waiter is shown waiting (`wait_blocked`), and a takeover
//! is polled for with a deadline.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditEntry, AuditError,
    AuditExportCursors, AuditLog, AuditRetention, AuditSink, ChainOptions, ChangeUnit,
    ConnectionRef, ConsoleAccountStore, ConsoleLimits, ConsoleSession, ConsoleSessionStore,
    DelegatedKeysIn, EntryFilter, ExportProgress, ExportSinkSpec, ExportStart, Fence, Holder,
    HopLimit, IssuedLease, KeyHistoryIn, LeaderConfig, LeaderLease, LeaderRole, LeaseRegistry,
    LeaseSelector, LeaseTree, NewNotice, NodeMarker, NoticeOutbox, Order, PendingRecords,
    PlanBound, PostgresConfig, PostgresLeaseStore, RecordFilter, RecordedChanges, ReplayStore,
    RunLabel, RunLimits, RunState, StoreRetention, UserConnectionsIn, GENESIS_HASH,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::{
    Charge, Decision, LeaseId, LimitKind, Limits, RecordKind, TenantId, WindowCharge, WindowKind,
    WindowMeasure,
};
use serde_json::json;

use crate::audit::{forged_row, issuer, keys, limits, now, prune_record, roles_ready, signed};
use crate::common::connections::{credential, id, user};
use crate::common::{chain, record};
use crate::{base, eventually, fresh, hold, sqlstate, wait_blocked, Schema};

/// A migrated schema that nobody leads yet (epoch 0, the lease run out), with a handle that
/// runs SQL outside the fence (`execute_batch`: one implicit transaction per call, as the
/// superuser of the tests). Dropped at the end of the test.
pub(crate) struct Bare {
    pub(crate) config: PostgresConfig,
    pub(crate) admin: PostgresLeaseStore,
}

impl Bare {
    pub(crate) fn new(test: &str) -> Option<Self> {
        let mut config = base(test)?;
        config.schema = fresh("pgcluster");
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Some(Self { config, admin })
    }

    pub(crate) fn lease(
        &self,
        name: &str,
        ttl_ms: u64,
        every_ms: u64,
        margin_ms: u64,
    ) -> LeaderLease {
        let mut c = LeaderConfig::new(name);
        c.ttl = Duration::from_millis(ttl_ms);
        c.renew_every = Duration::from_millis(every_ms);
        c.margin = Duration::from_millis(margin_ms);
        LeaderLease::new(&self.config, c).expect("a lease holder")
    }

    /// A store of this schema that acts on `fence`.
    pub(crate) fn store(&self, fence: &Fence) -> PostgresLeaseStore {
        PostgresLeaseStore::open(&self.config, fence).expect("open the store")
    }

    /// A fence that acts on `epoch` with no time limit (a node whose clock stopped).
    pub(crate) fn pinned(epoch: u64) -> Fence {
        let f = Fence::new();
        f.pin_for_tests(epoch);
        f
    }

    /// Whether both rows name `node` at `epoch` (read outside the fence).
    pub(crate) fn rows_are(&self, node: &str, epoch: i64) -> bool {
        self.sql(&format!(
            "DO $$ BEGIN IF (SELECT count(*) FROM cluster_epoch e, cluster_lease l \
             WHERE e.node_id = '{node}' AND l.node_id = '{node}' AND e.epoch = {epoch} \
             AND l.epoch = {epoch}) <> 1 THEN RAISE EXCEPTION 'other rows'; END IF; END $$"
        ))
        .is_ok()
    }

    /// Whether the epoch row names `epoch`.
    pub(crate) fn epoch_is(&self, epoch: i64) -> bool {
        self.sql(&format!(
            "DO $$ BEGIN IF (SELECT epoch FROM cluster_epoch) <> {epoch} \
             THEN RAISE EXCEPTION 'another epoch'; END IF; END $$"
        ))
        .is_ok()
    }

    /// Run the lease out now, as a release by its holder would: the shape the triggers let
    /// the runtime role write too (a renewal that keeps node and epoch).
    pub(crate) fn run_out(&self) {
        self.admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
    }

    pub(crate) fn sql(&self, sql: &str) -> Result<(), AuditError> {
        self.admin.execute_batch(sql)
    }

    /// The one text `sql` answers, read outside the fence.
    pub(crate) fn text(&self, sql: &str) -> String {
        self.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap()
    }

    /// The one `bigint` value `sql` answers, read outside the fence.
    pub(crate) fn value(&self, sql: &str) -> i64 {
        self.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap()
    }
}

impl Drop for Bare {
    fn drop(&mut self) {
        crate::drop_schema(&self.admin, &self.config);
    }
}

pub(crate) fn leader(epoch: u64) -> LeaderRole {
    LeaderRole::Leader { epoch }
}

/// The fence's refusal: `(true, epoch)` for [`AuditError::LeaderFenced`] (a write), `(false,
/// epoch)` for [`AuditError::NotLeader`] (a read), `None` for any other answer.
pub(crate) fn fenced<T>(r: &Result<T, AuditError>) -> Option<(bool, Option<u64>)> {
    match r {
        Err(AuditError::LeaderFenced { epoch }) => Some((true, *epoch)),
        Err(AuditError::NotLeader { epoch }) => Some((false, *epoch)),
        _ => None,
    }
}

pub(crate) fn resources_row(id: &str) -> String {
    format!("INSERT INTO lease_resources (id, resources) VALUES ('{id}', '[\"{id}\"]')")
}

/// Two nodes on one database: one takes the lease, the other stays a standby that names it,
/// also when both try at the same moment; the epoch row names the leader at epoch 1.
#[test]
fn only_one_node_leads() {
    let Some(db) = Bare::new("only_one_node_leads") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert!(!a.fence().is_leading() && !b.fence().is_leading());
    let start = Arc::new(Barrier::new(2));
    let (ra, rb) = std::thread::scope(|s| {
        let (a, b, start) = (&mut a, &mut b, &start);
        let ta = s.spawn(move || {
            start.wait();
            a.try_take_over().unwrap()
        });
        let tb = s.spawn(move || {
            start.wait();
            b.try_take_over().unwrap()
        });
        (ta.join().unwrap(), tb.join().unwrap())
    });
    let (win, lose, lost) = match (&ra, &rb) {
        (LeaderRole::Leader { .. }, _) => (&mut a, &mut b, rb.clone()),
        _ => (&mut b, &mut a, ra.clone()),
    };
    assert_eq!(
        lost,
        LeaderRole::Standby {
            leader: Some(win.node_id().to_string()),
            epoch: 1
        },
        "{ra:?} {rb:?}"
    );
    assert_eq!(win.fence().epoch(), Some(1));
    assert_eq!(lose.fence().epoch(), None);
    assert_eq!(win.tick().unwrap(), leader(1));
    assert!(matches!(
        lose.tick().unwrap(),
        LeaderRole::Standby { epoch: 1, .. }
    ));
    assert!(db.rows_are(win.node_id(), 1));
    // The loser's stores are refused before they reach the database.
    let r = db.store(&lose.fence()).bind(&LeaseId::new("x"), "b");
    assert_eq!(fenced(&r), Some((true, None)), "{r:?}");
    db.store(&win.fence())
        .register(&LeaseId::new("x"), None, now())
        .unwrap();
}

/// The leader's connection dies and it renews no more: the standby, ticking all along, is a
/// standby naming the leader until the lease runs out by the database's clock, then takes it
/// over within the TTL and one renewal. By then the old leader has fenced itself, and its
/// next tick finds it a standby.
#[test]
fn a_dead_leader_is_taken_over_within_the_ttl() {
    let Some(db) = Bare::new("a_dead_leader_is_taken_over_within_the_ttl") else {
        return;
    };
    let ttl = Duration::from_millis(2_000);
    let mut a = db.lease("a", 2_000, 200, 500);
    let mut b = db.lease("b", 2_000, 200, 500);
    assert_eq!(a.tick().unwrap(), leader(1));
    assert_eq!(a.tick().unwrap(), leader(1));
    let pid = a.backend_pid().unwrap();
    // The time the lease has left by the database's clock, read between two instants of
    // this process: the takeover is checked against it, not against a margin of our own.
    let t0 = Instant::now();
    let left_ms = db.value(
        "SELECT floor(extract(epoch FROM lease_until - clock_timestamp()) * 1000)::bigint \
         FROM cluster_lease",
    );
    let t1 = Instant::now();
    let left = |extra: u64| Duration::from_millis(u64::try_from(left_ms).unwrap() + extra);
    assert!(left(0) <= ttl, "{left_ms} ms left");
    db.sql(&format!("SELECT pg_terminate_backend({pid})"))
        .unwrap();
    let a_fence = a.fence();
    let mut standby_ticks = 0;
    let mut took = None;
    // The standby's timer, as fast as the test polls: tick until it leads, 30 s at most.
    let ticked = eventually(|| {
        let start = Instant::now();
        let role = b.tick().unwrap();
        let end = Instant::now();
        match role {
            LeaderRole::Leader { epoch } => {
                took = Some((epoch, end));
                true
            }
            LeaderRole::Standby { leader, epoch } => {
                assert_eq!((leader.as_deref(), epoch), (Some(a.node_id()), 1));
                // A tick that began after the lease ran out takes it over: one that is still
                // a standby began before (`t1` is after the read; the ceiling of the time).
                assert!(
                    start < t1 + left(1),
                    "a standby tick began {:?} after the lease ran out",
                    start.duration_since(t1 + left(1))
                );
                standby_ticks += 1;
                false
            }
        }
    });
    assert!(ticked, "never taken over");
    let took = took.unwrap();
    assert_eq!(took.0, 2);
    assert!(standby_ticks > 0);
    // Not before the lease ran out: the takeover ended after the time left (`t0` is before
    // the read; the floor of the time).
    assert!(
        took.1.duration_since(t0) > left(0),
        "taken over {:?} after the read, with {left_ms} ms left",
        took.1.duration_since(t0)
    );
    assert!(!a_fence.is_leading(), "the old leader did not fence itself");
    assert_eq!(b.fence().epoch(), Some(2));
    // Its first tick may find its connection gone (not renewed); the next one, on a new
    // connection, finds the lease taken.
    let first = a.tick();
    assert!(!a.fence().is_leading());
    let role = match first {
        Ok(role) => role,
        Err(_) => a.tick().unwrap(),
    };
    assert_eq!(
        role,
        LeaderRole::Standby {
            leader: Some(b.node_id().to_string()),
            epoch: 2
        }
    );
    assert_eq!(a.fence().epoch(), None);
}

/// A node deposed while it believes it leads (its lease taken over while its clock stopped):
/// the database refuses its enforcement read with `NotLeader` and its write with
/// `LeaderFenced`, at the epoch it held, and its fence holds no epoch afterwards. The new
/// leader writes.
#[test]
fn a_deposed_leader_is_refused_before_it_notices() {
    let Some(db) = Bare::new("a_deposed_leader_is_refused_before_it_notices") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let sa = db.store(&a.fence());
    let lease = LeaseId::new("l1");
    sa.register(&lease, None, now() + time::Duration::hours(1))
        .unwrap();
    db.run_out();
    assert_eq!(b.tick().unwrap(), leader(2));
    // A's fence still acts: it has not ticked since.
    assert_eq!(a.fence().epoch(), Some(1));
    let r = sa.is_active(&lease, now());
    assert_eq!(fenced(&r), Some((false, Some(1))), "{r:?}");
    assert_eq!(a.fence().epoch(), None, "the refusal deposes the fence");
    // The same once more with the clock stopped: the database refuses the write.
    a.fence().pin_for_tests(1);
    let r = sa.revoke(&lease, "late", now());
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    a.fence().pin_for_tests(1);
    let r = sa.check_all(&[&lease], now());
    assert_eq!(fenced(&r), Some((false, Some(1))), "{r:?}");
    let sb = db.store(&b.fence());
    assert!(
        sb.is_active(&lease, now()).unwrap(),
        "A's revocation went nowhere"
    );
    assert_eq!(sb.revoke(&lease, "b", now()).unwrap(), 1);
}

/// A write that passed the fence before a takeover commits, and the takeover waits for it:
/// the epoch is raised only after. A write of the old epoch after it is refused.
#[test]
fn a_write_in_flight_commits_before_the_takeover() {
    let Some(db) = Bare::new("a_write_in_flight_commits_before_the_takeover") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let sa = db.store(&Bare::pinned(1));
    std::thread::scope(|s| {
        let held = hold(s, &sa, resources_row("held"), true);
        db.run_out();
        let takeover = s.spawn(|| b.try_take_over());
        assert!(
            wait_blocked(&db.admin, held.pid, 1, || takeover.is_finished()),
            "the takeover did not wait for the write in flight"
        );
        assert!(db.epoch_is(1), "the epoch moved under a write in flight");
        held.finish();
        assert_eq!(takeover.join().unwrap().unwrap(), leader(2));
    });
    let sb = db.store(&b.fence());
    assert_eq!(
        sb.resources(&LeaseId::new("held")).unwrap(),
        vec!["held".to_string()]
    );
    let r = sa.record_resources(&LeaseId::new("late"), &["late".into()]);
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
}

/// A renewal touches only the lease row: a long write holding the epoch `FOR SHARE` does not
/// delay it.
#[test]
fn a_long_write_does_not_delay_a_renewal() {
    let Some(db) = Bare::new("a_long_write_does_not_delay_a_renewal") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let sa = db.store(&Bare::pinned(1));
    std::thread::scope(|s| {
        let held = hold(s, &sa, resources_row("long"), true);
        let before = a.last_renewed().unwrap();
        let t = Instant::now();
        assert_eq!(a.renew().unwrap(), Some(1));
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "the renewal waited {:?}",
            t.elapsed()
        );
        assert!(a.last_renewed().unwrap() > before);
        held.finish();
    });
}

/// A renewal that is not confirmed does not count: the server's `WARNING` with the commit
/// (as a commit not replicated to a synchronous standby gets), and a lock wait past its
/// timeout or deadline. The fence keeps its old end; a later renewal resumes.
#[test]
fn an_unconfirmed_renewal_does_not_count() {
    let Some(db) = Bare::new("an_unconfirmed_renewal_does_not_count") else {
        return;
    };
    let mut a = db.lease("a", 2_000, 200, 500);
    assert_eq!(a.tick().unwrap(), leader(1));
    let first = a.last_renewed().unwrap();
    a.warn_on_next_transaction();
    let err = a.renew().unwrap_err();
    assert!(err.to_string().contains("warning"), "{err}");
    assert_eq!(a.last_renewed(), Some(first));
    assert_eq!(a.renew().unwrap(), Some(1));
    let second = a.last_renewed().unwrap();
    assert!(second > first);
    // The lease row locked by another transaction: the renewal gives up at its lock timeout.
    let sa = db.store(&Bare::pinned(1));
    std::thread::scope(|s| {
        let held = hold(
            s,
            &sa,
            "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        // The server's lock or statement timeout, or the tick's own deadline: whichever ends
        // the wait first, the renewal is not confirmed.
        assert!(a.renew().is_err());
        assert_eq!(a.last_renewed(), Some(second));
        held.finish();
    });
    assert_eq!(a.renew().unwrap(), Some(1));
    assert!(a.last_renewed().unwrap() > second);
}

/// A renewal whose connection dies while it waits is not confirmed either; the next one, on
/// a new connection, is.
#[test]
fn a_renewal_cut_off_does_not_count() {
    let Some(db) = Bare::new("a_renewal_cut_off_does_not_count") else {
        return;
    };
    let mut a = db.lease("a", 20_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let first = a.last_renewed().unwrap();
    let pid = a.backend_pid().unwrap();
    let sa = db.store(&Bare::pinned(1));
    std::thread::scope(|s| {
        let held = hold(
            s,
            &sa,
            "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        let renewal = s.spawn(|| {
            let r = a.renew();
            (r, a.last_renewed())
        });
        assert!(
            wait_blocked(&db.admin, held.pid, 1, || renewal.is_finished()),
            "the renewal did not wait for the row"
        );
        db.sql(&format!("SELECT pg_terminate_backend({pid})"))
            .unwrap();
        let (r, last) = renewal.join().unwrap();
        assert!(r.is_err(), "{r:?}");
        assert_eq!(last, Some(first));
        held.finish();
    });
    assert_eq!(a.renew().unwrap(), Some(1));
    assert!(a.last_renewed().unwrap() > first);
}

/// A leader that steps down stops acting at once and lets the lease go: a standby takes over
/// at its next tick, without waiting for the TTL.
#[test]
fn a_leader_that_steps_down_is_taken_over_at_once() {
    let Some(db) = Bare::new("a_leader_that_steps_down_is_taken_over_at_once") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    assert!(matches!(b.tick().unwrap(), LeaderRole::Standby { .. }));
    a.step_down().unwrap();
    assert!(!a.fence().is_leading());
    assert_eq!(b.tick().unwrap(), leader(2));
}

/// The runtime role (which renews and takes the lease over itself) cannot bend the two rows:
/// no row added, removed or emptied, the epoch never lowered nor raised without a takeover,
/// no takeover of a lease that has not run out in a single update, no lease past 60 seconds,
/// no epoch skipped, and the two rows agree at every commit. It can release a live lease and
/// take it in one transaction, as its holder may: `cluster_rules` shows that this still waits
/// for every write of the old epoch. A real takeover by the same role goes through. The prune
/// role can change neither row and can lock the epoch row only `FOR SHARE`, through
/// `cluster_fence`. The triggers that a missing grant already covers are shown as the
/// superuser.
#[test]
fn the_runtime_role_cannot_forge_the_epoch_or_the_lease() {
    const TEST: &str = "the_runtime_role_cannot_forge_the_epoch_or_the_lease";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let db = Bare::new(TEST).unwrap();
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let me = a.node_id().to_string();
    let runtime = |stmt: &str| db.sql(&format!("SET LOCAL ROLE attenuo_runtime; {stmt}"));
    let prune = |stmt: &str| db.sql(&format!("SET LOCAL ROLE attenuo_prune; {stmt}"));
    let only_updated = "the leader rows are only updated";
    for table in ["cluster_epoch", "cluster_lease"] {
        // No grant to add, remove or empty a row; and the superuser, standing in for a
        // grant made by mistake, is refused by the triggers.
        for stmt in [
            format!("INSERT INTO {table} (id, node_id, epoch) VALUES (2, 'x', 5)"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
        ] {
            refused(runtime(&stmt), "42501", "");
            refused(db.sql(&stmt), "P0001", only_updated);
        }
        refused(
            runtime(&format!("ALTER TABLE {table} DISABLE TRIGGER USER")),
            "42501",
            "",
        );
    }
    refused(
        runtime("SET LOCAL session_replication_role = replica"),
        "42501",
        "",
    );
    let takeover_only = "moves only by a takeover";
    refused(
        runtime("UPDATE cluster_epoch SET epoch = 0"),
        "P0001",
        takeover_only,
    );
    refused(
        runtime(&format!(
            "UPDATE cluster_epoch SET epoch = 2, node_id = '{me}'"
        )),
        "P0001",
        takeover_only,
    );
    refused(
        runtime("UPDATE cluster_epoch SET epoch = 2, node_id = 'evil'"),
        "P0001",
        takeover_only,
    );
    refused(
        runtime("UPDATE cluster_epoch SET node_id = 'evil'"),
        "P0001",
        takeover_only,
    );
    // A live lease is not taken by one update, with or without the epoch.
    let live = "has not run out";
    refused(
        runtime(
            "UPDATE cluster_lease SET node_id = 'evil', epoch = 2, \
             lease_until = now() + interval '10 seconds'",
        ),
        "P0001",
        live,
    );
    refused(
        runtime(
            "UPDATE cluster_lease SET node_id = 'evil', epoch = 2, \
             lease_until = now() + interval '10 seconds'; \
             UPDATE cluster_epoch SET epoch = 2, node_id = 'evil'",
        ),
        "P0001",
        live,
    );
    let sixty = "at most 60 seconds";
    refused(
        runtime("UPDATE cluster_lease SET lease_until = 'infinity'"),
        "P0001",
        sixty,
    );
    refused(
        runtime("UPDATE cluster_lease SET lease_until = now() + interval '61 seconds'"),
        "P0001",
        sixty,
    );
    refused(
        runtime("UPDATE cluster_lease SET node_id = NULL"),
        "P0001",
        sixty,
    );
    let by_one = "raises the leader lease's epoch by one";
    // Another node at the same epoch is a takeover, refused at once (not only by the check
    // at commit that the two rows agree).
    refused(
        runtime("UPDATE cluster_lease SET node_id = 'evil'"),
        "P0001",
        by_one,
    );
    // Run out (a release keeps node and epoch: the runtime role may write it).
    runtime("UPDATE cluster_lease SET lease_until = '-infinity'").unwrap();
    refused(
        runtime("UPDATE cluster_lease SET node_id = 'evil', lease_until = now()"),
        "P0001",
        by_one,
    );
    refused(
        runtime("UPDATE cluster_lease SET node_id = 'evil', epoch = 3, lease_until = now()"),
        "P0001",
        by_one,
    );
    refused(
        runtime("UPDATE cluster_lease SET node_id = 'evil', epoch = 0, lease_until = now()"),
        "P0001",
        by_one,
    );
    // The lease taken twice in one transaction (the first taker lets it go at once): the
    // epoch still moves by one only.
    refused(
        runtime(
            "UPDATE cluster_lease SET node_id = 'evil', epoch = 2, lease_until = '-infinity'; \
             UPDATE cluster_lease SET node_id = 'evil2', epoch = 3, lease_until = now(); \
             UPDATE cluster_epoch SET epoch = 3, node_id = 'evil2'",
        ),
        "P0001",
        takeover_only,
    );
    // The lease taken without the epoch, or the epoch raised to another node: not at commit.
    let agree = "name another node or epoch at commit";
    refused(
        runtime("UPDATE cluster_lease SET node_id = 'evil', epoch = 2, lease_until = now()"),
        "P0001",
        agree,
    );
    refused(
        runtime(
            "UPDATE cluster_lease SET node_id = 'evil', epoch = 2, lease_until = '-infinity'; \
             UPDATE cluster_epoch SET epoch = 2, node_id = 'evil'; \
             UPDATE cluster_lease SET node_id = 'other', epoch = 3, lease_until = now()",
        ),
        "P0001",
        agree,
    );
    // The prune role: no grant on the lease, and no `UPDATE` grant on the epoch, so no row
    // lock of its own on it either (`FOR UPDATE` would stop every writer). The fence's share
    // lock it takes through `cluster_fence`, which runs as the schema's owner.
    refused(
        prune("UPDATE cluster_lease SET lease_until = '-infinity'"),
        "42501",
        "",
    );
    for stmt in [
        "UPDATE cluster_epoch SET epoch = epoch + 1",
        "UPDATE cluster_epoch SET node_id = 'evil'",
        "SELECT 1 FROM cluster_epoch WHERE id = 1 FOR UPDATE",
        "SELECT 1 FROM cluster_epoch WHERE id = 1 FOR NO KEY UPDATE",
        "SELECT 1 FROM cluster_epoch WHERE id = 1 FOR SHARE",
        "SELECT 1 FROM cluster_epoch WHERE id = 1 FOR KEY SHARE",
        "LOCK TABLE cluster_epoch IN ACCESS EXCLUSIVE MODE",
    ] {
        refused(prune(stmt), "42501", "table cluster_epoch");
    }
    prune("SELECT cluster_fence(1)").unwrap();
    prune(
        "DO $$ BEGIN IF NOT cluster_fence(1) OR cluster_fence(2) THEN \
         RAISE EXCEPTION 'the fence answers wrong'; END IF; END $$",
    )
    .unwrap();
    assert!(db.rows_are(&me, 1));
    // An audit row of the epoch, then a takeover in the same transaction: the takeover is
    // refused, as the transaction moved the audit head (`cluster_rules` has the variants).
    refused(
        runtime(&format!(
            "{}; UPDATE audit_head SET seq = 1, epoch = 1, entry_hash = (SELECT entry_hash \
             FROM audit WHERE seq = 1) WHERE id = 1; \
             UPDATE cluster_lease SET node_id = 'other', epoch = 2, lease_until = now(); \
             UPDATE cluster_epoch SET epoch = 2, node_id = 'other'",
            forged_row(1, &format!("'{GENESIS_HASH}'"), "r1", r#"{"id":"r1"}"#, "1")
        )),
        "P0001",
        "no takeover in a transaction that moved the audit head",
    );
    // A real takeover, by the same role, goes through.
    runtime(
        "UPDATE cluster_lease SET node_id = 'other', epoch = 2, \
         lease_until = now() + interval '5 seconds'; \
         UPDATE cluster_epoch SET epoch = 2, node_id = 'other'",
    )
    .unwrap();
    assert!(db.rows_are("other", 2));
    assert_eq!(
        a.tick().unwrap(),
        LeaderRole::Standby {
            leader: Some("other".into()),
            epoch: 2
        }
    );
}

#[track_caller]
pub(crate) fn refused(r: Result<(), AuditError>, code: &str, text: &str) {
    let err = r.expect_err("refused");
    assert_eq!(sqlstate(&err).as_deref(), Some(code), "{err}");
    assert!(err.to_string().contains(text), "{err}");
}

/// How a method of the store traits stands to the leader fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fenced {
    /// A write: refused with `LeaderFenced`.
    Write,
    /// An enforcement or admin read: refused with `NotLeader`.
    Read,
    /// A write whose first statement is a fenced read (its transaction starts from a
    /// snapshot), or one that waits on such a read: refused with either.
    Either(&'static str),
    /// Not fenced, for the reason given: its answer must not be a fence refusal.
    Plain(&'static str),
}

const WRITE_ONCE: &str = "a record of a lease's issue, written once with the lease: a \
    standby's answer is the leader's (plan PR 7, fenced reads)";
const NO_DATABASE: &str = "reaches no database";
const TOKEN_KEYS: &str = "the certificates of the keys that tokens verify under: a standby \
    reads them too";
const KEY_HISTORY: &str = "what the keys signed and since when: a standby reads it too";

/// Every method of the store traits, as `(trait, method, class)`. The test below reads the
/// trait sources: a method missing here, or here but not there, fails it.
const CLASSES: &[(&str, &str, Fenced)] =
    {
        use Fenced::*;
        &[
        ("LeaseRegistry", "register", Write),
        ("LeaseRegistry", "register_issued", Write),
        ("LeaseRegistry", "revoke", Write),
        ("LeaseRegistry", "renew", Write),
        ("LeaseRegistry", "is_active", Read),
        ("LeaseRegistry", "bind", Write),
        ("LeaseRegistry", "binding", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "record_resources", Write),
        ("LeaseRegistry", "resources", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "record_cnf", Write),
        ("LeaseRegistry", "lease_cnf", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "record_subject", Write),
        ("LeaseRegistry", "record_originating_user", Write),
        ("LeaseRegistry", "originating_user", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "subject", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "subjects", Plain(WRITE_ONCE)),
        ("LeaseRegistry", "preview_selected", Read),
        ("LeaseRegistry", "revoke_selected", Write),
        ("LeaseRegistry", "check_all", Read),
        ("RunState", "record_session", Write),
        ("RunState", "sessions", Read),
        ("RunState", "add_label", Write),
        ("RunState", "labels", Read),
        ("RunState", "add_spans", Write),
        ("RunState", "add_message_spans", Write),
        ("RunState", "find_spans", Read),
        ("RunState", "span_count_mismatches", Read),
        ("ApprovalStore", "create_approval", Write),
        ("ApprovalStore", "approval", Read),
        ("ApprovalStore", "approvals_for_call", Read),
        ("ApprovalStore", "approvals", Read),
        ("ApprovalStore", "decide_approval", Write),
        (
            "ApprovalStore",
            "take_approval",
            Either("looks for a granted approval in a fenced snapshot first"),
        ),
        ("ApprovalStore", "take_approval_by_id", Write),
        ("ApprovalStore", "restore_approval", Write),
        ("ApprovalStore", "remove_approval", Write),
        ("ApprovalStore", "pending_approvals", Read),
        ("RunLimits", "budget_used", Read),
        ("RunLimits", "charge", Write),
        ("RunLimits", "charge_sync_deferred", Write),
        ("RunLimits", "sync_file", Plain(NO_DATABASE)),
        ("RunLimits", "refund", Write),
        ("RunLimits", "window_used", Read),
        ("RunLimits", "charge_windowed", Write),
        ("RunLimits", "record_hop_limits", Write),
        ("RunLimits", "hop_limits", Read),
        ("RunLimits", "budget_summary", Read),
        ("StoreRetention", "prune_sessions", Write),
        ("StoreRetention", "prune_leases", Write),
        ("StoreRetention", "prune_run_state", Write),
        ("StoreRetention", "prune_user_windows", Write),
        ("LeaseTree", "get", Read),
        ("LeaseTree", "rows", Read),
        ("LeaseTree", "expires_at", Read),
        ("LeaseTree", "parents", Read),
        ("LeaseTree", "subtree", Read),
        ("NoticeOutbox", "outbox_insert", Write),
        ("NoticeOutbox", "outbox_open_between_of", Read),
        ("NoticeOutbox", "outbox_last_open_id_of", Read),
        ("NoticeOutbox", "outbox_open_count_of", Read),
        ("NoticeOutbox", "outbox_delivered", Write),
        ("NoticeOutbox", "outbox_given_up", Write),
        ("NoticeOutbox", "outbox_retry", Write),
        ("NoticeOutbox", "outbox_prune_of", Write),
        ("NodeMarker", "dpop_max_iat", Read),
        ("NodeMarker", "extend_dpop_max_iat", Write),
        ("ReplayStore", "use_all_once", Write),
        ("ReplayStore", "replay_markers", Read),
        ("ReplayStore", "is_used", Read),
        ("ReplayStore", "use_all_once_for", Write),
        ("ReplayStore", "is_used_for", Read),
        ("ReplayStore", "live_markers_of", Read),
        ("ReplayStore", "live_markers_of_each", Read),
        ("ConsoleSessionStore", "console_sign_in_counters", Read),
        ("ConsoleSessionStore", "console_create_session", Write),
        ("ConsoleSessionStore", "console_finish_sign_in", Write),
        (
            "ConsoleSessionStore",
            "console_touch_session",
            Either("reads the row in a fenced snapshot first"),
        ),
        ("ConsoleSessionStore", "console_peek_session", Read),
        ("ConsoleSessionStore", "console_delete_session", Write),
        ("ConsoleSessionStore", "console_step_up_session", Write),
        ("ConsoleSessionStore", "console_undo_step_up", Write),
        ("ConsoleSessionStore", "console_revoke_subject", Write),
        ("ConsoleSessionStore", "console_revoke_all", Write),
        ("ConsoleSessionStore", "console_apply_join_settings", Write),
        ("ConsoleSessionStore", "console_live_sessions", Read),
        ("ConsoleSessionStore", "console_prune", Write),
        ("ConsoleAccountStore", "console_create_account", Write),
        ("ConsoleAccountStore", "console_update_account", Write),
        ("ConsoleAccountStore", "console_delete_account", Write),
        ("ConsoleAccountStore", "console_account", Read),
        ("ConsoleAccountStore", "console_account_by_user_name", Read),
        ("ConsoleAccountStore", "console_account_by_external_id", Read),
        ("ConsoleAccountStore", "console_account_row", Read),
        ("ConsoleAccountStore", "console_list_accounts", Read),
        ("ConsoleAccountStore", "console_count_accounts", Read),
        ("ConsoleAccountStore", "console_create_group", Write),
        ("ConsoleAccountStore", "console_change_group", Write),
        ("ConsoleAccountStore", "console_delete_group", Write),
        ("ConsoleAccountStore", "console_group", Read),
        ("ConsoleAccountStore", "console_groups_by_display_name", Read),
        ("ConsoleAccountStore", "console_group_by_external_id", Read),
        ("ConsoleAccountStore", "console_list_groups", Read),
        ("ConsoleAccountStore", "console_group_row", Read),
        ("ConsoleAccountStore", "console_groups_of_accounts", Read),
        ("ConsoleAccountStore", "console_group_sizes", Read),
        ("ConsoleAccountStore", "console_count_groups", Read),
        ("DelegatedKeysIn", "insert_delegated_key", Write),
        ("DelegatedKeysIn", "delegated_key", Plain(TOKEN_KEYS)),
        ("DelegatedKeysIn", "delegated_keys_in_force", Plain(TOKEN_KEYS)),
        ("DelegatedKeysIn", "withdraw_delegated_keys", Write),
        ("KeyHistoryIn", "key_history", Plain(KEY_HISTORY)),
        ("KeyHistoryIn", "add_key_history", Write),
        ("KeyHistoryIn", "log_names_signer", Plain(KEY_HISTORY)),
        ("UserConnectionsIn", "put_user_connection", Write),
        ("UserConnectionsIn", "ready_to_store_connection", Write),
        ("UserConnectionsIn", "user_connection", Read),
        ("UserConnectionsIn", "connection_by_id", Read),
        ("UserConnectionsIn", "connections_of_user", Read),
        ("UserConnectionsIn", "all_connections_of_user", Read),
        ("UserConnectionsIn", "replace_connection_credential", Write),
        ("UserConnectionsIn", "mark_connection_sign_in_needed", Write),
        ("UserConnectionsIn", "delete_connection", Write),
        ("UserConnectionsIn", "delete_user_connections", Write),
        ("UserConnectionsIn", "delete_provider_connections", Write),
        ("UserConnectionsIn", "list_connections", Read),
        ("PendingRecords", "revoke_recorded", Write),
        ("PendingRecords", "revoke_selected_recorded", Write),
        ("PendingRecords", "refund_recorded", Write),
        ("PendingRecords", "grant_approval_recorded", Write),
        ("PendingRecords", "pending_records", Read),
        (
            "PendingRecords",
            "wait_recorded",
            Either("drains first, a write; the reads after it are refused on this node"),
        ),
        (
            "RecordedChanges",
            "begin_change",
            Plain("a unit begins its transaction at its first step"),
        ),
        ("RecordedChanges", "atomic", Plain(NO_DATABASE)),
        ("RecordedChanges", "as_pending", Plain(NO_DATABASE)),
        ("ChangeUnit", "register_issued", Write),
        ("ChangeUnit", "record_hop_limits", Write),
        ("ChangeUnit", "renew", Write),
        ("ChangeUnit", "revoke", Write),
        ("ChangeUnit", "revoke_selected", Write),
        ("ChangeUnit", "hold_run", Write),
        ("ChangeUnit", "add_label", Write),
        ("ChangeUnit", "add_spans", Write),
        ("ChangeUnit", "add_message_spans", Write),
        ("ChangeUnit", "create_approval", Write),
        ("ChangeUnit", "decide_approval", Write),
        (
            "ChangeUnit",
            "take_approval",
            Either("before the unit's first write, looks in a fenced snapshot of its own"),
        ),
        ("ChangeUnit", "take_approval_by_id", Write),
        ("ChangeUnit", "restore_approval", Write),
        ("ChangeUnit", "charge_windowed", Write),
        ("ChangeUnit", "refund", Write),
        ("ChangeUnit", "chain", Write),
        ("ChangeUnit", "commit_with", Write),
        (
            "ChangeUnit",
            "commit",
            Plain("commits what the unit's steps began; a unit with none sends nothing"),
        ),
        (
            "ChangeUnit",
            "abandon",
            Plain("rolls back what the unit's steps began"),
        ),
        ("AuditSink", "append", Write),
        ("AuditSink", "head", Read),
        ("AuditSink", "range", Read),
        ("AuditSink", "verify_chain", Read),
        ("AuditSink", "checkpoint", Read),
        ("AuditSink", "append_synced", Write),
        ("AuditSink", "sync_file", Plain(NO_DATABASE)),
        ("AuditLog", "append_with_slack", Write),
        ("AuditLog", "set_checkpoint_signer", Plain(NO_DATABASE)),
        ("AuditLog", "checkpoint_signer_kid", Plain(NO_DATABASE)),
        ("AuditLog", "prepare_checkpoint_signer", Plain(NO_DATABASE)),
        (
            "AuditLog",
            "plan_checkpoint_trust",
            Plain("reads the keys of the log's rows as signing_kids does"),
        ),
        (
            "AuditLog",
            "listed_checkpoint_trust",
            Plain(
                "reads the stored key ceilings, whose rows count only when signed by a key the \
                 file lists",
            ),
        ),
        ("AuditLog", "apply_checkpoint_trust", Plain(NO_DATABASE)),
        ("AuditLog", "checkpoint_trust", Plain(NO_DATABASE)),
        (
            "AuditLog",
            "trust_checkpoint_keys",
            Plain("plan_checkpoint_trust, then apply_checkpoint_trust"),
        ),
        (
            "AuditLog",
            "signing_kids",
            Plain("the start-up check of the signing keys, made on a standby too"),
        ),
        (
            "AuditLog",
            "checkpoint_signed",
            Either("signs from a snapshot"),
        ),
        (
            "AuditLog",
            "checkpoint_if_new",
            Either("signs from a snapshot"),
        ),
        (
            "AuditLog",
            "settle_checkpoints",
            Either("waits for the signer's pass"),
        ),
        ("AuditLog", "checkpoints_between", Read),
        ("AuditLog", "checkpoints_before", Read),
        ("AuditLog", "checkpoint_covering", Read),
        ("AuditLog", "verify_chain_signed", Read),
        (
            "AuditLog",
            "open_entry",
            Plain("opens an entry the caller has read; it reads no row of the log"),
        ),
        ("AuditLog", "holds_sealed", Read),
        (
            "AuditLog",
            "open_page",
            Plain("opens entries the caller has read; it reads no row of the log"),
        ),
        ("AuditLog", "seals_records", Plain(NO_DATABASE)),
        ("AuditLog", "range_filtered", Read),
        ("AuditLog", "entries_matching", Read),
        ("AuditLog", "entry_at", Read),
        ("AuditLog", "entry_by_record_id", Read),
        ("AuditLog", "first_entry_after", Read),
        ("AuditLog", "issuance_records", Read),
        ("AuditLog", "flush_storage", Plain(NO_DATABASE)),
        ("AuditRetention", "pruned_through", Read),
        ("AuditRetention", "first_retained_seq", Read),
        ("AuditRetention", "newest_anchor", Read),
        ("AuditRetention", "anchors_before", Read),
        ("AuditRetention", "unshipped_anchors", Read),
        ("AuditRetention", "mark_anchor_shipped", Write),
        ("AuditRetention", "prune_plan", Read),
        (
            "AuditRetention",
            "prune_through_expecting",
            Either("plans from a snapshot"),
        ),
        ("AuditRetention", "verify_retained_through", Read),
        ("AuditRetention", "write_export", Read),
        (
            "AuditRetention",
            "prune_step",
            Either("looks for a prune to finish in a fenced snapshot first"),
        ),
        ("AuditExportCursors", "export_register", Write),
        ("AuditExportCursors", "export_cursor", Read),
        ("AuditExportCursors", "export_cursors", Read),
        ("AuditExportCursors", "export_mark_inflight", Write),
        ("AuditExportCursors", "export_blind_key", Read),
        ("AuditExportCursors", "export_prune_hold", Read),
        ("AuditExportCursors", "export_commit", Write),
        (
            "AuditExportCursors",
            "export_skip_pruned",
            Either("reads its start from a snapshot"),
        ),
        ("AuditExportCursors", "export_head", Read),
    ]
    };

/// The traits of the stores, by the file that defines them (as `tests/conformance/coverage.rs`
/// reads them).
const TRAITS: &[(&str, &[&str])] = &[
    (
        "store.rs",
        &[
            "LeaseRegistry",
            "RunState",
            "ApprovalStore",
            "RunLimits",
            "StoreRetention",
            "LeaseTree",
            "NoticeOutbox",
            "NodeMarker",
        ],
    ),
    ("replay.rs", &["ReplayStore"]),
    ("console.rs", &["ConsoleSessionStore"]),
    ("console_accounts.rs", &["ConsoleAccountStore"]),
    ("delegated_keys.rs", &["DelegatedKeysIn"]),
    ("key_history.rs", &["KeyHistoryIn"]),
    ("user_connections.rs", &["UserConnectionsIn"]),
    (
        "pending.rs",
        &["PendingRecords", "RecordedChanges", "ChangeUnit"],
    ),
    ("log.rs", &["AuditSink"]),
    (
        "audit_store.rs",
        &["AuditLog", "AuditRetention", "AuditExportCursors"],
    ),
];

/// The methods of trait `name` in `source`: every `fn` at the trait's first indent.
fn methods(source: &str, name: &str) -> Vec<String> {
    let start = source
        .find(&format!("pub trait {name}"))
        .unwrap_or_else(|| panic!("no trait {name}"));
    let body = &source[start..];
    let end = body.find("\n}\n").expect("the trait's closing brace");
    body[..end]
        .lines()
        .filter_map(|l| l.strip_prefix("    fn "))
        .map(|rest| {
            rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// Every method of the store traits read from their sources, as `(trait, method)`.
fn trait_methods() -> BTreeSet<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = BTreeSet::new();
    for (file, traits) in TRAITS {
        let source = std::fs::read_to_string(src.join(file)).unwrap();
        for t in *traits {
            let found = methods(&source, t);
            assert!(!found.is_empty(), "no methods read for {t}");
            all.extend(found.into_iter().map(|m| (t.to_string(), m)));
        }
    }
    all
}

fn charge() -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: LeaseId::new("l1"),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 5,
        usage: false,
    }
}

fn window() -> WindowCharge {
    WindowCharge {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        kind: WindowKind::Hour,
        start: 0,
        tool: "github/delete_repo".into(),
        measure: WindowMeasure::Calls,
        amount: 1,
    }
}

fn approval() -> Approval {
    Approval {
        id: "00000000-0000-4000-8000-000000000001".into(),
        chain_id: LeaseId::new("l1"),
        lease: LeaseId::new("l2"),
        call_hash: "h1".into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![],
        untrusted_args: vec![],
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: "d-gated-1".into(),
        chain: chain("alice", ("l1", "l2")),
        created_at: now(),
        expires_at: now() + time::Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn approver() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

const CONSOLE_LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 10,
    max_sessions_per_subject: 2,
};

fn console_sign_in() -> attenuo_audit::ConsoleSignIn {
    attenuo_audit::ConsoleSignIn {
        state_sha256: [1; 32],
        started_at: 1,
        counters: attenuo_audit::SignInCounters::default(),
    }
}

/// The provider of the console's rows.
const IDP: &str = "https://idp.example";

const ACCOUNT_BOUNDS: attenuo_audit::AccountBounds = attenuo_audit::AccountBounds {
    sessions: CONSOLE_LIMITS,
    max_accounts: 10,
    max_groups: 10,
    max_members: 10,
};

fn console_session() -> ConsoleSession {
    ConsoleSession {
        id_sha256: [1; 32],
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        display: "alice".into(),
        claims: serde_json::Map::new(),
        role: "viewer".into(),
        csrf_sha256: [3; 32],
        auth_time: None,
        acr: None,
        created_at: 1,
        last_seen: 1,
        expires_at: 3601,
        external_id: None,
        client_id: None,
    }
}

fn unit<T>(r: Result<T, AuditError>) -> Result<(), AuditError> {
    r.map(|_| ())
}

/// Run `f` as the one step of a change unit of `log`, then commit the unit.
fn in_unit<T>(
    log: &attenuo_audit::PostgresAudit,
    f: impl FnOnce(&dyn ChangeUnit) -> Result<T, AuditError>,
) -> Result<(), AuditError> {
    let u = log.begin_change();
    f(&*u)?;
    u.commit().map_err(|e| e.error)
}

/// `admin`, or `sealed` for the methods that a store without keys refuses before it asks the
/// database.
fn store_for<'a>(
    trait_: &str,
    admin: &'a PostgresLeaseStore,
    sealed: &'a PostgresLeaseStore,
) -> &'a PostgresLeaseStore {
    match trait_ {
        "UserConnectionsIn" => sealed,
        _ => admin,
    }
}

/// `schema`'s store with keys for every tenant.
fn sealed(schema: &Schema) -> PostgresLeaseStore {
    let keys = attenuo_audit::value_seal::testing::TestSealing::default();
    schema
        .open(|_| {})
        .with_value_sealing(std::sync::Arc::new(keys))
}

/// Call `method` of `trait_` on the deposed node's stores, with arguments that would pass;
/// `None` when this test has no call for it (a new method: add one).
#[allow(clippy::too_many_lines)]
fn call(
    trait_: &str,
    method: &str,
    s: &PostgresLeaseStore,
    log: &attenuo_audit::PostgresAudit,
    keys: &attenuo_audit::CheckpointKeys,
) -> Option<Result<(), AuditError>> {
    let l1 = LeaseId::new("l1");
    let l = &l1;
    let t = now();
    let tenant = attenuo_core::TenantId::default_tenant();
    let ret = time::Duration::days(1);
    let sel = LeaseSelector::Chain(l1.clone());
    let notice = NewNotice {
        event_id: "e1",
        kind: "approval.requested",
        approval_id: "a-1",
        body: b"{}",
    };
    let label = RunLabel {
        source: "s".into(),
        decision_id: "d-l".into(),
        seq: 1,
        at: t,
        left_out: false,
    };
    let hop = HopLimit {
        cap: 0,
        server: "github".into(),
        tool: "delete_repo".into(),
        limits: Limits::default(),
    };
    let fp = [Fingerprint::of(FingerprintKind::Leaf, "x")];
    let spec = ExportSinkSpec {
        name: "sink".into(),
        max_lag_records: None,
        start: ExportStart::Beginning,
    };
    let progress = ExportProgress {
        after: 0,
        through: 1,
        through_hash: "0".repeat(64),
        last_sent: Some(1),
    };
    let rf = RecordFilter {
        kind: None,
        chain_id: None,
        tool: None,
        decision: None,
    };
    let issued = IssuedLease::new(l1.clone(), None, t, "b", "https://idp.example", "alice");
    let none = Holder::NONE;

    Some(match (trait_, method) {
        ("LeaseRegistry", "register") => unit(s.register(l, None, t)),
        ("LeaseRegistry", "register_issued") => unit(s.register_issued(&issued)),
        ("LeaseRegistry", "revoke") => unit(s.revoke(l, "r", t)),
        ("LeaseRegistry", "renew") => unit(LeaseRegistry::renew(s, l, t, t)),
        ("LeaseRegistry", "is_active") => unit(s.is_active(l, t)),
        ("LeaseRegistry", "bind") => unit(s.bind(l, "b")),
        ("LeaseRegistry", "binding") => unit(s.binding(l)),
        ("LeaseRegistry", "record_resources") => unit(s.record_resources(l, &["r".into()])),
        ("LeaseRegistry", "resources") => unit(s.resources(l)),
        ("LeaseRegistry", "record_cnf") => unit(s.record_cnf(l, None)),
        ("LeaseRegistry", "lease_cnf") => unit(s.lease_cnf(l)),
        ("LeaseRegistry", "record_subject") => unit(s.record_subject(l, "alice")),
        ("LeaseRegistry", "record_originating_user") => {
            unit(s.record_originating_user(l, "https://idp.example", "alice"))
        }
        ("LeaseRegistry", "originating_user") => unit(s.originating_user(l)),
        ("LeaseRegistry", "subject") => unit(s.subject(l)),
        ("LeaseRegistry", "subjects") => unit(s.subjects(&[l])),
        ("LeaseRegistry", "preview_selected") => unit(s.preview_selected(&sel)),
        ("LeaseRegistry", "revoke_selected") => unit(s.revoke_selected(&sel, "r", t)),
        ("LeaseRegistry", "check_all") => unit(s.check_all(&[l], t)),
        ("RunState", "record_session") => unit(s.record_session("s1", "github", l, t)),
        ("RunState", "sessions") => unit(s.sessions("s1")),
        ("RunState", "add_label") => unit(s.add_label(l, &label)),
        ("RunState", "labels") => unit(s.labels(l)),
        ("RunState", "add_spans") => unit(s.add_spans(l, 1, &fp)),
        ("RunState", "add_message_spans") => unit(s.add_message_spans(l, 1, &fp)),
        ("RunState", "find_spans") => unit(s.find_spans(l, &fp)),
        ("RunState", "span_count_mismatches") => unit(s.span_count_mismatches()),
        ("ApprovalStore", "create_approval") => unit(s.create_approval(&approval())),
        ("ApprovalStore", "approval") => unit(s.approval("a-1")),
        ("ApprovalStore", "approvals_for_call") => {
            unit(s.approvals_for_call(l, "h1", ApprovalState::Pending))
        }
        ("ApprovalStore", "approvals") => unit(s.approvals(None, None, None, 10)),
        ("ApprovalStore", "decide_approval") => {
            unit(s.decide_approval("a-1", true, &approver(), t))
        }
        ("ApprovalStore", "take_approval") => unit(s.take_approval(l, l, "h1", none, "d1", t)),
        ("ApprovalStore", "take_approval_by_id") => {
            unit(s.take_approval_by_id("a-1", l, l, "h1", none, "d1", t))
        }
        ("ApprovalStore", "restore_approval") => unit(s.restore_approval("a-1", "d1")),
        ("ApprovalStore", "remove_approval") => unit(s.remove_approval("a-1")),
        ("ApprovalStore", "pending_approvals") => unit(s.pending_approvals(10)),
        ("RunLimits", "budget_used") => unit(s.budget_used(&[charge()])),
        ("RunLimits", "charge") => unit(s.charge("d1", &[charge()], t)),
        ("RunLimits", "charge_sync_deferred") => unit(s.charge_sync_deferred("d1", &[charge()], t)),
        ("RunLimits", "sync_file") => unit(Ok(RunLimits::sync_file(s))),
        ("RunLimits", "refund") => unit(s.refund("d1", t)),
        ("RunLimits", "window_used") => unit(s.window_used(&[window()])),
        ("RunLimits", "charge_windowed") => {
            unit(s.charge_windowed("d1", &[charge()], &[window()], t, false))
        }
        ("RunLimits", "record_hop_limits") => unit(s.record_hop_limits(l, &[hop])),
        ("RunLimits", "hop_limits") => unit(s.hop_limits(l)),
        ("RunLimits", "budget_summary") => unit(s.budget_summary(l)),
        ("StoreRetention", "prune_sessions") => {
            unit(s.prune_sessions(&TenantId::default_tenant(), t, ret, 10))
        }
        ("StoreRetention", "prune_leases") => {
            unit(s.prune_leases(&TenantId::default_tenant(), t, ret, 10))
        }
        ("StoreRetention", "prune_run_state") => {
            unit(s.prune_run_state(&TenantId::default_tenant(), t, ret, 10))
        }
        ("StoreRetention", "prune_user_windows") => {
            unit(s.prune_user_windows(&TenantId::default_tenant(), t, ret, 10))
        }
        ("LeaseTree", "get") => unit(LeaseTree::get(s, l)),
        ("LeaseTree", "rows") => unit(s.rows(&[l])),
        ("LeaseTree", "expires_at") => unit(s.expires_at(l)),
        ("LeaseTree", "parents") => unit(s.parents(&[l])),
        ("LeaseTree", "subtree") => unit(s.subtree(l, 10)),
        ("NoticeOutbox", "outbox_insert") => unit(s.outbox_insert(notice, t)),
        ("NoticeOutbox", "outbox_open_between_of") => {
            unit(s.outbox_open_between_of("approval.", 0, i64::MAX, 10))
        }
        ("NoticeOutbox", "outbox_last_open_id_of") => unit(s.outbox_last_open_id_of("a")),
        ("NoticeOutbox", "outbox_open_count_of") => unit(s.outbox_open_count_of("a")),
        ("NoticeOutbox", "outbox_delivered") => unit(s.outbox_delivered(1, t)),
        ("NoticeOutbox", "outbox_given_up") => unit(s.outbox_given_up(1, 3, t)),
        ("NoticeOutbox", "outbox_retry") => unit(s.outbox_retry(1, 1, t)),
        ("NoticeOutbox", "outbox_prune_of") => unit(s.outbox_prune_of("a", t)),
        ("NodeMarker", "dpop_max_iat") => unit(s.dpop_max_iat()),
        ("NodeMarker", "extend_dpop_max_iat") => unit(s.extend_dpop_max_iat(5)),
        ("ReplayStore", "use_all_once") => unit(s.use_all_once(&[("k", 10)], 1, 100)),
        ("ReplayStore", "replay_markers") => unit(s.replay_markers()),
        ("ReplayStore", "is_used") => unit(s.is_used("k", 1)),
        ("ReplayStore", "use_all_once_for") => {
            unit(s.use_all_once_for(&TenantId::default_tenant(), &[("k", 10)], 1, 100))
        }
        ("ReplayStore", "is_used_for") => unit(s.is_used_for(&TenantId::default_tenant(), "k", 1)),
        ("ReplayStore", "live_markers_of_each") => {
            unit(s.live_markers_of_each(&[TenantId::default_tenant()], 1))
        }
        ("ReplayStore", "live_markers_of") => {
            unit(s.live_markers_of(&TenantId::default_tenant(), 1))
        }
        ("ConsoleSessionStore", "console_sign_in_counters") => unit(s.console_sign_in_counters()),
        ("ConsoleSessionStore", "console_create_session") => {
            unit(s.console_create_session(&console_session(), &CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_finish_sign_in") => unit(s.console_finish_sign_in(
            &console_sign_in(),
            &console_session(),
            None,
            &CONSOLE_LIMITS,
            1,
        )),
        ("ConsoleSessionStore", "console_touch_session") => {
            unit(s.console_touch_session(&[1; 32], &CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_peek_session") => {
            unit(s.console_peek_session(&[1; 32], &CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_delete_session") => {
            unit(s.console_delete_session(&[1; 32]))
        }
        ("ConsoleSessionStore", "console_step_up_session") => unit(s.console_step_up_session(
            &[1; 32],
            &console_sign_in(),
            &attenuo_audit::StepUpRequest {
                issuer: "https://idp.example",
                subject: "alice",
                auth_time: 1,
                acr: None,
                grant: None,
            },
            None,
            &CONSOLE_LIMITS,
            1,
        )),
        ("ConsoleSessionStore", "console_undo_step_up") => {
            let claims = serde_json::Map::new();
            unit(s.console_undo_step_up(
                &[1; 32],
                &attenuo_audit::StepUpRequest {
                    issuer: "https://idp.example",
                    subject: "alice",
                    auth_time: 1,
                    acr: None,
                    grant: Some((&claims, "viewer")),
                },
                &attenuo_audit::StepUpUndo {
                    auth_time: None,
                    acr: None,
                    claims: serde_json::Map::new(),
                    role: "viewer".into(),
                    raised_auth_time: 1,
                },
            ))
        }
        ("ConsoleSessionStore", "console_revoke_subject") => {
            unit(s.console_revoke_subject("https://idp.example", "alice", &CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_live_sessions") => {
            unit(s.console_live_sessions(&CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_prune") => unit(s.console_prune(&CONSOLE_LIMITS, 1, 10)),
        ("ConsoleSessionStore", "console_revoke_all") => {
            unit(s.console_revoke_all(&CONSOLE_LIMITS, 1))
        }
        ("ConsoleSessionStore", "console_apply_join_settings") => {
            unit(s.console_apply_join_settings(None, &CONSOLE_LIMITS, 1))
        }
        ("ConsoleAccountStore", "console_create_account") => unit(s.console_create_account(
            IDP,
            &attenuo_audit::NewAccount {
                external_id: "e".into(),
                user_name: Some("alice".into()),
                active: true,
                refused: false,
                seen_last_change: None,
            },
            &ACCOUNT_BOUNDS,
            1,
        )),
        ("ConsoleAccountStore", "console_update_account") => {
            unit(s.console_update_account(IDP, "a", &Default::default(), &ACCOUNT_BOUNDS, 1))
        }
        ("ConsoleAccountStore", "console_delete_account") => {
            unit(s.console_delete_account(IDP, "a", &ACCOUNT_BOUNDS, 1))
        }
        ("ConsoleAccountStore", "console_account") => unit(s.console_account(IDP, "a")),
        ("ConsoleAccountStore", "console_account_by_user_name") => {
            unit(s.console_account_by_user_name(IDP, "alice"))
        }
        ("ConsoleAccountStore", "console_account_by_external_id") => {
            unit(s.console_account_by_external_id(IDP, "e"))
        }
        ("ConsoleAccountStore", "console_account_row") => unit(s.console_account_row(IDP, "e")),
        ("ConsoleAccountStore", "console_list_accounts") => {
            unit(s.console_list_accounts(IDP, true, 0, 10))
        }
        ("ConsoleAccountStore", "console_count_accounts") => unit(s.console_count_accounts(IDP)),
        ("ConsoleAccountStore", "console_create_group") => unit(s.console_create_group(
            IDP,
            &attenuo_audit::NewGroup {
                display_name: "Admins".into(),
                external_id: None,
                members: Vec::new(),
                refused: false,
                unread_members: false,
            },
            &ACCOUNT_BOUNDS,
            1,
        )),
        ("ConsoleAccountStore", "console_change_group") => {
            unit(s.console_change_group(IDP, "g", &Default::default(), &ACCOUNT_BOUNDS, 1))
        }
        ("ConsoleAccountStore", "console_delete_group") => {
            unit(s.console_delete_group(IDP, "g", &ACCOUNT_BOUNDS, 1))
        }
        ("ConsoleAccountStore", "console_group") => unit(s.console_group(IDP, "g")),
        ("ConsoleAccountStore", "console_groups_by_display_name") => {
            unit(s.console_groups_by_display_name(IDP, "Admins"))
        }
        ("ConsoleAccountStore", "console_group_by_external_id") => {
            unit(s.console_group_by_external_id(IDP, "e"))
        }
        ("ConsoleAccountStore", "console_list_groups") => unit(s.console_list_groups(IDP, 0, 10)),
        ("ConsoleAccountStore", "console_group_row") => unit(s.console_group_row(IDP, "g")),
        ("ConsoleAccountStore", "console_groups_of_accounts") => {
            unit(s.console_groups_of_accounts(IDP, &["a".into()]))
        }
        ("ConsoleAccountStore", "console_group_sizes") => {
            unit(s.console_group_sizes(IDP, &["g".into()]))
        }
        ("ConsoleAccountStore", "console_count_groups") => unit(s.console_count_groups(IDP)),
        ("DelegatedKeysIn", "insert_delegated_key") => unit(s.insert_delegated_key(
            &tenant,
            &crate::common::delegated::row(&issuer(), &tenant, t),
        )),
        ("DelegatedKeysIn", "delegated_key") => unit(s.delegated_key(&tenant, "k")),
        ("DelegatedKeysIn", "delegated_keys_in_force") => {
            unit(s.delegated_keys_in_force(&tenant, t))
        }
        ("DelegatedKeysIn", "withdraw_delegated_keys") => {
            unit(s.withdraw_delegated_keys(&tenant, t))
        }
        ("KeyHistoryIn", "key_history") => unit(log.key_history(&tenant)),
        ("KeyHistoryIn", "add_key_history") => {
            log.add_key_history(&tenant, &[crate::common::history::row(1, 1)])
        }
        ("KeyHistoryIn", "log_names_signer") => unit(log.log_names_signer(&tenant, "k")),
        ("UserConnectionsIn", m) => {
            let (user, credential) = (user("u"), credential("a-token"));
            let of = ConnectionRef {
                id: "0".repeat(32),
                version: 1,
            };
            match m {
                "put_user_connection" => {
                    let put = s.put_user_connection(&tenant, id(), "github", &user, &credential, t);
                    unit(put.map_err(AuditError::from))
                }
                "ready_to_store_connection" => unit(s.ready_to_store_connection(&tenant)),
                "user_connection" => unit(s.user_connection(&tenant, "github", &user)),
                "connection_by_id" => unit(s.connection_by_id(&tenant, &of.id)),
                "connections_of_user" => unit(s.connections_of_user(&tenant, &user)),
                "all_connections_of_user" => unit(s.all_connections_of_user(&tenant, &user)),
                "replace_connection_credential" => {
                    unit(s.replace_connection_credential(&tenant, "github", &of, &credential, t))
                }
                "mark_connection_sign_in_needed" => {
                    unit(s.mark_connection_sign_in_needed(&tenant, &of, t))
                }
                "delete_connection" => unit(s.delete_connection(&tenant, &of.id)),
                "delete_user_connections" => unit(s.delete_user_connections(&tenant, &user)),
                "delete_provider_connections" => {
                    unit(s.delete_provider_connections(&tenant, "github", 10))
                }
                "list_connections" => unit(s.list_connections(&tenant, None, 10)),
                _ => return None,
            }
        }
        ("PendingRecords", "revoke_recorded") => {
            unit(log.revoke_recorded(l, "r", t, &|_| record(1)))
        }
        ("PendingRecords", "revoke_selected_recorded") => {
            unit(log.revoke_selected_recorded(&sel, "r", t, &|_| record(1)))
        }
        ("PendingRecords", "refund_recorded") => unit(log.refund_recorded("d1", t, &|_| record(1))),
        ("PendingRecords", "grant_approval_recorded") => {
            unit(log.grant_approval_recorded("a-1", &approver(), t, &|_| record(1)))
        }
        ("PendingRecords", "pending_records") => unit(log.pending_records()),
        ("PendingRecords", "wait_recorded") => {
            unit(log.wait_recorded("r1", Duration::from_millis(100)))
        }
        ("RecordedChanges", "begin_change") => {
            drop(log.begin_change());
            Ok(())
        }
        ("RecordedChanges", "atomic") => unit(Ok(log.atomic())),
        ("RecordedChanges", "as_pending") => unit(Ok(
            attenuo_audit::RecordedChangesIn::as_pending(log).is_some(),
        )),
        ("ChangeUnit", "register_issued") => in_unit(log, |u| u.register_issued(&issued)),
        ("ChangeUnit", "record_hop_limits") => {
            in_unit(log, |u| u.record_hop_limits(l, std::slice::from_ref(&hop)))
        }
        ("ChangeUnit", "renew") => in_unit(log, |u| u.renew(l, t, t)),
        ("ChangeUnit", "revoke") => in_unit(log, |u| u.revoke(l, "r", t)),
        ("ChangeUnit", "revoke_selected") => in_unit(log, |u| u.revoke_selected(&sel, "r", t)),
        ("ChangeUnit", "hold_run") => in_unit(log, |u| u.hold_run(l)),
        ("ChangeUnit", "add_label") => in_unit(log, |u| u.add_label(l, &label)),
        ("ChangeUnit", "add_spans") => in_unit(log, |u| u.add_spans(l, 1, &fp)),
        ("ChangeUnit", "add_message_spans") => in_unit(log, |u| u.add_message_spans(l, 1, &fp)),
        ("ChangeUnit", "create_approval") => in_unit(log, |u| u.create_approval(&approval())),
        ("ChangeUnit", "decide_approval") => {
            in_unit(log, |u| u.decide_approval("a-1", true, &approver(), t))
        }
        ("ChangeUnit", "take_approval") => {
            in_unit(log, |u| u.take_approval(l, l, "h1", none, "d1", t))
        }
        ("ChangeUnit", "take_approval_by_id") => in_unit(log, |u| {
            u.take_approval_by_id("a-1", l, l, "h1", none, "d1", t)
        }),
        ("ChangeUnit", "restore_approval") => in_unit(log, |u| u.restore_approval("a-1", "d1")),
        ("ChangeUnit", "charge_windowed") => in_unit(log, |u| {
            u.charge_windowed("d1", &[charge()], &[window()], t, false)
        }),
        ("ChangeUnit", "refund") => in_unit(log, |u| u.refund("d1", t)),
        ("ChangeUnit", "chain") => {
            in_unit(log, |u| u.chain(vec![record(4)], ChainOptions::default()))
        }
        ("ChangeUnit", "commit_with") => unit(
            log.begin_change()
                .commit_with(vec![record(5)], ChainOptions::default())
                .map_err(|e| e.error),
        ),
        ("ChangeUnit", "commit") => unit(log.begin_change().commit().map_err(|e| e.error)),
        ("ChangeUnit", "abandon") => {
            let failed = log
                .begin_change()
                .abandon(AuditError::Storage("test".into()));
            assert!(!failed.applied);
            unit(Ok(()))
        }
        ("AuditSink", "append") => unit(log.append(record(1))),
        ("AuditSink", "head") => unit(log.head()),
        ("AuditSink", "range") => unit(log.range(1, 10)),
        ("AuditSink", "verify_chain") => unit(log.verify_chain()),
        ("AuditSink", "checkpoint") => unit(log.checkpoint()),
        ("AuditSink", "append_synced") => unit(log.append_synced(record(2))),
        ("AuditSink", "sync_file") => unit(Ok(AuditSink::sync_file(log))),
        ("AuditLog", "append_with_slack") => unit(log.append_with_slack(record(3))),
        ("AuditLog", "set_checkpoint_signer") => {
            unit(log.set_checkpoint_signer(issuer().detached_signer()))
        }
        ("AuditLog", "checkpoint_signer_kid") => unit(Ok(log.checkpoint_signer_kid())),
        ("AuditLog", "prepare_checkpoint_signer") => unit(
            log.prepare_checkpoint_signer(issuer().detached_signer())
                .map(drop),
        ),
        ("AuditLog", "plan_checkpoint_trust") => unit(log.plan_checkpoint_trust(keys)),
        ("AuditLog", "apply_checkpoint_trust") => {
            log.apply_checkpoint_trust(log.checkpoint_trust());
            unit(Ok(()))
        }
        ("AuditLog", "checkpoint_trust") => unit(Ok(log.checkpoint_trust())),
        ("AuditLog", "listed_checkpoint_trust") => unit(log.listed_checkpoint_trust(keys)),
        ("AuditLog", "trust_checkpoint_keys") => unit(log.trust_checkpoint_keys(keys)),
        ("AuditLog", "signing_kids") => unit(log.signing_kids()),
        ("AuditLog", "checkpoint_signed") => unit(log.checkpoint_signed(t)),
        ("AuditLog", "checkpoint_if_new") => unit(log.checkpoint_if_new(t)),
        ("AuditLog", "settle_checkpoints") => unit(log.settle_checkpoints()),
        ("AuditLog", "checkpoints_between") => unit(log.checkpoints_between(1, 10)),
        ("AuditLog", "checkpoints_before") => unit(log.checkpoints_before(10, 10)),
        ("AuditLog", "checkpoint_covering") => unit(log.checkpoint_covering(1)),
        ("AuditLog", "verify_chain_signed") => unit(log.verify_chain_signed(keys)),
        ("AuditLog", "open_entry") => unit(log.open_entry(&AuditEntry::next(None, record(1)))),
        ("AuditLog", "holds_sealed") => unit(log.holds_sealed(1, 10)),
        ("AuditLog", "open_page") => {
            unit(log.open_page(&[AuditEntry::next(None, record(1))], None))
        }
        ("AuditLog", "seals_records") => unit(Ok(log.seals_records())),
        ("AuditLog", "range_filtered") => unit(log.range_filtered(1, 10, &rf, 10)),
        ("AuditLog", "entries_matching") => {
            unit(log.entries_matching(1, 10, &EntryFilter::default(), Order::Ascending, 10))
        }
        ("AuditLog", "entry_at") => unit(log.entry_at(1)),
        ("AuditLog", "entry_by_record_id") => unit(log.entry_by_record_id("r1")),
        ("AuditLog", "first_entry_after") => {
            unit(log.first_entry_after(0, RecordKind::Decision, "t", &Decision::Allow))
        }
        ("AuditLog", "issuance_records") => unit(log.issuance_records("l1", &[l])),
        ("AuditLog", "flush_storage") => unit(log.flush_storage()),
        ("AuditRetention", "pruned_through") => unit(log.pruned_through()),
        ("AuditRetention", "first_retained_seq") => unit(log.first_retained_seq()),
        ("AuditRetention", "newest_anchor") => unit(log.newest_anchor()),
        ("AuditRetention", "anchors_before") => unit(log.anchors_before(10, 10)),
        ("AuditRetention", "unshipped_anchors") => unit(log.unshipped_anchors()),
        ("AuditRetention", "mark_anchor_shipped") => unit(log.mark_anchor_shipped(1, t)),
        ("AuditRetention", "prune_plan") => unit(log.prune_plan(PlanBound::Through(1), &limits())),
        ("AuditRetention", "prune_through_expecting") => unit(log.prune_through_expecting(
            1,
            None,
            &Default::default(),
            &limits(),
            &prune_record,
        )),
        ("AuditRetention", "verify_retained_through") => unit(log.verify_retained_through(1, keys)),
        ("AuditRetention", "write_export") => {
            unit(log.write_export(1, 1, "t".into(), &mut Vec::new()))
        }
        ("AuditRetention", "prune_step") => unit(log.prune_step(10)),
        ("AuditExportCursors", "export_register") => unit(log.export_register(&[spec], t)),
        ("AuditExportCursors", "export_cursor") => unit(log.export_cursor("sink")),
        ("AuditExportCursors", "export_cursors") => unit(log.export_cursors()),
        ("AuditExportCursors", "export_mark_inflight") => unit(log.export_mark_inflight("sink", 1)),
        ("AuditExportCursors", "export_blind_key") => unit(log.export_blind_key("sink")),
        ("AuditExportCursors", "export_prune_hold") => unit(log.export_prune_hold()),
        ("AuditExportCursors", "export_commit") => unit(log.export_commit("sink", &progress, t)),
        ("AuditExportCursors", "export_skip_pruned") => unit(log.export_skip_pruned("sink", t)),
        ("AuditExportCursors", "export_head") => unit(log.export_head()),
        _ => return None,
    })
}

/// Every write and every enforcement read of the store traits is fenced: on a node deposed
/// while its clock stood still (its fence still names epoch 1, the database's epoch is 2),
/// each is refused by the database with `LeaderFenced` or `NotLeader` at epoch 1. The methods
/// are read from the trait sources: a method added later fails this test until it is
/// classified here and called, and every unfenced one carries its reason.
#[test]
fn every_write_and_enforcement_read_is_fenced() {
    let Some(config) = base("every_write_and_enforcement_read_is_fenced") else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    let keys = keys(&issuer);
    let log = signed(&schema, &issuer, 2);
    let sealed = sealed(&schema);
    for i in 0..3 {
        log.append(record(100 + i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    // Depose the node: its lease runs out and another takes over, epoch 2.
    schema
        .admin
        .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
        .unwrap();
    let other = lead_for_tests(&schema.config).unwrap();
    assert_eq!(other.epoch(), Some(2));

    let read: BTreeSet<(String, String)> = trait_methods();
    let classed: BTreeSet<(String, String)> = CLASSES
        .iter()
        .map(|(t, m, _)| (t.to_string(), m.to_string()))
        .collect();
    assert_eq!(classed.len(), CLASSES.len(), "a method is classed twice");
    let unclassed: Vec<_> = read.difference(&classed).collect();
    assert!(unclassed.is_empty(), "classify these: {unclassed:?}");
    let gone: Vec<_> = classed.difference(&read).collect();
    assert!(gone.is_empty(), "no trait has these: {gone:?}");

    let mut wrong = Vec::new();
    let mut counted = (0, 0);
    for (t, m, class) in CLASSES {
        // The clock stood still: the fence names epoch 1 again for each call.
        schema.fence.pin_for_tests(1);
        let r = call(t, m, store_for(t, &schema.admin, &sealed), &log, &keys)
            .unwrap_or_else(|| panic!("no call for {t}::{m}: add one"));
        let got = fenced(&r);
        // A refusal by the database deposes the fence: one made before the database (by the
        // fence alone) would leave it naming epoch 1.
        let deposed = schema.fence.epoch().is_none();
        let ok = match class {
            Fenced::Write => got == Some((true, Some(1))) && deposed,
            Fenced::Read => got == Some((false, Some(1))) && deposed,
            // A later statement of the call may be refused by the fence alone, once the
            // first deposed it: `None` then.
            Fenced::Either(_) => got.is_some() && deposed,
            Fenced::Plain(_) => got.is_none() && !deposed,
        };
        if matches!(class, Fenced::Plain(_)) {
            counted.1 += 1;
        } else {
            counted.0 += 1;
        }
        if !ok {
            wrong.push(format!("{t}::{m} ({class:?}): {r:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "not fenced as classed:\n{}",
        wrong.join("\n")
    );
    assert!(counted.0 > 100, "{counted:?}");
    // Nothing of the deposed node reached the database: the chain is as it was.
    let fresh = PostgresLeaseStore::open(&schema.config, &other).unwrap();
    fresh.register(&LeaseId::new("after"), None, now()).unwrap();
    assert!(!fresh.is_active(&LeaseId::new("l1"), now()).unwrap());
}

/// The fence's function and the node report's are checked at open: there, `SECURITY
/// DEFINER`, their settings only the fixed `search_path`, and not executable by `PUBLIC` (as
/// the migration leaves them). A changed or missing one is refused.
#[test]
fn the_fence_function_is_checked_at_open() {
    let Some(db) = Bare::new("the_fence_function_is_checked_at_open") else {
        return;
    };
    assert_eq!(
        db.value(
            "SELECT has_function_privilege('public', 'cluster_fence(bigint)'::regprocedure, \
             'EXECUTE')::int"
        ),
        0
    );
    let schema = db.config.schema.clone();
    let opens = || PostgresLeaseStore::open(&db.config, &Fence::new()).map(|_| ());
    opens().unwrap();
    // The node report's function too: it writes the rows the runtime role may not.
    for (name, f) in [
        ("cluster_fence", "cluster_fence(bigint)"),
        (
            "cluster_node_report",
            "cluster_node_report(text, bytea, text, bigint, text)",
        ),
    ] {
        let fixed = format!("ALTER FUNCTION {f} SET search_path = pg_catalog, {schema}, pg_temp");
        for (change, undo) in [
            (
                format!("GRANT EXECUTE ON FUNCTION {f} TO PUBLIC"),
                format!("REVOKE EXECUTE ON FUNCTION {f} FROM PUBLIC"),
            ),
            (
                format!("ALTER FUNCTION {f} SECURITY INVOKER"),
                format!("ALTER FUNCTION {f} SECURITY DEFINER"),
            ),
            (
                format!("ALTER FUNCTION {f} SET search_path = public"),
                fixed.clone(),
            ),
            (
                format!("ALTER FUNCTION {f} RESET search_path"),
                fixed.clone(),
            ),
            (
                format!("ALTER FUNCTION {f} SET work_mem = '1MB'"),
                format!("ALTER FUNCTION {f} RESET work_mem"),
            ),
        ] {
            db.sql(&change).unwrap();
            let err = opens().unwrap_err();
            assert!(err.to_string().contains(name), "{change}: {err}");
            db.sql(&undo).unwrap();
            opens().unwrap();
        }
    }
    db.sql("DROP FUNCTION cluster_fence(bigint)").unwrap();
    let err = opens().unwrap_err();
    assert!(err.to_string().contains("cluster_fence"), "{err}");
}

/// With admission required (the server's fence, ADR-0037 section 2), every write and every
/// enforcement read of the store traits acts only inside the scope the admission allows: no
/// scope, the scope of another term or epoch, and the takeover's scope once the term is
/// admitted are each refused by the fence alone, before the database (the fence keeps its
/// epoch); the admitted term's scope is not refused. The methods are those of
/// [`every_write_and_enforcement_read_is_fenced`], read from the trait sources, so a method
/// added later is covered here too.
#[test]
fn every_fenced_method_acts_only_in_an_admitted_scope() {
    use attenuo_audit::FenceScope;
    let Some(config) = base("every_fenced_method_acts_only_in_an_admitted_scope") else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    let keys = keys(&issuer);
    let log = signed(&schema, &issuer, 2);
    let sealed = sealed(&schema);
    for i in 0..3 {
        log.append(record(100 + i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    let fence = &schema.fence;
    fence.require_admission();
    // Nothing admitted yet: not even the store's own threads act.
    assert!(!fence.background_allowed());
    assert!(fence.begin_takeover(1, 7, 1));
    assert!(!fence.background_allowed());
    assert!(fence.open_background(1, 7, 1));
    assert!(fence.background_allowed());
    assert!(!fence.admit(2, 7, 1), "an epoch the fence does not hold");
    assert!(!fence.admit(1, 8, 1), "another term than the takeover's");
    let serving_scope = || FenceScope::Serving.run(|| log.append(record(300)).map(|_| ()));
    assert!(
        fenced(&serving_scope()).is_some(),
        "the server's threads wait for the term"
    );
    assert!(fence.admit(1, 7, 1));
    assert_eq!(fence.admitted(), Some((1, 7)));
    let r = serving_scope();
    assert!(fenced(&r).is_none(), "{r:?}");
    let admitted = FenceScope::Term { term: 7, epoch: 1 };
    let refused_scopes = [
        None,
        Some(FenceScope::Term { term: 6, epoch: 1 }),
        Some(FenceScope::Term { term: 7, epoch: 2 }),
        Some(FenceScope::Takeover {
            term: 7,
            epoch: 1,
            attempt: 1,
        }),
    ];
    let mut wrong = Vec::new();
    let mut checked = 0;
    for (t, m, class) in CLASSES {
        if matches!(class, Fenced::Plain(_)) {
            continue;
        }
        for scope in refused_scopes {
            let run = || {
                call(t, m, store_for(t, &schema.admin, &sealed), &log, &keys)
                    .unwrap_or_else(|| panic!("no call for {t}::{m}: add one"))
            };
            let r = match scope {
                Some(s) => s.run(run),
                None => run(),
            };
            let got = fenced(&r);
            if got.map(|(_, e)| e) != Some(Some(1)) || fence.epoch() != Some(1) {
                wrong.push(format!("{t}::{m} under {scope:?}: {r:?}"));
            }
            checked += 1;
        }
        let r =
            admitted.run(|| call(t, m, store_for(t, &schema.admin, &sealed), &log, &keys).unwrap());
        if fenced(&r).is_some() {
            wrong.push(format!("{t}::{m} under the admitted scope: {r:?}"));
        }
    }
    assert!(wrong.is_empty(), "not as admitted:\n{}", wrong.join("\n"));
    assert!(checked > 400, "{checked}");
    // A new epoch drops the admission; so does a withdrawal.
    fence.withdraw();
    assert_eq!(fence.admitted(), None);
    let r = admitted.run(|| log.append(record(200)).map(|_| ()));
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
}

/// A store write whose admission is withdrawn while its transaction waits for a lock (its
/// term lost, a takeover attempt cut off) commits nothing: the admission is asked again just
/// before the commit (round four of the PR 7b-1 review).
#[test]
fn a_write_whose_admission_goes_while_it_waits_commits_nothing() {
    use attenuo_audit::FenceScope;
    let Some(config) = base("a_write_whose_admission_goes_while_it_waits_commits_nothing") else {
        return;
    };
    let schema = Schema::new(config);
    let (s, gate, w) = (
        schema.open(|_| {}),
        schema.open(|_| {}),
        schema.open(|_| {}),
    );
    let fence = &schema.fence;
    std::thread::scope(|scope| {
        // An insert of the same id, not committed (begun before admission is required): the
        // register waits for it.
        let insert = hold(
            scope,
            &gate,
            "INSERT INTO leases (id, parent, expires_at) \
             VALUES ('C', NULL, '2099-01-01T00:00:00Z')"
                .into(),
            false,
        );
        fence.require_admission();
        assert!(fence.begin_takeover(1, 7, 1));
        assert!(fence.open_background(1, 7, 1));
        assert!(fence.admit(1, 7, 1));
        let s = &s;
        let register = scope.spawn(move || {
            FenceScope::Term { term: 7, epoch: 1 }
                .run(|| s.register(&LeaseId::new("C"), None, now() + time::Duration::hours(1)))
        });
        assert!(wait_blocked(&w, insert.pid, 1, || register.is_finished()));
        fence.withdraw();
        insert.finish();
        let r = register.join().unwrap();
        assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    });
    // Nothing went in.
    assert!(fence.begin_takeover(1, 8, 1));
    FenceScope::Takeover {
        term: 8,
        epoch: 1,
        attempt: 1,
    }
    .run(|| {
        schema.admin.with_write_tx(|_, tx| {
            tx.batch(
                "DO $c$ BEGIN IF EXISTS (SELECT 1 FROM leases WHERE id = 'C') THEN \
                 RAISE EXCEPTION 'committed'; END IF; END $c$",
            )
        })
    })
    .unwrap();
}

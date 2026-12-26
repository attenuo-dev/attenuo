//! The lease holder's own steps (plan PR 7a): when a renewal counts and from when, which
//! answers clear the fence, which drop the connection, and that the stores' refusals hold
//! between a pass's steps. Each test runs on a schema of its own; none sleeps.

use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{
    AuditLog, AuditRetention, AuditSink, Fence, LeaderConfig, LeaderLease, LeaderRole,
    LeaseRegistry, PostgresAudit, PostgresLeaseStore,
};
use attenuo_core::LeaseId;

use crate::audit::{issuer, limits, now, prune_record, roles_ready, signed};
use crate::cluster::{fenced, leader, Bare};
use crate::common::record;
use crate::{base, eventually, hold, wait_blocked, Schema};

/// A renewal whose transaction failed (a lock wait cut off) or got a warning drops its
/// connection: the next one runs on a new backend.
#[test]
fn a_renewal_that_failed_or_warned_drops_its_connection() {
    let Some(db) = Bare::new("a_renewal_that_failed_or_warned_drops_its_connection") else {
        return;
    };
    let mut a = db.lease("a", 2_000, 200, 500);
    assert_eq!(a.tick().unwrap(), leader(1));
    let pid = a.backend_pid().unwrap();
    let sa = db.store(&Bare::pinned(1));
    std::thread::scope(|s| {
        let held = hold(
            s,
            &sa,
            "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        // The server's lock or statement timeout, or the tick's own deadline: any failure.
        assert!(a.renew().is_err());
        held.finish();
    });
    let pid2 = a.backend_pid().unwrap();
    assert_ne!(pid2, pid, "the connection was kept after a failed renewal");
    a.warn_on_next_transaction();
    assert!(a.renew().is_err());
    assert_ne!(a.backend_pid().unwrap(), pid2, "kept after a warning");
}

/// The self-fence runs from when the renewal was sent, not from its answer: a renewal held
/// up by a lock counts from before the wait.
#[test]
fn a_renewal_counts_from_when_it_was_sent() {
    let Some(db) = Bare::new("a_renewal_counts_from_when_it_was_sent") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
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
            (r, a.last_renewed(), a.fence().until_for_tests())
        });
        assert!(wait_blocked(&db.admin, held.pid, 1, || renewal.is_finished()));
        let blocked_at = Instant::now();
        held.finish();
        let (r, last, until) = renewal.join().unwrap();
        assert_eq!(r.unwrap(), Some(1));
        assert!(
            last.unwrap() < blocked_at,
            "the renewal's time was taken after it was sent"
        );
        // The fence ends at the send time plus the TTL less the margin, so before the wait
        // ended plus that.
        assert!(until.unwrap() < blocked_at + Duration::from_millis(29_000));
    });
}

/// The fence's time left after a renewal: the TTL less the margin, counted from the send.
#[test]
fn the_fence_runs_out_at_the_send_time_plus_the_ttl_less_the_margin() {
    let Some(db) = Bare::new("the_fence_runs_out_at_the_send_time_plus_the_ttl_less_the_margin")
    else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 2_000);
    let before = Instant::now();
    assert_eq!(a.tick().unwrap(), leader(1));
    let left = a.fence().time_left().unwrap();
    let after = Instant::now();
    let sent = a.last_renewed().unwrap();
    assert!(before <= sent && sent <= after);
    assert_eq!(
        a.fence().until_for_tests(),
        Some(sent + Duration::from_millis(28_000))
    );
    // Read between the send and `after`.
    let full = Duration::from_millis(28_000);
    assert!(left <= full && left >= full - (after - sent), "{left:?}");
}

/// Past its self-fence, with the lease not run out in the database, a node's store calls are
/// refused before they reach the database: no fence statement is counted.
#[test]
fn past_the_self_fence_store_calls_are_refused_locally() {
    let Some(db) = Bare::new("past_the_self_fence_store_calls_are_refused_locally") else {
        return;
    };
    // The self-fence 1 s after the renewal, the lease 3 s.
    let mut a = db.lease("a", 3_000, 200, 2_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let sa = db.store(&a.fence());
    let writes = sa.write_counters().0;
    let reads = sa.fenced_reads();
    let fence = a.fence();
    assert!(eventually(|| !fence.is_leading()), "never fenced itself");
    assert!(db.rows_are(a.node_id(), 1));
    let r = sa.register(&LeaseId::new("x"), None, now());
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    let r = sa.is_active(&LeaseId::new("x"), now());
    assert_eq!(fenced(&r), Some((false, Some(1))), "{r:?}");
    assert_eq!(sa.write_counters().0, writes);
    assert_eq!(sa.fenced_reads(), reads);
}

/// A renewal, and a takeover attempt, that find another leader clear the fence, each by
/// itself.
#[test]
fn finding_another_leader_clears_the_fence() {
    let Some(db) = Bare::new("finding_another_leader_clears_the_fence") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    db.run_out();
    assert_eq!(b.tick().unwrap(), leader(2));
    assert!(a.fence().is_leading());
    assert_eq!(a.renew().unwrap(), None);
    assert!(
        !a.fence().is_leading(),
        "the renewal found b and kept the fence"
    );
    db.run_out();
    assert_eq!(a.try_take_over().unwrap(), leader(3));
    db.run_out();
    assert_eq!(b.tick().unwrap(), leader(4));
    assert!(a.fence().is_leading());
    assert!(matches!(
        a.try_take_over().unwrap(),
        LeaderRole::Standby { epoch: 4, .. }
    ));
    assert!(
        !a.fence().is_leading(),
        "the takeover attempt found b and kept the fence"
    );
}

/// `observe` never takes the lease: a node that holds it renews it, and one that does not
/// stays a standby even when the lease ran out, so another node can take it.
#[test]
fn observing_renews_a_held_lease_and_never_takes_one() {
    let Some(db) = Bare::new("observing_renews_a_held_lease_and_never_takes_one") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(
        a.observe().unwrap(),
        LeaderRole::Standby {
            leader: None,
            epoch: 0
        }
    );
    assert_eq!(a.tick().unwrap(), leader(1));
    assert_eq!(a.observe().unwrap(), leader(1), "renewed");
    db.run_out();
    assert!(matches!(
        b.observe().unwrap(),
        LeaderRole::Standby { epoch: 1, .. }
    ));
    assert!(!b.fence().is_leading());
    a.step_down().unwrap();
    assert!(matches!(
        a.observe().unwrap(),
        LeaderRole::Standby { epoch: 1, .. }
    ));
    assert!(
        !a.fence().is_leading(),
        "its own run-out lease is not adopted"
    );
    assert_eq!(b.tick().unwrap(), leader(2));
}

/// A node that finds the lease naming itself (after it stepped down) renews it before it
/// leads: a standby then finds a live lease.
#[test]
fn adopting_its_own_lease_renews_it() {
    let Some(db) = Bare::new("adopting_its_own_lease_renews_it") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    a.step_down().unwrap();
    assert_eq!(a.tick().unwrap(), leader(1));
    assert!(a.fence().is_leading());
    assert!(
        matches!(b.tick().unwrap(), LeaderRole::Standby { epoch: 1, .. }),
        "a leads on a lease that had run out"
    );
}

/// A warning the server sends with the `COMMIT` itself (from a deferred trigger, as the
/// not-replicated warning comes with the commit) is seen before the renewal counts.
#[test]
fn a_warning_with_the_commit_is_seen() {
    let Some(db) = Bare::new("a_warning_with_the_commit_is_seen") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let first = a.last_renewed().unwrap();
    db.sql(
        "CREATE FUNCTION test_warn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
         RAISE WARNING 'test: at commit'; RETURN NULL; END $f$; \
         CREATE CONSTRAINT TRIGGER test_warn AFTER UPDATE ON cluster_lease \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_warn()",
    )
    .unwrap();
    for i in 0..30 {
        let err = a
            .renew()
            .expect_err("a renewal with a warning at its commit counted");
        assert!(err.to_string().contains("warning"), "{i}: {err}");
        assert_eq!(a.last_renewed(), Some(first));
    }
}

/// A session whose `client_min_messages` hides warnings (set for the role or the database):
/// the lease's transaction sets it back first, so a warning still stops a renewal; a
/// renewal without one counts.
#[test]
fn a_warning_is_seen_when_the_session_hides_warnings() {
    let Some(mut db) = Bare::new("a_warning_is_seen_when_the_session_hides_warnings") else {
        return;
    };
    db.config.session_settings = vec![("client_min_messages".into(), "error".into())];
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let first = a.last_renewed().unwrap();
    a.warn_on_next_transaction();
    let err = a.renew().unwrap_err();
    assert!(err.to_string().contains("warning"), "{err}");
    assert_eq!(a.last_renewed(), Some(first));
    assert_eq!(a.renew().unwrap(), Some(1));
    assert!(a.last_renewed().unwrap() > first);
}

/// The lease holder and the stores work as the runtime role, not only as a superuser.
#[test]
fn the_lease_works_as_the_runtime_role() {
    const TEST: &str = "the_lease_works_as_the_runtime_role";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let db = Bare::new(TEST).unwrap();
    let mut rc = db.config.clone();
    rc.session_role = Some("attenuo_runtime".into());
    let lease = |name: &str| LeaderLease::new(&rc, LeaderConfig::new(name)).unwrap();
    let (mut a, mut b) = (lease("a"), lease("b"));
    assert_eq!(a.tick().unwrap(), leader(1));
    assert_eq!(a.tick().unwrap(), leader(1));
    assert!(matches!(
        b.tick().unwrap(),
        LeaderRole::Standby { epoch: 1, .. }
    ));
    let sa = PostgresLeaseStore::open(&rc, &a.fence()).unwrap();
    sa.register(&LeaseId::new("x"), None, now() + time::Duration::hours(1))
        .unwrap();
    assert!(sa.is_active(&LeaseId::new("x"), now()).unwrap());
    a.step_down().unwrap();
    assert_eq!(b.tick().unwrap(), leader(2));
    a.fence().pin_for_tests(1);
    let r = sa.revoke(&LeaseId::new("x"), "late", now());
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    assert!(matches!(
        a.tick().unwrap(),
        LeaderRole::Standby { epoch: 2, .. }
    ));
    let sb = PostgresLeaseStore::open(&rc, &b.fence()).unwrap();
    assert_eq!(sb.revoke(&LeaseId::new("x"), "b", now()).unwrap(), 1);
}

/// A signer that runs a hook once, inside its next signature: between a checkpoint pass's
/// snapshot and its store.
struct Deposer {
    key: ring::signature::Ed25519KeyPair,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl attenuo_token::ExternalSigner for Deposer {
    fn backend(&self) -> &'static str {
        "deposer"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        use ring::signature::KeyPair as _;
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().unwrap(),
        )
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        if let Some(h) = self.hook.lock().unwrap().take() {
            h();
        }
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// Run `f` with `admin` in the first fenced read of `log`'s store, on whatever thread, that
/// comes after the prune committed (its anchor row is in the database). A read of the
/// checkpoint signer that runs while the prune is still open does not take it: the hook is
/// set again for the next read.
fn after_the_prune_committed(
    log: Arc<PostgresAudit>,
    admin: PostgresLeaseStore,
    f: impl FnOnce(&PostgresLeaseStore) + Send + 'static,
) {
    let store = Arc::clone(&log);
    log.store().after_next_fenced_read(move || {
        let anchors = admin
            .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM audit_anchors"))
            .unwrap();
        if anchors == 0 {
            after_the_prune_committed(store, admin, f);
        } else {
            f(&admin);
        }
    });
}

/// A node deposed between the checkpoint signer's snapshot and its store: the pass answers
/// `LeaderFenced` at the epoch it held (the write's refusal), and the signer is not latched.
#[test]
fn a_signer_deposed_between_its_snapshot_and_its_store_is_fenced() {
    let Some(config) = base("a_signer_deposed_between_its_snapshot_and_its_store_is_fenced") else {
        return;
    };
    let schema = Schema::new(config);
    let rng = ring::rand::SystemRandom::new();
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let signer = Arc::new(Deposer {
        key: ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
        hook: Mutex::new(None),
    });
    let issuer = attenuo_token::Issuer::with_external_signer(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        signer.clone(),
    )
    .unwrap();
    let log = signed(&schema, &issuer, 1_000);
    log.append(record(1)).unwrap();
    let cfg = schema.config.clone();
    let admin = PostgresLeaseStore::open(&schema.config, &Fence::new()).unwrap();
    let (tx, rx) = mpsc::channel();
    *signer.hook.lock().unwrap() = Some(Box::new(move || {
        admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
        let other = lead_for_tests(&cfg).unwrap();
        tx.send(other.epoch()).unwrap();
    }));
    let r = log.checkpoint_signed(now());
    assert_eq!(rx.try_recv().unwrap(), Some(2), "the hook ran in the pass");
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    assert_eq!(log.signer_state().1, None, "latched");
    // No fault of the signer, and no unsigned entries of a node that does not lead.
    assert_eq!(log.signer_stats(), attenuo_audit::SignerStats::default());
}

/// An append that commits after the checkpoint signer's snapshot began (right after its
/// fence statement) does not latch the signer: what was handed over is read before the
/// snapshot.
#[test]
fn a_head_committed_after_the_signers_snapshot_began_does_not_latch_it() {
    let Some(config) = base("a_head_committed_after_the_signers_snapshot_began_does_not_latch_it")
    else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = Arc::new(signed(&schema, &issuer, 2));
    log.append(record(1)).unwrap();
    let (tx, rx) = mpsc::channel();
    let other = Arc::clone(&log);
    log.store().after_next_fenced_read(move || {
        let r = other.append(record(3)).map(|e| e.seq);
        tx.send((std::thread::current().id(), r.map_err(|e| e.to_string())))
            .unwrap();
    });
    let me = std::thread::current().id();
    log.append(record(2)).unwrap();
    let (thread, appended) = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_ne!(thread, me, "the hook ran on the signer's thread");
    assert_eq!(appended, Ok(3));
    let settled = log.settle_checkpoints();
    assert_eq!(log.signer_state(), (false, None), "{settled:?}");
    settled.unwrap();
}

/// A prune that committed, then found the node deposed when it read the checkpoint after
/// its boundary: the prune is answered as done, with no checkpoint after it, not as
/// `NotLeader` (the delete is in the database).
#[test]
fn a_committed_prune_is_answered_as_done_when_deposed_after() {
    let Some(config) = base("a_committed_prune_is_answered_as_done_when_deposed_after") else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = Arc::new(signed(&schema, &issuer, 2));
    // Settled after each append: the signer signs one boundary a pass (the newest it sees),
    // so appends it did not watch one by one may leave no checkpoint at 4.
    for i in 1..=6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let cfg = schema.config.clone();
    let admin = PostgresLeaseStore::open(&schema.config, &Fence::new()).unwrap();
    let (tx, rx) = mpsc::channel();
    let same = Arc::clone(&log);
    // The first fenced read of the log's store after the prune committed deposes the node.
    log.on_next_prune_signed(move || {
        after_the_prune_committed(same, admin, move |admin| {
            admin
                .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
                .unwrap();
            tx.send(lead_for_tests(&cfg).unwrap()).unwrap();
        });
    });
    let done = log
        .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let fence = rx.try_recv().expect("deposed after the commit");
    assert_eq!(fence.epoch(), Some(2));
    assert_eq!(done.checkpoint_after, None);
    assert!(!done.already);
    // The prune is in the database, as answered. The deposed node's fence holds no epoch
    // (its refused read deposed it), so its reads are refused before the database.
    let r = log.newest_anchor();
    assert_eq!(fenced(&r), Some((false, None)), "{r:?}");
    let raw = PostgresLeaseStore::open(&schema.config, &Fence::new()).unwrap();
    let stored = raw
        .with_raw_tx(|tx| tx.value_i64("SELECT max(prune_seq) FROM audit_anchors"))
        .unwrap();
    assert_eq!(u64::try_from(stored).unwrap(), done.anchor.anchor.prune_seq);
}

/// Something in the lease's own transaction that sets `client_min_messages` past `warning`
/// (here a trigger) is caught before the commit: the renewal is refused, as a warning would
/// not reach it.
#[test]
fn a_renewal_that_hides_warnings_is_refused() {
    let Some(db) = Bare::new("a_renewal_that_hides_warnings_is_refused") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let first = a.last_renewed().unwrap();
    db.sql(
        "CREATE FUNCTION test_hide() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
         PERFORM set_config('client_min_messages', 'error', true); \
         RAISE WARNING 'test: hidden'; RETURN NEW; END $f$; \
         CREATE TRIGGER test_hide BEFORE UPDATE ON cluster_lease \
         FOR EACH ROW EXECUTE FUNCTION test_hide()",
    )
    .unwrap();
    let err = a.renew().unwrap_err();
    assert!(err.to_string().contains("client_min_messages"), "{err}");
    assert_eq!(a.last_renewed(), Some(first));
}

/// A committed prune whose read of the checkpoint after it fails for another reason than the
/// fence answers that error: only a deposed node's refusal is taken as "done, no checkpoint".
#[test]
fn a_committed_prune_answers_another_read_error() {
    let Some(config) = base("a_committed_prune_answers_another_read_error") else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = Arc::new(signed(&schema, &issuer, 2));
    // Settled after each append: the signer signs one boundary a pass (the newest it sees),
    // so appends it did not watch one by one may leave no checkpoint at 4.
    for i in 1..=6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let admin = PostgresLeaseStore::open(&schema.config, &Fence::new()).unwrap();
    let same = Arc::clone(&log);
    // After the commit, the next fenced read finds the checkpoints gone (a broken schema).
    log.on_next_prune_signed(move || {
        after_the_prune_committed(same, admin, |admin| {
            admin
                .execute_batch("ALTER TABLE checkpoints RENAME TO checkpoints_gone")
                .unwrap();
        });
    });
    let r = log.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record);
    assert!(r.is_err(), "{r:?}");
    assert_eq!(fenced(&r), None, "{r:?}");
    assert_eq!(schema.fence.epoch(), Some(1), "the node still leads");
}

/// A standby's takeover attempt that finds a live lease takes no lock on it: the leader's
/// renewal, made while the standby's transaction is still open after its probe, does not
/// wait for it.
#[test]
fn a_standby_probing_a_live_lease_takes_no_row_lock() {
    let Some(db) = Bare::new("a_standby_probing_a_live_lease_takes_no_row_lock") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    let b_pid = b.backend_pid().unwrap();
    let (probed, probed_rx) = mpsc::channel::<()>();
    let (go, go_rx) = mpsc::channel::<()>();
    b.after_next_probe(move || {
        probed.send(()).unwrap();
        let _ = go_rx.recv();
    });
    std::thread::scope(|s| {
        let standby = s.spawn(|| b.try_take_over());
        probed_rx.recv().expect("the standby probed the lease");
        let renewal = s.spawn(|| a.renew());
        let blocked = wait_blocked(&db.admin, b_pid, 1, || renewal.is_finished());
        drop(go);
        let renewed = renewal.join().unwrap();
        let role = standby.join().unwrap().unwrap();
        assert!(!blocked, "the renewal waited for the standby's probe");
        assert_eq!(renewed.unwrap(), Some(1));
        assert!(
            matches!(role, LeaderRole::Standby { epoch: 1, .. }),
            "{role:?}"
        );
    });
}

/// A standby's checkpoint signer and drain (plan PR 7b): started on a handle whose node does not
/// lead, with records owed a checkpoint, the signer passes idle and is not counted as failing,
/// so a standby's readiness and logs show no fault; it signs nothing. A pass after the step
/// down of a leader is quiet the same way.
#[test]
fn a_standby_signer_is_quiet_and_not_failing() {
    let Some(config) = base("a_standby_signer_is_quiet_and_not_failing") else {
        return;
    };
    let schema = Schema::new(config);
    let issuer = issuer();
    // The leader owes a checkpoint (every 1_000 records: none is signed by itself).
    let leader = signed(&schema, &issuer, 1_000);
    leader.append(record(1)).unwrap();
    let standby = PostgresAudit::open(&schema.config, &Fence::new())
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1);
    standby.start();
    // The first pass at start, and one more after the retry interval.
    assert!(eventually(|| standby.signer_passes() >= 2), "no pass ran");
    assert_eq!(standby.signer_state(), (false, None));
    assert_eq!(leader.last_checkpoint().unwrap(), None, "a standby signed");
}

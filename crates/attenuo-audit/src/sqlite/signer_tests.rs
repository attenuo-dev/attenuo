//! The checkpoint signer's thread (ADR-0035 as amended by ADR-0037 section 6): checkpoints
//! are signed after the commit, off the write lock, from what the store owes.
//!
//! The signer here is held at a gate the test opens, so that "while a signature is pending"
//! is a state the test waits for on a channel, not a sleep. Waits on a channel have a long
//! timeout ([`WAIT`]) only so that a regression fails instead of hanging.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_core::{Decision, LeaseId, RecordKind};
use time::macros::datetime;

use super::leases::SqliteLeaseStore;
use super::log::{SqliteAudit, SqliteTx, SIGNING_BUDGET};
use super::retention::PruneLimits;
use super::signer::{RETRY_EVERY, STOP_WAIT};
use super::tests::{issuer, own_record, record, revocation};
use super::{ExportSinkSpec, ExportStart, PruneGuard};
use crate::audit_store::{AuditExportCursors, AuditLog, AuditRetention};
use crate::chain_engine::{
    ordinary_tail_limit, slack_eligible, slack_tail_limit, store_checkpoint, store_signed,
    PROMOTE_NO_DRIFT, PROMOTE_TOOL,
};
use crate::checkpoint::Checkpoint;
use crate::error::AuditError;
use crate::log::AuditSink;
use crate::store::LeaseRegistry;

/// How long a test waits on a channel before it calls the step that should have happened
/// missing. Never reached when the code is right.
const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Gate {
    Good,
    Down,
    /// Wait until the test opens the gate, whatever the deadline (a signer that ignores it).
    Hold,
    /// Take almost all of the deadline it is given, then sign (a slow signer that honours its
    /// deadline, as the Vault backend does).
    UntilDeadline,
}

/// An external signer that says on `entered` each time it is asked, and can be held there.
struct GateSigner {
    key: ring::signature::Ed25519KeyPair,
    mode: Mutex<Gate>,
    entered: Mutex<mpsc::Sender<()>>,
    open: Mutex<mpsc::Receiver<()>>,
}

/// The test's side of a [`GateSigner`]: dropping `open` (a panic in the test) lets a held
/// signature go.
struct Handles {
    signer: Arc<GateSigner>,
    issuer: attenuo_token::Issuer,
    entered: mpsc::Receiver<()>,
    open: mpsc::Sender<()>,
}

impl Handles {
    fn new(mode: Gate) -> Self {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (entered_tx, entered) = mpsc::channel();
        let (open, open_rx) = mpsc::channel();
        let signer = Arc::new(GateSigner {
            key: ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            mode: Mutex::new(mode),
            entered: Mutex::new(entered_tx),
            open: Mutex::new(open_rx),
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
        Self {
            signer,
            issuer,
            entered,
            open,
        }
    }

    fn set(&self, mode: Gate) {
        *self.signer.mode.lock().unwrap() = mode;
    }

    /// Wait until the signer is asked (and, in [`Gate::Hold`], is held).
    fn wait_entered(&self) {
        self.entered
            .recv_timeout(WAIT)
            .expect("the signer was asked for a signature");
    }

    /// Let one held signature go.
    fn release(&self) {
        self.open.send(()).unwrap();
    }
}

impl attenuo_token::ExternalSigner for GateSigner {
    fn backend(&self) -> &'static str {
        "gate"
    }
    fn public_key(&self) -> [u8; 32] {
        use ring::signature::KeyPair as _;
        self.key.public_key().as_ref().try_into().unwrap()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        self.sign_by(message, Instant::now() + SIGNING_BUDGET)
    }
    fn sign_by(
        &self,
        message: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, attenuo_token::SignerError> {
        let mode = *self.mode.lock().unwrap();
        let _ = self.entered.lock().unwrap().send(());
        match mode {
            Gate::Good => {}
            Gate::Down => {
                return Err(attenuo_token::SignerError::new(
                    "gate",
                    attenuo_token::SignerErrorKind::Unavailable,
                    "switched off",
                ))
            }
            // A closed channel (the test is gone) lets it go too.
            Gate::Hold => {
                let _ = self.open.lock().unwrap().recv();
            }
            Gate::UntilDeadline => {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .saturating_sub(Duration::from_millis(100));
                let _ = self.open.lock().unwrap().recv_timeout(left);
            }
        }
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// Sends on drop: put in a checkpoint hook, it says when the store's `Inner` (which owns the
/// hook) is gone.
struct DropSignal(Mutex<mpsc::Sender<()>>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        let _ = self.0.lock().unwrap().send(());
    }
}

fn hook_channel() -> (
    impl Fn(&Checkpoint) + Send + Sync + 'static,
    mpsc::Receiver<Checkpoint>,
) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    (
        move |cp: &Checkpoint| {
            let _ = tx.lock().unwrap().send(cp.clone());
        },
        rx,
    )
}

fn limits() -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now: datetime!(2027-06-01 00:00 UTC),
    }
}

fn prune_record(args: &serde_json::Value) -> attenuo_core::DecisionRecord {
    let mut r = own_record(
        99,
        RecordKind::Admin,
        crate::checkpoint::PRUNE_TOOL,
        Decision::Allow,
    );
    r.arguments_digest =
        attenuo_core::ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, args.clone())
            .arguments_digest();
    r
}

fn checkpoint_seqs(log: &SqliteAudit) -> Vec<u64> {
    log.checkpoints_between(0, u64::MAX)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect()
}

/// The bounds, as numbers: ordinary records stop at `every + min(64, every) - 1` entries
/// past the newest checkpoint, slack records at `every + 2 x min(64, every) - 1`. At
/// `every = 1000` that is 1,063 and 1,127 (ADR-0037 section 6; the old bound was 1,063 past
/// the missed boundary for both).
#[test]
fn the_tail_bounds_are_every_plus_one_and_two_slacks() {
    for (every, ordinary, slack) in [
        (1, 2, 3),
        (4, 8, 12),
        (64, 128, 192),
        (100, 164, 228),
        (1000, 1064, 1128),
    ] {
        assert_eq!(ordinary_tail_limit(every), ordinary, "{every}");
        assert_eq!(slack_tail_limit(every), slack, "{every}");
    }
}

/// The same numbers through the store, at `every = 1000` with the signer down from the start:
/// 1,063 ordinary entries are written, the next one is refused, then 64 revocations in the
/// slack, and the next one is refused. The log holds 1,127 unsigned entries and no more.
#[test]
fn at_every_1000_the_log_stops_at_1063_then_1127_unsigned_entries() {
    let h = Handles::new(Gate::Down);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 1000);
    let mut i = 0;
    while log.append(record(i)).is_ok() {
        i += 1;
    }
    assert_eq!(log.len().unwrap(), 1063);
    assert!(matches!(log.append(record(i)), Err(AuditError::Signer(_))));
    while log.append_with_slack(revocation(i)).is_ok() {
        i += 1;
    }
    assert_eq!(log.len().unwrap(), 1127);
    assert!(matches!(
        log.append_with_slack(revocation(i)),
        Err(AuditError::Signer(_))
    ));
    assert!(log.last_checkpoint().unwrap().is_none());
    assert_eq!(log.len().unwrap(), 1127);
}

/// Requirement 3: a slow signer never holds the write lock. With the signer held inside its
/// signature of the checkpoint at 3, a revocation, an ordinary append and a lease store
/// write on the same file all commit at once; the checkpoint is stored once the signer
/// answers, over the entry it was signed for.
#[test]
fn a_revocation_commits_while_a_checkpoint_signature_is_pending() {
    let h = Handles::new(Gate::Hold);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = Arc::new(
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(h.issuer.detached_signer(), 3),
    );
    let leases = SqliteLeaseStore::open(&path).unwrap();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    // Seq 3 owes a checkpoint: the signer's thread is now held inside the signature.
    h.wait_entered();

    let (done_tx, done) = mpsc::channel();
    let writer = Arc::clone(&log);
    std::thread::spawn(move || {
        let revoked = writer.append_with_slack(revocation(3)).map(|e| e.seq);
        let ordinary = writer.append(record(4)).map(|e| e.seq);
        let lease = leases.register(
            &LeaseId::new("l-pending"),
            None,
            datetime!(2026-10-23 13:00 UTC),
        );
        let _ = done_tx.send((revoked, ordinary, lease.is_ok()));
    });
    let (revoked, ordinary, lease) = done
        .recv_timeout(WAIT)
        .expect("the writes did not wait for the pending signature");
    assert_eq!(revoked.unwrap(), 4);
    assert_eq!(ordinary.unwrap(), 5);
    assert!(lease);
    assert!(log.last_checkpoint().unwrap().is_none(), "still pending");

    h.set(Gate::Good);
    h.release();
    log.settle_checkpoints().unwrap();
    let cp = log.last_checkpoint().unwrap().unwrap();
    let e3 = log.entry_at(3).unwrap().unwrap();
    assert_eq!((cp.seq, cp.head_hash), (3, e3.entry_hash));
    assert_eq!(cp.at, "2026-10-23T12:00:02Z", "the entry's own time");
    assert_eq!(checkpoint_seqs(&log), [3]);
}

/// Requirement 3, at the bound: an ordinary append that waits for the held signer (on the
/// writer's thread) does not hold up a revocation, which goes past the writer's queue and
/// commits in the slack at once. The ordinary append fails when its budget runs out.
#[test]
fn a_revocation_does_not_queue_behind_an_append_waiting_at_the_bound() {
    use super::log::TakeGate;
    let h = Handles::new(Gate::Hold);
    let take = Arc::new(TakeGate::default());
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(h.issuer.detached_signer(), 3)
            .with_take_gate(Arc::clone(&take)),
    );
    // Seq 1 to 5 in one batch past the writer (the take gate would hold an append that went
    // to it): the ordinary bound is 3 + 3 = 6 past no checkpoint. The signature of the
    // checkpoint at 3 is then held.
    log.start_checkpoint_signer();
    let first = log.inner.append_batch((0..5).map(record).collect(), false);
    assert!(first.iter().all(Result::is_ok), "{first:?}");
    h.wait_entered();
    log.never_inline();
    let (tx, rx) = mpsc::channel();
    {
        let (log, tx) = (Arc::clone(&log), tx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(("ordinary", log.append(record(5)).map(|e| e.seq)));
        });
    }
    // The writer has the ordinary record; from here it commits nothing and waits.
    take.wait_taken();
    take.release();
    {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            let _ = tx.send((
                "revocation",
                log.append_with_slack(revocation(5)).map(|e| e.seq),
            ));
        });
    }
    let (first, seq) = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(first, "revocation", "{seq:?}");
    assert_eq!(seq.unwrap(), 6);
    let (second, refused) = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(second, "ordinary");
    assert!(matches!(refused, Err(AuditError::Signer(_))), "{refused:?}");
    h.set(Gate::Good);
    h.release();
    log.settle_checkpoints().unwrap();
    assert_eq!(log.append(record(6)).unwrap().seq, 7);
}

/// Requirement 4: what the store owes is derived from the store. Entries committed with no
/// checkpoint (the process stopped between the commit and the signature: here the signer was
/// down for the whole first life) get it at the next start, from the signer's first pass,
/// with no append. The boundary 3 was passed before this process watched, so the head (4) is
/// checkpointed.
#[test]
fn a_checkpoint_owed_before_a_restart_is_signed_at_start_with_no_append() {
    let h = Handles::new(Gate::Down);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(h.issuer.detached_signer(), 3);
        for i in 0..4 {
            log.append(record(i)).unwrap();
        }
        assert!(log.settle_checkpoints().is_err());
        assert!(log.last_checkpoint().unwrap().is_none());
    }
    h.set(Gate::Good);
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3)
        .with_checkpoint_hook(hook);
    assert!(log.last_checkpoint().unwrap().is_none());
    log.start_checkpoint_signer();
    let cp = created
        .recv_timeout(WAIT)
        .expect("the start signs what is owed");
    assert_eq!(cp.seq, 4);
    assert_eq!(cp.head_hash, log.entry_at(4).unwrap().unwrap().entry_hash);
    assert_eq!(log.len().unwrap(), 4, "no append");
    assert_eq!(checkpoint_seqs(&log), [4]);
}

/// Requirement 4: after an outage the head is checkpointed as soon as the signer answers
/// again, with no append: the thread tries again every `RETRY_EVERY` while its last pass
/// failed.
#[test]
fn after_an_outage_the_head_is_checkpointed_with_no_append() {
    let h = Handles::new(Gate::Down);
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3)
        .with_checkpoint_hook(hook);
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    // A pass has failed (the boundary 3).
    assert!(matches!(
        log.settle_checkpoints(),
        Err(AuditError::Signer(_))
    ));
    assert!(created.try_recv().is_err());
    h.set(Gate::Good);
    let back = Instant::now();
    let cp = created
        .recv_timeout(WAIT)
        .expect("the head is checkpointed once the signer answers");
    assert_eq!(cp.seq, 4, "the head, not the missed boundary");
    assert!(back.elapsed() < RETRY_EVERY + WAIT, "{:?}", back.elapsed());
    assert_eq!(log.len().unwrap(), 4, "no append");
}

/// Requirement 6: the store inserts with `INSERT OR IGNORE` and reads the row back. A second
/// insert at the same seq and head hash (signed at another time) returns the stored row and
/// inserts nothing; another head hash at that seq is corruption, and neither is used. A
/// checkpoint signed by a key that is no longer the one in force is not stored
/// (requirement 1), nor one whose entry changed.
#[test]
fn a_checkpoint_insert_returns_the_stored_row_and_refuses_another_hash() {
    let issuer = issuer();
    let other = super::tests::issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    let e3 = log.entry_at(3).unwrap().unwrap();
    let kid = issuer.key_id();
    let first =
        Checkpoint::sign(&issuer.detached_signer(), 3, &e3.entry_hash, e3.record.at).unwrap();
    let later = Checkpoint::sign(
        &issuer.detached_signer(),
        3,
        &e3.entry_hash,
        datetime!(2026-10-24 00:00 UTC),
    )
    .unwrap();
    assert_ne!(first.signature, later.signature);
    let mut forged = first.clone();
    forged.head_hash = "0".repeat(64);
    let swapped =
        Checkpoint::sign(&other.detached_signer(), 3, &e3.entry_hash, e3.record.at).unwrap();
    log.with_connection(|c| {
        let tx = c.transaction()?;
        let mut t = SqliteTx {
            conn: &tx,
            log: None,
        };
        // A key swapped meanwhile: not stored.
        assert!(matches!(
            store_signed(&mut t, &swapped, &kid),
            Err(AuditError::Storage(_))
        ));
        // A head hash the entry does not have: not stored.
        assert!(matches!(
            store_signed(&mut t, &forged, &kid),
            Err(AuditError::Corrupt { seq: 3, .. })
        ));
        assert_eq!(store_signed(&mut t, &first, &kid)?, (first.clone(), true));
        assert_eq!(store_signed(&mut t, &later, &kid)?, (first.clone(), false));
        assert_eq!(store_checkpoint(&mut t, &later)?, (first.clone(), false));
        assert!(matches!(
            store_checkpoint(&mut t, &forged),
            Err(AuditError::Corrupt { seq: 3, .. })
        ));
        tx.commit()?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        log.checkpoints_between(0, 10).unwrap(),
        std::slice::from_ref(&first)
    );
}

/// Requirement 7: a prune signs before its transaction and checks everything again inside
/// it. A head moved by another writer between the signatures and the transaction (here a
/// second handle on the file) refuses the prune with nothing written; a retry signs again
/// over the new head and is made.
#[test]
fn a_prune_whose_head_moved_after_its_signatures_writes_nothing() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(checkpoint_seqs(&log), [4]);
    let other = SqliteAudit::open(&path).unwrap();
    log.on_next_prune_signed(move || {
        assert_eq!(other.append(record(50)).unwrap().seq, 7);
    });
    let err = log
        .prune_through(4, None, &limits(), prune_record)
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(s) if s.contains("changed between")),
        "{err}"
    );
    assert_eq!(log.pruned_through().unwrap(), None);
    assert!(log.newest_anchor().unwrap().is_none());
    assert_eq!(log.len().unwrap(), 7, "the other writer's entry only");
    assert_eq!(
        checkpoint_seqs(&log),
        [4],
        "no \"before\" checkpoint either"
    );

    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    assert_eq!(out.checkpoint_before.unwrap().seq, 7);
    assert_eq!(out.anchor.anchor.prune_seq, 8);
    assert_eq!(out.checkpoint_after.unwrap().seq, 8);
}

/// Requirement 7: the guards are checked again inside the transaction, against the store as
/// it is then. A sink registered by another writer after the signatures holds the prune back
/// (`export_behind`); a key swapped after the signatures refuses it too. Nothing is written
/// either time.
#[test]
fn a_prune_checks_its_guards_and_its_key_again_inside_the_transaction() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = Arc::new(
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer(),
    );
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let other = SqliteAudit::open(&path).unwrap();
    log.on_next_prune_signed(move || {
        other
            .export_register(
                &[ExportSinkSpec {
                    name: "siem".into(),
                    max_lag_records: None,
                    start: ExportStart::Beginning,
                }],
                datetime!(2027-06-01 00:00 UTC),
            )
            .unwrap();
    });
    let err = log
        .prune_through(4, None, &limits(), prune_record)
        .unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::PruneRefused {
                guard: PruneGuard::ExportBehind,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(log.pruned_through().unwrap(), None);
    assert_eq!(checkpoint_seqs(&log), [4]);

    // The sink caught up; now the key is swapped between the signatures and the transaction.
    let through_hash = log.entry_at(6).unwrap().unwrap().entry_hash;
    log.export_commit(
        "siem",
        &super::ExportProgress {
            after: 0,
            through: 6,
            through_hash,
            last_sent: Some(6),
        },
        datetime!(2027-06-01 00:00 UTC),
    )
    .unwrap();
    let swapper = Arc::clone(&log);
    let new_key = super::tests::issuer();
    log.on_next_prune_signed(move || {
        swapper
            .set_checkpoint_signer(new_key.detached_signer())
            .unwrap();
    });
    let err = log
        .prune_through(4, None, &limits(), prune_record)
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(s) if s.contains("the key that signs checkpoints")),
        "{err}"
    );
    assert_eq!(log.pruned_through().unwrap(), None);
    assert_eq!(log.len().unwrap(), 6);
    assert_eq!(checkpoint_seqs(&log), [4]);
}

/// Requirement 7: while a prune signs, an append on the same store waits for it, at most two
/// signing budgets (with a signer that honours its deadline): the prune takes almost a whole
/// budget for each of its two signatures here, and the append is then written.
#[test]
fn an_append_waits_at_most_two_budgets_for_a_prune() {
    let h = Handles::new(Gate::Good);
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(h.issuer.detached_signer(), 4),
    );
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    while h.entered.try_recv().is_ok() {}
    h.set(Gate::UntilDeadline);
    let pruner = Arc::clone(&log);
    let prune = std::thread::spawn(move || pruner.prune_through(4, None, &limits(), prune_record));
    // The prune has its connection and is in its first signature.
    h.wait_entered();
    let asked = Instant::now();
    let e = log.append(record(10)).unwrap();
    let waited = asked.elapsed();
    assert!(waited > SIGNING_BUDGET, "it waited for both: {waited:?}");
    assert!(
        waited < SIGNING_BUDGET * 2 + Duration::from_millis(500),
        "{waited:?}"
    );
    let out = prune.join().unwrap().unwrap();
    assert_eq!(out.checkpoint_before.unwrap().seq, 5);
    assert_eq!((out.anchor.anchor.prune_seq, e.seq), (6, 7));
}

/// Requirement 8: `checkpoint_signed` and `checkpoint_if_new` ask the signer and wait at most
/// the signing budget, even for a signer that ignores its deadline: they answer
/// `signer_unavailable` (a timeout) while it is held, and no write waits meanwhile. Once it
/// answers, the checkpoint asked for is stored.
#[test]
fn a_checkpoint_request_waits_at_most_the_budget() {
    let h = Handles::new(Gate::Hold);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 100);
    log.append(record(0)).unwrap();
    let now = datetime!(2026-10-23 13:00 UTC);
    for ask in 0..2 {
        let asked = Instant::now();
        let got = if ask == 0 {
            log.checkpoint_signed(now).map(Some)
        } else {
            log.checkpoint_if_new(now)
        };
        let took = asked.elapsed();
        match got {
            Err(AuditError::Signer(e)) => {
                assert_eq!(e.kind, attenuo_token::SignerErrorKind::Timeout, "{e}");
            }
            other => panic!("{other:?}"),
        }
        assert!(
            took >= SIGNING_BUDGET - Duration::from_millis(50),
            "{took:?}"
        );
        assert!(
            took < SIGNING_BUDGET + Duration::from_millis(500),
            "{took:?}"
        );
        if ask == 0 {
            h.wait_entered();
        }
        // A write is not held up by the pending signature.
        log.append(record(1 + ask)).unwrap();
    }
    h.set(Gate::Good);
    h.release();
    let cp = log.checkpoint_signed(now).unwrap();
    assert_eq!(cp.seq, 3);
    assert_eq!(log.checkpoint_if_new(now).unwrap(), None);
}

/// Requirement 10: a clean shutdown signs what is owed when the signer answers. The signer
/// was down when the boundary 3 was reached; it is back just before the drop, and the drop's
/// last pass (or a retry just before it) checkpoints the head. The drop does not wait long.
#[test]
fn a_clean_shutdown_signs_what_is_owed() {
    let h = Handles::new(Gate::Down);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    assert!(log.settle_checkpoints().is_err());
    h.set(Gate::Good);
    let dropped = Instant::now();
    drop(log);
    assert!(dropped.elapsed() < STOP_WAIT, "{:?}", dropped.elapsed());
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(checkpoint_seqs(&log), [3]);
}

/// Requirement 10: dropping the store stops its thread, and the store is freed with it.
#[test]
fn dropping_the_store_stops_its_signer_thread() {
    let h = Handles::new(Gate::Good);
    let (gone_tx, gone) = mpsc::channel();
    let signal = DropSignal(Mutex::new(gone_tx));
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3)
        .with_checkpoint_hook(move |_| {
            let _ = &signal;
        });
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    drop(log);
    gone.recv_timeout(WAIT)
        .expect("the store and its thread are gone after the drop");
}

/// Requirement 10: a drop never hangs on a signer that does not answer (one that ignores its
/// deadline): it gives up after `STOP_WAIT`, and the thread, abandoned, writes nothing. When
/// the signer finally returns, the thread exits and the store is freed: nothing leaks.
#[test]
fn a_drop_with_a_held_signer_does_not_hang_or_leak() {
    let h = Handles::new(Gate::Hold);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let (gone_tx, gone) = mpsc::channel();
    let signal = DropSignal(Mutex::new(gone_tx));
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3)
        .with_checkpoint_hook(move |_| {
            let _ = &signal;
        });
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    h.wait_entered();
    let dropped = Instant::now();
    drop(log);
    let took = dropped.elapsed();
    assert!(took >= STOP_WAIT, "{took:?}");
    assert!(took < STOP_WAIT + Duration::from_secs(2), "{took:?}");
    // The thread still waits on its signer and holds the store.
    assert!(gone.try_recv().is_err());
    h.set(Gate::Good);
    h.release();
    gone.recv_timeout(WAIT)
        .expect("the thread exits once its signer returns, and frees the store");
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.len().unwrap(), 3);
    assert!(
        log.last_checkpoint().unwrap().is_none(),
        "an abandoned pass stores nothing"
    );
}

/// Requirement 9: a promotion may use the slack only when its record says that no
/// configuration digest differs (reason `promote_no_config_drift`); with `admin_action` (a
/// digest differs) it may not, nor may another tool with the promotion's reason, nor a
/// promotion that is not an operator's allowed record of server `attenuo`.
#[test]
fn a_promotion_takes_the_slack_only_without_config_drift() {
    let promote = |reason: &str| {
        let mut r = own_record(1, RecordKind::Admin, PROMOTE_TOOL, Decision::Allow);
        r.reason = reason.into();
        r
    };
    assert!(slack_eligible(&promote(PROMOTE_NO_DRIFT)));
    assert!(!slack_eligible(&promote("admin_action")));
    assert!(!slack_eligible(&promote("")));

    let mut r = own_record(1, RecordKind::Admin, "admin.keys.reload", Decision::Allow);
    r.reason = PROMOTE_NO_DRIFT.into();
    assert!(!slack_eligible(&r), "the reason is the promotion's alone");
    let mut r = revocation(1);
    r.reason = PROMOTE_NO_DRIFT.into();
    assert!(!slack_eligible(&r));

    let mut r = promote(PROMOTE_NO_DRIFT);
    r.decision = Decision::Deny;
    assert!(!slack_eligible(&r));
    let mut r = promote(PROMOTE_NO_DRIFT);
    r.originating_subject = "user:mallory".into();
    assert!(!slack_eligible(&r));
    let mut r = promote(PROMOTE_NO_DRIFT);
    r.originating_subject = "urn:attenuo:administrator".into();
    assert!(!slack_eligible(&r));
    let mut r = promote(PROMOTE_NO_DRIFT);
    r.server = "github".into();
    assert!(!slack_eligible(&r));
    let mut r = promote(PROMOTE_NO_DRIFT);
    r.kind = RecordKind::LeaseRevoke;
    assert!(!slack_eligible(&r));
}

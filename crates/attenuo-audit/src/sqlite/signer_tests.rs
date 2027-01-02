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
use super::signer::STOP_WAIT;
use super::tests::{issuer, own_record, record, revocation};
use super::{ExportSinkSpec, ExportStart, PruneGuard};
use crate::audit_store::{AuditExportCursors, AuditLog, AuditRetention};
use crate::chain::ChainRef;
use crate::chain_engine::{
    ordinary_tail_limit, slack_eligible, slack_tail_limit, store_checkpoint, store_signed,
    PROMOTE_NO_DRIFT, PROMOTE_TOOL,
};
use crate::checkpoint::Checkpoint;
use crate::error::AuditError;
use crate::log::{AuditEntry, AuditSink};
use crate::store::LeaseRegistry;
use crate::PruneLimits;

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
    /// Panic instead of signing.
    Panic,
}

/// An external signer that says on `entered` each time it is asked, and can be held there.
struct GateSigner {
    key: aws_lc_rs::signature::Ed25519KeyPair,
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
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (entered_tx, entered) = mpsc::channel();
        let (open, open_rx) = mpsc::channel();
        let signer = Arc::new(GateSigner {
            key: aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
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
        use aws_lc_rs::signature::KeyPair as _;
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
            Gate::Panic => panic!("the gate signer panics on purpose"),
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

pub(super) fn limits() -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now: datetime!(2027-06-01 00:00 UTC),
    }
}

pub(super) fn prune_record(args: &serde_json::Value) -> attenuo_core::DecisionRecord {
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

/// The record that a setting of the config file drops a key comes before anything the new key
/// signs: its append starts no signer, though checkpoints are owed and the log takes no
/// ordinary record until one is signed. On the default chain and on a tenant's.
#[test]
fn the_record_of_a_dropped_key_starts_no_signer() {
    use crate::chains::AuditChainsIn as _;
    let h = Handles::new(Gate::Down);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(h.issuer.detached_signer(), 3)
    };
    {
        let log = open();
        let at_bound = ordinary_tail_limit(3) - 1;
        for i in 0..at_bound {
            log.append(record(i64::try_from(i).unwrap())).unwrap();
        }
        assert!(matches!(log.append(record(9)), Err(AuditError::Signer(_))));
    }
    h.set(Gate::Good);
    let dropped = || {
        let mut r = record(0);
        r.kind = RecordKind::Admin;
        r.server = "attenuo".into();
        r.tool = crate::KEY_DROP_TOOL.into();
        r.reason = "admin_action".into();
        r.originating_subject = crate::CONFIG_SUBJECT.into();
        r
    };
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    {
        let log = open();
        let head = log.append(dropped()).unwrap().seq;
        assert_eq!(head, ordinary_tail_limit(3));
        let on_tenant = log.chain_append(&acme, dropped(), crate::ChainOptions::default());
        assert_eq!(on_tenant.unwrap().seq, 1);
    }
    // Neither the appends nor the close of the store signed what is owed.
    let log = open();
    assert_eq!(checkpoint_seqs(&log), [0_u64; 0]);
    // Any other append does: at the bound it waits for the head's checkpoint.
    log.append(record(9)).unwrap();
    assert_eq!(checkpoint_seqs(&log), [ordinary_tail_limit(3)]);
}

/// Requirement 4: after an outage the head is checkpointed as soon as the signer answers
/// again, with no append: the thread tries again every [`super::signer::RETRY_EVERY`] while its last pass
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
    // A pass has failed (the boundary 3): the signer says it is failing.
    assert!(matches!(
        log.settle_checkpoints(),
        Err(AuditError::Signer(_))
    ));
    assert!(created.try_recv().is_err());
    let down = log.signer_stats();
    assert!(down.failing, "{down:?}");
    assert!(down.failed_passes >= 1, "{down:?}");
    assert_eq!(down.unsigned_tail, 4, "{down:?}");
    // Nothing in this test asks for a pass from here on: the thread's own retry signs.
    h.set(Gate::Good);
    let cp = created
        .recv_timeout(WAIT)
        .expect("the head is checkpointed once the signer answers");
    assert_eq!(cp.seq, 4, "the head, not the missed boundary");
    assert_eq!(log.len().unwrap(), 4, "no append");
    // Once that pass has ended: recovered, nothing unsigned, and nothing more was owed.
    log.settle_checkpoints().unwrap();
    let up = log.signer_stats();
    assert!(!up.failing, "{up:?}");
    assert_eq!(up.unsigned_tail, 0, "{up:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert!(created.try_recv().is_err(), "one checkpoint, once");
}

/// A chain that was empty when it was signed gets its first record before the checkpoint is stored:
/// it is not stored, and that is no row that changed, so a later pass gets past it.
#[test]
fn a_checkpoint_of_an_empty_chain_is_not_stored_once_it_has_a_record() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer();
    let genesis = crate::chain::ChainRef::default_chain().genesis_hash();
    let at = datetime!(2026-10-24 00:00 UTC);
    let empty = Checkpoint::sign(&issuer.detached_signer(), 0, &genesis, at).unwrap();
    log.append(record(0)).unwrap();
    log.with_connection(|c| {
        let tx = c.transaction()?;
        let mut t = SqliteTx {
            conn: &tx,
            log: None,
        };
        let refused = store_signed(&mut t, &empty, &issuer.key_id());
        assert!(
            matches!(&refused, Err(AuditError::Storage(why)) if why.contains("first record")),
            "{refused:?}"
        );
        Ok(())
    })
    .unwrap();
    assert!(checkpoint_seqs(&log).is_empty());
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

// --- review round one -------------------------------------------------------------------------

/// Rewrite the record of entry `seq` (its tool), keeping the row consistent: the denormalized
/// column, the canonical JSON and an `entry_hash` that recomputes from `prev_hash` (the row's
/// own, or `prev` when given). With `rehash` false the stored `entry_hash` is left as it was.
fn rewrite(log: &SqliteAudit, seq: u64, prev: Option<&str>, rehash: bool) {
    let e = log.entry_at(seq).unwrap().unwrap();
    let mut r = e.record.clone();
    r.tool = "delete_repo".into();
    let json = crate::log::canonical_record_json(&r);
    let prev = prev.map_or(e.prev_hash.clone(), str::to_string);
    let hash = if rehash {
        crate::log::entry_hash_from_json(seq, &prev, &json)
    } else {
        e.entry_hash.clone()
    };
    log.with_connection(|c| {
        c.execute(
            "UPDATE audit SET record_json = ?1, tool = ?2, prev_hash = ?3, entry_hash = ?4 \
             WHERE seq = ?5",
            rusqlite::params![json, r.tool, prev, hash, i64::try_from(seq).unwrap()],
        )?;
        Ok(())
    })
    .unwrap();
}

fn is_corrupt_at(r: &Result<(), AuditError>, seq: u64) -> bool {
    matches!(r, Err(AuditError::Storage(m)) if m.contains(&format!("corrupt audit entry at seq {seq}")))
}

/// The refusal of a latched store: the row at `seq` is not the one this process committed.
fn is_latched_at<T: std::fmt::Debug>(r: &Result<T, AuditError>, seq: u64) -> bool {
    matches!(r, Err(AuditError::SignerLatched { seq: s }) if *s == seq)
}

/// Review M2: with a healthy signer, eight threads appending as fast as they can do not
/// starve the signer of the connection: every append succeeds, the signer never fails, the
/// tail ends under `every` and the chain verifies, and the unsigned tail stays under the
/// bound (`every + 64`), which the appends enforce by refusing the record that would pass it
/// (`append` is unwrapped below, so a run that hit the bound fails).
///
/// How near `every` the tail gets in between is not asserted. It is a scheduling outcome, not
/// something the code promises: the appends that commit while one signature is made, with no
/// lock held, depend on the cores free. It was 10 to 33 past `every` on a quiet machine and
/// 51 to 63 with the CPUs busy, so any number under the bound failed on some loaded run.
/// What keeps the signer ahead is that appends yield to it, which is asserted without a
/// clock by `appends_yield_to_a_pass_waiting_for_the_connection` and
/// `a_woken_signer_gets_the_connection_before_the_next_append`; that the yield is bounded by
/// `an_append_does_not_yield_to_the_signer_without_a_bound`.
#[test]
fn a_healthy_signer_keeps_the_tail_near_every_under_load() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let every = 100;
    let log = Arc::new(
        SqliteAudit::open(dir.path().join("load.sqlite"))
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), every),
    );
    log.start_checkpoint_signer();
    let (threads, per) = (8_i64, 2500_i64);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let (log, barrier) = (log.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..per {
                    log.append(record(t * per + i)).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    log.settle_checkpoints().unwrap();
    assert_eq!(log.len().unwrap(), 20_000);
    let max = log
        .inner
        .max_tail
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        max < ordinary_tail_limit(every),
        "the unsigned tail reached {max} with a healthy signer (bound {})",
        ordinary_tail_limit(every)
    );
    assert!(!log.signer_stats().failing);
    let report = log
        .verify_chain_signed(&super::tests::checkpoint_keys(&[&issuer]))
        .unwrap();
    assert!(report.ok, "{report:?}");
    assert!(report.unsigned_tail < every, "{report:?}");
}

/// Review M3 (a): an entry this process committed and then found rewritten (consistently: its
/// hash recomputes and it links) is not signed, because it is not the `(seq, entry_hash)` the
/// commit handed to the signer. The signer latches on it: every later pass refuses too (see
/// `a_rewritten_row_latches_the_signer_until_a_restart` for appends past it).
#[test]
fn a_row_rewritten_after_its_commit_is_not_signed() {
    let h = Handles::new(Gate::Down);
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_checkpoint_hook(hook);
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    assert!(matches!(
        log.settle_checkpoints(),
        Err(AuditError::Signer(_))
    ));
    rewrite(&log, 4, None, true);
    // The rewrite holds together: only the hand-off can tell.
    assert!(log.entry_at(4).unwrap().unwrap().hash_matches());
    h.set(Gate::Good);
    for _ in 0..2 {
        let r = log.settle_checkpoints();
        assert!(is_latched_at(&r, 4), "{r:?}");
    }
    assert!(checkpoint_seqs(&log).is_empty());
    assert!(created.try_recv().is_err());
    assert!(log.signer_stats().failing);
}

/// Review M3 (b): a store that committed nothing itself (a restart, another handle) still
/// signs no entry whose hash does not recompute, nor one that does not link to the entry
/// before it. A row as it was committed is signed.
#[test]
fn an_entry_that_does_not_hash_or_link_is_not_signed() {
    let issuer = issuer();
    for case in ["intact", "hash", "link"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite");
        {
            let plain = SqliteAudit::open(&path).unwrap();
            for i in 0..4 {
                plain.append(record(i)).unwrap();
            }
            match case {
                // The record changed, its stored hash did not.
                "hash" => rewrite(&plain, 4, None, false),
                // Rehashed, but over a `prev_hash` that is not the entry before.
                "link" => rewrite(&plain, 4, Some(&"1".repeat(64)), true),
                _ => {}
            }
        }
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer();
        let r = log.settle_checkpoints();
        if case == "intact" {
            r.unwrap();
            assert_eq!(checkpoint_seqs(&log), [4], "{case}");
        } else {
            assert!(is_corrupt_at(&r, 4), "{case}: {r:?}");
            assert!(checkpoint_seqs(&log).is_empty(), "{case}");
        }
    }
}

/// Review M4: a checkpoint signed under a key that is swapped before it is stored is not
/// stored; the next pass signs it under the new key.
#[test]
fn a_checkpoint_signed_under_a_swapped_key_is_not_stored() {
    let h = Handles::new(Gate::Hold);
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_checkpoint_hook(hook);
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    // The thread signs the boundary under the old key and is held there.
    h.wait_entered();
    let new = issuer();
    let old = log.set_checkpoint_signer(new.detached_signer()).unwrap();
    assert_ne!(old, new.key_id());
    h.release();
    log.settle_checkpoints().unwrap();
    let cp = created.recv_timeout(WAIT).unwrap();
    assert_eq!((cp.seq, cp.kid.as_str()), (4, new.key_id().as_str()));
    assert!(created.try_recv().is_err());
    let kids: Vec<String> = log
        .checkpoints_between(0, u64::MAX)
        .unwrap()
        .into_iter()
        .map(|c| c.kid)
        .collect();
    assert_eq!(kids, [new.key_id()]);
}

/// Review M4: a key swap that comes while a pass stores its checkpoints waits for that
/// transaction to commit, so what it stores was signed by the key in force at its commit.
/// The swap is started from inside the transaction and must not finish there.
#[test]
fn a_key_swap_waits_for_the_checkpoint_transaction() {
    let first = issuer();
    let second = super::tests::issuer();
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(first.detached_signer(), 4)
            .with_inline_signer(),
    );
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swap: Arc<Mutex<Option<std::thread::JoinHandle<String>>>> = Arc::default();
    {
        let (swapper, signer) = (log.clone(), second.detached_signer());
        let (blocked, swap) = (blocked.clone(), swap.clone());
        *log.inner.store_hook.lock().unwrap() = Some(Box::new(move || {
            let (done, finished) = mpsc::channel();
            let t = std::thread::spawn(move || {
                let old = swapper.set_checkpoint_signer(signer).unwrap();
                let _ = done.send(());
                old
            });
            // Still inside the transaction: the swap must wait for its commit.
            blocked.store(
                finished.recv_timeout(Duration::from_millis(300)).is_err(),
                std::sync::atomic::Ordering::SeqCst,
            );
            *swap.lock().unwrap() = Some(t);
        }));
    }
    // The boundary: signed and stored inline, the hook inside that transaction.
    log.append(record(3)).unwrap();
    let t = swap.lock().unwrap().take().expect("the hook ran");
    assert_eq!(t.join().unwrap(), first.key_id());
    assert!(
        blocked.load(std::sync::atomic::Ordering::SeqCst),
        "the key swap finished inside the checkpoint transaction"
    );
    // Stored under the key in force at its commit; the next under the new one.
    for i in 4..8 {
        log.append(record(i)).unwrap();
    }
    let kids: Vec<(u64, String)> = log
        .checkpoints_between(0, u64::MAX)
        .unwrap()
        .into_iter()
        .map(|c| (c.seq, c.kid))
        .collect();
    assert_eq!(kids, [(4, first.key_id()), (8, second.key_id())]);
}

/// Review L2: a panic in the signer or in a checkpoint hook fails that pass, is counted, and
/// does not stop the thread: the next pass signs.
#[test]
fn a_panic_in_the_signer_or_a_hook_does_not_stop_the_signer() {
    // The signer panics.
    let h = Handles::new(Gate::Panic);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4);
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    let r = log.settle_checkpoints();
    assert!(r.is_err(), "{r:?}");
    let stats = log.signer_stats();
    assert!(stats.failing && stats.failed_passes >= 1, "{stats:?}");
    h.set(Gate::Good);
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert!(!log.signer_stats().failing);

    // The hook panics, once.
    let issuer = issuer();
    let panicked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen: Arc<Mutex<Vec<u64>>> = Arc::default();
    let (p, s) = (panicked.clone(), seen.clone());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(move |cp: &Checkpoint| {
            if !p.swap(true, std::sync::atomic::Ordering::SeqCst) {
                panic!("the hook panics on purpose");
            }
            s.lock().unwrap().push(cp.seq);
        });
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    // The pass the boundary woke, or the one this asks for, panics in the hook; either way
    // it has ended when this returns (passes run one at a time). The checkpoint was stored
    // before the hook ran, so the pass succeeds: the panic is logged and counted, not failed.
    log.settle_checkpoints().unwrap();
    assert!(panicked.load(std::sync::atomic::Ordering::SeqCst));
    let stats = log.signer_stats();
    assert_eq!(
        (stats.failed_passes, stats.hook_panics),
        (0, 1),
        "{stats:?}"
    );
    assert!(!stats.failing);
    assert_eq!(checkpoint_seqs(&log), [4]);
    for i in 4..8 {
        log.append(record(i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [4, 8]);
    assert_eq!(*seen.lock().unwrap(), [8]);
    assert!(!log.signer_stats().failing);
}

/// Review L3: a boundary row that does not decode is not signed, and the pass notes the head
/// as seen: the next pass signs the head, instead of retrying the bad row until the log stops
/// at its bound.
#[test]
fn a_boundary_row_that_does_not_decode_falls_back_to_the_head() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.sqlite");
    {
        let plain = SqliteAudit::open(&path).unwrap();
        for i in 0..3 {
            plain.append(record(i)).unwrap();
        }
    }
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    // The signer looks at head 3.
    log.start_checkpoint_signer();
    log.settle_checkpoints().unwrap();
    // Another handle writes past the boundary; this one's signer has not seen it.
    {
        let other = SqliteAudit::open(&path).unwrap();
        for i in 3..5 {
            other.append(record(i)).unwrap();
        }
    }
    log.with_connection(|c| {
        c.execute("UPDATE audit SET record_json = '{' WHERE seq = 4", [])?;
        Ok(())
    })
    .unwrap();
    let r = log.settle_checkpoints();
    assert!(is_corrupt_at(&r, 4), "{r:?}");
    assert!(checkpoint_seqs(&log).is_empty());
    // The head, which links to the bad row by its stored hash, is signed.
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [5]);
    assert!(!log.signer_stats().failing);
}

/// Review L4: `checkpoint_signed` refuses a stored checkpoint at the head that disagrees with
/// the log itself, before it asks the signer (which is down here, so the rule of `owed_in`
/// cannot answer for it).
#[test]
fn checkpoint_signed_refuses_a_conflict_at_the_head_before_the_signer() {
    let h = Handles::new(Gate::Down);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 100);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    insert_conflict(&log, 3);
    let r = log.checkpoint_signed(datetime!(2026-11-01 00:00 UTC));
    assert!(
        matches!(r, Err(AuditError::Corrupt { seq: 3, .. })),
        "{r:?}"
    );
}

fn insert_conflict(log: &SqliteAudit, seq: i64) {
    log.with_connection(|c| {
        c.execute(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (?1, ?2, '2026-10-23T12:00:00Z', 'k', 's')",
            rusqlite::params![seq, "0".repeat(64)],
        )?;
        Ok(())
    })
    .unwrap();
}

/// Review L4: `owed_in` itself refuses a head checkpoint asked for over a stored checkpoint
/// at the head that disagrees with the log (called directly, so `checkpoint_signed`'s own
/// check cannot answer for it).
#[test]
fn owed_in_refuses_a_conflict_at_the_head() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    insert_conflict(&log, 3);
    log.with_connection(|c| {
        let tx = c.transaction()?;
        let r = crate::chain_engine::owed_in(
            &mut SqliteTx {
                conn: &tx,
                log: None,
            },
            100,
            Some(3),
            Some(datetime!(2026-11-01 00:00 UTC)),
            crate::chain_engine::SealedRun::Refuse,
        );
        assert!(
            matches!(r, Err(AuditError::Corrupt { seq: 3, .. })),
            "{r:?}"
        );
        Ok(())
    })
    .unwrap();
}

/// Review L4: `owed_in` does not sign a prune record whose hash is not the one its anchor
/// names, even though the record itself holds together.
#[test]
fn owed_in_refuses_a_prune_record_that_is_not_the_anchors() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    let p = out.anchor.anchor.prune_seq;
    // The "after" checkpoint gone, and the anchor naming another hash.
    log.with_connection(|c| {
        c.execute(
            "DELETE FROM checkpoints WHERE seq = ?1",
            [i64::try_from(p).unwrap()],
        )?;
        c.execute(
            "UPDATE audit_anchors SET prune_entry_hash = ?1",
            ["2".repeat(64)],
        )?;
        let tx = c.transaction()?;
        let r = crate::chain_engine::owed_in(
            &mut SqliteTx {
                conn: &tx,
                log: None,
            },
            0,
            None,
            None,
            crate::chain_engine::SealedRun::Refuse,
        );
        assert!(
            matches!(&r, Err(AuditError::Corrupt { seq, detail }) if *seq == p && detail.contains("anchor")),
            "{r:?}"
        );
        Ok(())
    })
    .unwrap();
}

/// Review L4: a pass whose insert is refused (so its transaction is never committed) runs no
/// hook. `a_checkpoint_whose_commit_fails_reaches_no_hook` fails the commit itself.
#[test]
fn a_checkpoint_whose_insert_fails_reaches_no_hook() {
    let issuer = issuer();
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(hook)
        .with_inline_signer();
    log.with_connection(|c| {
        c.execute_batch(
            "CREATE TRIGGER no_checkpoints BEFORE INSERT ON checkpoints \
             BEGIN SELECT RAISE(ABORT, 'refused on purpose'); END;",
        )?;
        Ok(())
    })
    .unwrap();
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    assert!(log.settle_checkpoints().is_err());
    assert!(checkpoint_seqs(&log).is_empty());
    assert!(
        created.try_recv().is_err(),
        "a hook ran for an uncommitted checkpoint"
    );
    log.with_connection(|c| {
        c.execute_batch("DROP TRIGGER no_checkpoints;")?;
        Ok(())
    })
    .unwrap();
    log.settle_checkpoints().unwrap();
    assert_eq!(created.try_recv().unwrap().seq, 4);
}

/// Review M2, requirement 10: appends yield to a pass that waits for the connection, but not
/// without a bound. With the connection held (a hung commit, here a test holding it) and the
/// signer waiting for it, an append still fails within its append timeout instead of
/// waiting on the signer for as long as the connection is held.
#[test]
fn an_append_does_not_yield_to_the_signer_without_a_bound() {
    let issuer = issuer();
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_append_limits(16, Duration::from_secs(1)),
    );
    log.start_checkpoint_signer();
    log.settle_checkpoints().unwrap();
    // Something holds the connection until told to let go.
    let (release, held) = mpsc::channel::<()>();
    let (taken, is_taken) = mpsc::channel::<()>();
    let holder = {
        let log = log.clone();
        std::thread::spawn(move || {
            log.with_connection(|_| {
                taken.send(()).unwrap();
                let _ = held.recv();
                Ok(())
            })
            .unwrap();
        })
    };
    is_taken.recv_timeout(WAIT).unwrap();
    // The signer asks for the connection and waits for it.
    let asker = {
        let log = log.clone();
        std::thread::spawn(move || log.settle_checkpoints())
    };
    let by = Instant::now() + WAIT;
    while !log.inner.signer.waiting_for_conn() {
        assert!(
            Instant::now() < by,
            "the signer never asked for the connection"
        );
        std::thread::yield_now();
    }
    // An append fails within its timeout, while the connection is still held.
    let (answer, answered) = mpsc::channel();
    {
        let log = log.clone();
        std::thread::spawn(move || {
            let _ = answer.send(log.append(record(1)));
        });
    }
    let r = answered
        .recv_timeout(WAIT)
        .expect("the append waited on the signer without a bound");
    assert!(matches!(r, Err(AuditError::Overloaded(_))), "{r:?}");
    release.send(()).unwrap();
    holder.join().unwrap();
    asker.join().unwrap().unwrap();
    log.append(record(2)).unwrap();
}

// --- review round two ------------------------------------------------------------------------

/// Review 2 M-1, the reviewer's scenario at `every = 4`: entries 1 to 4 are committed, row 4 is
/// rewritten consistently before its checkpoint is stored, and the pass refuses it. The signer
/// latches: appends past it (the ordinary ones up to the bound, then a revocation in the
/// slack, which commits a new boundary at 8) get no checkpoint at or past 4, ever; `failing`
/// stays set with the latch as its reason; and the appends past the bound are refused.
#[test]
fn a_rewritten_row_latches_the_signer_until_a_restart() {
    let h = Handles::new(Gate::Down);
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_checkpoint_hook(hook);
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    assert!(matches!(
        log.settle_checkpoints(),
        Err(AuditError::Signer(_))
    ));
    rewrite(&log, 4, None, true);
    h.set(Gate::Good);
    let r = log.settle_checkpoints();
    assert!(is_latched_at(&r, 4), "{r:?}");
    let stats = log.signer_stats();
    assert_eq!(
        (stats.failing, stats.latched_at, stats.refused_rows),
        (true, Some(4), 1),
        "{stats:?}"
    );
    // Ordinary appends up to the bound (7 past no checkpoint), the next one refused.
    for i in 4..7 {
        log.append(record(i)).unwrap();
    }
    assert!(log.append(record(7)).is_err());
    // A revocation in the slack commits seq 8, a new boundary: still nothing is signed.
    assert_eq!(log.append_with_slack(revocation(7)).unwrap().seq, 8);
    for _ in 0..3 {
        let r = log.settle_checkpoints();
        assert!(is_latched_at(&r, 4), "{r:?}");
    }
    let r = log.checkpoint_signed(datetime!(2026-11-01 00:00 UTC));
    assert!(r.is_err(), "{r:?}");
    assert!(checkpoint_seqs(&log).is_empty());
    assert!(created.try_recv().is_err());
    let stats = log.signer_stats();
    assert_eq!(
        (stats.failing, stats.latched_at, stats.refused_rows),
        (true, Some(4), 1),
        "counted once: {stats:?}"
    );
}

/// The record of an acknowledgement is handed over to the signer like any other: at a boundary
/// its row is checked before it is signed, also once later entries follow it, in the default
/// chain and in a tenant's.
#[test]
fn the_record_of_an_acknowledgement_is_handed_to_the_signer() {
    use super::SingleWriterAck;
    use crate::chains::AuditChainsIn as _;
    use crate::pending::ChainOptions;
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let opts = ChainOptions {
        synced: false,
        slack: false,
    };
    for tenant in [None, Some(&acme)] {
        let h = Handles::new(Gate::Down);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        let open = || {
            SqliteAudit::open(&path)
                .unwrap()
                .with_checkpointing(h.issuer.detached_signer(), 4)
                // The passes run where the test asks for them. A pass of the signer's thread that
                // has checked the rows before the test changes one signs the entry after it once
                // the gate is open, and that signature is good.
                .with_inline_signer()
                .with_single_writer()
                .unwrap()
        };
        let append = |log: &SqliteAudit, i| match tenant {
            None => log.append(record(i)),
            Some(t) => log.chain_append(t, record(i), opts),
        };
        {
            let ours = open();
            append(&ours, 0).unwrap();
            let theirs = SqliteAudit::open(&path).unwrap();
            for i in 1..3 {
                append(&theirs, i).unwrap();
            }
            assert!(append(&ours, 3).is_err());
        }
        super::single_writer_latch(&path, SingleWriterAck::Head(3)).unwrap();
        let log = open();
        let entry = match tenant {
            None => log.entry_at(4).unwrap().unwrap(),
            Some(t) => log.chain_range(t, 4, 5).unwrap().remove(0),
        };
        assert_eq!(entry.record.tool, super::ACKNOWLEDGE_TOOL);
        append(&log, 4).unwrap();
        let mut r = entry.record.clone();
        r.reason = "changed".into();
        let json = crate::log::canonical_record_json(&r);
        let hash = crate::log::entry_hash_from_json(4, &entry.prev_hash, &json);
        let (table, chain) = match tenant {
            None => ("audit", "1"),
            Some(_) => ("tenant_audit", "tenant = 'acme'"),
        };
        log.with_connection(|c| {
            c.execute_batch("DROP TRIGGER IF EXISTS tenant_audit_no_update")?;
            c.execute(
                &format!(
                    "UPDATE {table} SET record_json = ?1, reason = ?2, entry_hash = ?3 \
                     WHERE {chain} AND seq = 4"
                ),
                rusqlite::params![json, r.reason, hash],
            )?;
            Ok(())
        })
        .unwrap();
        h.set(Gate::Good);
        let r = match tenant {
            None => log.settle_checkpoints(),
            Some(t) => log.chain_settle_checkpoints(t),
        };
        assert!(is_latched_at(&r, 4), "{tenant:?}: {r:?}");
    }
}

/// Written at open, the record of an acknowledgement wakes the signer when it is at a boundary,
/// and counts from the newest checkpoint of the file.
#[test]
fn the_record_of_an_acknowledgement_wakes_the_signer_and_is_counted() {
    use super::SingleWriterAck;
    let h = Handles::new(Gate::Good);
    let dir = tempfile::tempdir().unwrap();
    // The seq of the acknowledgement's record, the checkpoints then, and the unsigned entries.
    for (at, signed, tail) in [(7_u64, &[4_u64][..], 3), (8, &[4, 8], 0)] {
        let path = dir.path().join(format!("{at}.sqlite"));
        let ours = || {
            let log = SqliteAudit::open(&path).unwrap();
            log.with_checkpointing(h.issuer.detached_signer(), 4)
        };
        {
            let ours = ours().with_inline_signer().with_single_writer().unwrap();
            for i in 0..5 {
                ours.append(record(i)).unwrap();
            }
            let theirs = SqliteAudit::open(&path).unwrap();
            for _ in 6..at {
                theirs.append(record(6)).unwrap();
            }
            assert!(ours.append(record(9)).is_err());
        }
        super::single_writer_latch(&path, SingleWriterAck::Head(at - 1)).unwrap();
        // Off a boundary no pass runs before the signer's thread starts: the count is the
        // append's own.
        let log = match at % 4 {
            0 => ours().with_inline_signer(),
            _ => ours(),
        };
        let log = log.with_single_writer().unwrap();
        let head = log.head().unwrap().unwrap();
        assert_eq!(
            (head.seq, head.record.tool.as_str()),
            (at, super::ACKNOWLEDGE_TOOL)
        );
        assert_eq!(log.signer_stats().unsigned_tail, tail, "at {at}");
        let stored = log.checkpoints_between(0, 100).unwrap();
        let stored: Vec<u64> = stored.iter().map(|cp| cp.seq).collect();
        assert_eq!(stored, signed, "at {at}");
    }
}

/// Review 2: the head this process committed, rewritten consistently while the boundary
/// below it is signed (so head and boundary differ), is not signed on request, and latches.
#[test]
fn a_rewritten_head_that_is_not_the_boundary_latches_the_signer() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(checkpoint_seqs(&log), [4]);
    rewrite(&log, 6, None, true);
    let r = log.checkpoint_signed(datetime!(2026-11-01 00:00 UTC));
    assert!(r.is_err(), "{r:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert_eq!(log.signer_stats().latched_at, Some(6));
}

/// Review 2: a prune hands its record to the signer like a commit. The record rewritten
/// consistently after the prune, with the anchor made to name the new hash and its "after"
/// checkpoint gone, is not signed: the signer latches.
#[test]
fn a_prune_record_rewritten_after_the_prune_latches_the_signer() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    let p = out.anchor.anchor.prune_seq;
    assert!(out.checkpoint_after.is_some());
    log.with_connection(|c| {
        c.execute(
            "DELETE FROM checkpoints WHERE seq = ?1",
            [i64::try_from(p).unwrap()],
        )?;
        Ok(())
    })
    .unwrap();
    rewrite(&log, p, None, true);
    let hash = log.entry_at(p).unwrap().unwrap().entry_hash;
    log.with_connection(|c| {
        c.execute("UPDATE audit_anchors SET prune_entry_hash = ?1", [&hash])?;
        Ok(())
    })
    .unwrap();
    let r = log.settle_checkpoints();
    assert!(is_latched_at(&r, p), "{r:?}");
    assert!(!checkpoint_seqs(&log).contains(&p));
    assert_eq!(log.signer_stats().latched_at, Some(p));
    // And a latched signer refuses a prune: its checkpoints would sign over the row.
    let again = log.prune_through(6, None, &limits(), prune_record);
    assert!(is_latched_at(&again, p), "{again:?}");
}

/// Review 2: a head whose predecessor row is gone is signed against the checkpoint at that
/// seq, which stands for the row; with no checkpoint there either, it is refused.
#[test]
fn a_head_is_signed_after_its_predecessor_row_is_deleted() {
    let issuer = issuer();
    let at = datetime!(2026-11-01 00:00 UTC);
    let delete = |log: &SqliteAudit, seq: i64| {
        log.with_connection(|c| {
            c.execute("DELETE FROM audit WHERE seq = ?1", [seq])?;
            Ok(())
        })
        .unwrap();
    };
    // The checkpoint at 5 stands for row 5.
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer();
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    log.checkpoint_signed(at).unwrap();
    log.append(record(5)).unwrap();
    delete(&log, 5);
    assert_eq!(log.checkpoint_signed(at).unwrap().seq, 6);
    assert_eq!(checkpoint_seqs(&log), [5, 6]);

    // No row and no checkpoint at 4: the head (5) is refused.
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer();
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    delete(&log, 4);
    let r = log.checkpoint_signed(at);
    assert!(
        matches!(&r, Err(AuditError::Storage(m)) if m.contains("corrupt audit entry at seq 5") && m.contains("before")),
        "{r:?}"
    );
    assert!(checkpoint_seqs(&log).is_empty());
}

/// Review 2: a prune's commit holds the key from its kid read to its commit, as a signer pass
/// does: a key swap started inside the prune's transaction waits for it.
#[test]
fn a_key_swap_waits_for_the_prune_transaction() {
    let first = issuer();
    let second = super::tests::issuer();
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(first.detached_signer(), 2)
            .with_inline_signer(),
    );
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swap: Arc<Mutex<Option<std::thread::JoinHandle<String>>>> = Arc::default();
    {
        let (swapper, signer) = (log.clone(), second.detached_signer());
        let (blocked, swap) = (blocked.clone(), swap.clone());
        *log.inner.store_hook.lock().unwrap() = Some(Box::new(move || {
            let (done, finished) = mpsc::channel();
            let t = std::thread::spawn(move || {
                let old = swapper.set_checkpoint_signer(signer).unwrap();
                let _ = done.send(());
                old
            });
            blocked.store(
                finished.recv_timeout(Duration::from_millis(300)).is_err(),
                std::sync::atomic::Ordering::SeqCst,
            );
            *swap.lock().unwrap() = Some(t);
        }));
    }
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    let t = swap
        .lock()
        .unwrap()
        .take()
        .expect("the hook ran in the prune");
    assert_eq!(t.join().unwrap(), first.key_id());
    assert!(
        blocked.load(std::sync::atomic::Ordering::SeqCst),
        "the key swap finished inside the prune's transaction"
    );
    assert_eq!(out.anchor.anchor.kid, first.key_id());
}

/// Review 2: once a pass has taken the connection and ended, nothing is left for appends to
/// yield to: no pass waiting, no claim of a woken thread. So appends after it run at their
/// usual speed (loose: twenty appends well under the 100 ms a single yield can take each).
///
/// A settle can return while one more pass is about to run: when the thread has taken the
/// wake of a commit but not begun its pass yet, the settle counts that pass as its own and
/// asks for a pass again, which runs after the settle returns. That pass puts up its own
/// claim for a moment. So the test waits, with a deadline, for the claims to go: a claim
/// that outlived its pass would never go.
#[test]
fn after_a_pass_appends_do_not_yield_to_the_signer() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    log.start_checkpoint_signer();
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [4]);
    let state = &log.inner.signer;
    claims_go(state);
    let start = Instant::now();
    for i in 4..7 {
        log.append(record(i)).unwrap();
    }
    for i in 7..24 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let elapsed = start.elapsed();
    claims_go(state);
    assert!(
        elapsed < super::signer::YIELD_MAX * 10,
        "twenty appends took {elapsed:?}"
    );
}

/// Wait, until [`WAIT`] is over, for no pass to wait for the connection and no claim of a
/// woken thread to be up.
fn claims_go(state: &super::signer::SignerState) {
    let by = Instant::now() + WAIT;
    loop {
        let (waiting, woken) = (state.waiting_for_conn(), state.woken_claim());
        if !waiting && !woken {
            return;
        }
        assert!(
            Instant::now() < by,
            "claims still up: a pass waiting {waiting}, a woken thread's claim {woken}"
        );
        std::thread::yield_now();
    }
}

/// Review 2: a commit that owes a checkpoint and wakes the idle thread puts up a claim, and
/// the next append yields to it (at most `WOKEN_YIELD`) while the thread has not taken the
/// connection. Once it has, the claim is gone and the boundary is signed. The thread is held
/// before its pass by the test, so the window is not a race.
#[test]
fn a_woken_signer_gets_the_connection_before_the_next_append() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    log.start_checkpoint_signer();
    log.settle_checkpoints().unwrap();
    let state = &log.inner.signer;
    let held = state.hold_pass();
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    assert!(
        state.woken_claim(),
        "the boundary's commit woke the thread with no claim"
    );
    let start = Instant::now();
    log.append(record(4)).unwrap();
    assert!(
        start.elapsed() >= super::signer::WOKEN_YIELD,
        "the append did not yield to the woken thread"
    );
    drop(held);
    let by = Instant::now() + WAIT;
    while state.woken_claim() {
        assert!(Instant::now() < by, "the claim outlived the pass");
        std::thread::yield_now();
    }
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [4]);
}

/// Review 2: an append yields to a pass that waits for the connection, and only that long: it
/// returns when the pass has the connection, or once `YIELD_MAX` is over. Here the claim
/// is never dropped, so the yield must last the whole `YIELD_MAX` (an append that returned
/// early would take the connection ahead of the signer). The thread measures its own wait, so
/// the load of the machine cannot fail this: it can only make the wait longer.
#[test]
fn appends_yield_to_a_pass_waiting_for_the_connection() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    let state = &log.inner.signer;
    let claim = state.want_conn();
    assert!(state.waiting_for_conn());
    let waited = std::thread::scope(|s| {
        s.spawn(|| {
            let start = Instant::now();
            state.yield_to_signer();
            start.elapsed()
        })
        .join()
        .unwrap()
    });
    assert!(
        waited >= super::signer::YIELD_MAX,
        "an append took the connection after {waited:?}, ahead of a waiting signer"
    );
    drop(claim);
    assert!(!state.waiting_for_conn());
}

/// Review 2 L-5: a hook that panics for one checkpoint does not skip the hooks of the later
/// checkpoints of the same pass. The pass here stores two: a prune record's "after"
/// checkpoint (its signature failed during the prune) and a head asked for.
#[test]
fn a_panicking_hook_does_not_skip_the_later_hooks_of_its_pass() {
    let h = Handles::new(Gate::Good);
    let seen: Arc<Mutex<Vec<u64>>> = Arc::default();
    let s = seen.clone();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 2)
        .with_checkpoint_hook(move |cp: &Checkpoint| {
            if cp.seq == 7 {
                panic!("the hook panics on purpose");
            }
            s.lock().unwrap().push(cp.seq);
        })
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    // The prune's "after" checkpoint (of its record, 7) is not signed: the signer goes down
    // right after the prune's own signatures. The boundary 8 then fails too.
    let signer = h.signer.clone();
    log.on_next_prune_signed(move || *signer.mode.lock().unwrap() = Gate::Down);
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    assert_eq!(out.anchor.anchor.prune_seq, 7);
    assert!(out.checkpoint_after.is_none());
    log.append(record(6)).unwrap();
    // The prune kept the checkpoint at its boundary and the head's.
    assert_eq!(checkpoint_seqs(&log), [4, 6]);
    // One pass stores both, 7 then 8; the hook of 7 panics.
    h.set(Gate::Good);
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&log), [4, 6, 7, 8]);
    assert_eq!(log.signer_stats().hook_panics, 1);
    assert_eq!(
        *seen.lock().unwrap(),
        [2, 4, 6, 8],
        "the hook of 8 ran after 7's panicked"
    );
}

/// The text the code under `f` logged on this thread, at every level.
pub(crate) fn logged<R>(f: impl FnOnce() -> R) -> (R, String) {
    #[derive(Clone)]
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
    let buf = Buf(Arc::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    // A second dispatcher that lives as long as the process. Without it, a
    // test's dispatcher can be the only one when another test drops its own,
    // and tracing's cached callsite interest and max level, rebuilt from the
    // dispatchers alive at that moment, can then leave this test's events off.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// Passes that cannot read the list of the tenants' chains say so once, with the reason, and the
/// first that can again says that.
#[test]
fn an_unread_list_of_the_chains_is_logged_once() {
    use crate::chains::AuditChainsIn as _;
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(super::tests::issuer().detached_signer(), 3)
        .with_inline_signer();
    let tenant = attenuo_core::TenantId::parse("acme").unwrap();
    log.chain_append(&tenant, record(0), crate::pending::ChainOptions::default())
        .unwrap();
    let rename = |from: &str, to: &str| {
        let conn = log.inner.conn.lock().unwrap();
        conn.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    let pass = || {
        let conn = super::signer::Conn::Lock(&log.inner.conn);
        log.inner.sign_pass(conn, None).is_ok()
    };
    let (passed, text) = logged(|| {
        rename("chain_meta", "chain_meta_away");
        let down = [pass(), pass()];
        rename("chain_meta_away", "chain_meta");
        (down, [pass(), pass()])
    });
    assert_eq!(passed, ([false, false], [true, true]), "{text}");
    let of = |what: &str| text.lines().filter(|l| l.contains(what)).count();
    assert_eq!(
        of("cannot read the list of the tenants' chains"),
        1,
        "{text}"
    );
    assert_eq!(of("no such table: chain_meta"), 1, "{text}");
    assert_eq!(
        of("reads the list of the tenants' chains again"),
        1,
        "{text}"
    );
}

/// Review 2 L-6: a refused row is logged (and returned) by its seq and a fixed text, never
/// with what it holds: not for a column that disagrees with the record (whose decoder detail
/// quotes both), and not for a row rewritten after its commit.
#[test]
fn a_refused_row_is_logged_without_its_content() {
    let issuer = issuer();
    let needle = "needle-subject-of-the-test";
    // A column that disagrees with its record, at the boundary.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("l.sqlite");
    let subject = {
        let plain = SqliteAudit::open(&path).unwrap();
        for i in 0..4 {
            plain.append(record(i)).unwrap();
        }
        plain
            .with_connection(|c| {
                c.execute(
                    "UPDATE audit SET originating_subject = ?1 WHERE seq = 4",
                    [needle],
                )?;
                Ok(())
            })
            .unwrap();
        record(3).originating_subject
    };
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    let (r, text) = logged(|| log.settle_checkpoints());
    assert!(is_corrupt_at(&r, 4), "{r:?}");
    let returned = format!("{r:?}");
    for leak in [needle, subject.as_str()] {
        assert!(!text.contains(leak), "the log quotes the row: {text}");
        assert!(
            !returned.contains(leak),
            "the error quotes the row: {returned}"
        );
    }
    assert!(text.contains("seq=4"), "{text}");
    assert!(text.contains("the row does not decode"), "{text}");
    assert_eq!(log.signer_stats().refused_rows, 1);

    // A row of this process rewritten after its commit (its new tool is the content).
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    rewrite(&log, 5, None, true);
    let (r, text) = logged(|| log.checkpoint_signed(datetime!(2026-11-01 00:00 UTC)));
    assert!(r.is_err());
    assert!(!text.contains("delete_repo"), "{text}");
    assert!(!format!("{r:?}").contains("delete_repo"));
    assert!(text.contains("seq=5"), "{text}");

    // A panic in the signer: a fixed text and the payload's type, not its message.
    let h = Handles::new(Gate::Panic);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_inline_signer();
    let (_, text) = logged(|| {
        for i in 0..4 {
            log.append(record(i)).unwrap();
        }
    });
    assert!(text.contains("panicked"), "{text}");
    assert!(!text.contains("on purpose"), "{text}");
}

/// Review 2 L-1: at `checkpoint_every = 0` the unsigned tail counts from the newest
/// checkpoint (a head checkpoint, here), not from seq 0.
#[test]
fn the_unsigned_tail_counts_from_a_head_checkpoint_at_every_0() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 0)
        .with_inline_signer();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(log.signer_stats().unsigned_tail, 3);
    log.checkpoint_signed(datetime!(2026-11-01 00:00 UTC))
        .unwrap();
    assert_eq!(log.signer_stats().unsigned_tail, 0);
    log.append(record(3)).unwrap();
    assert_eq!(log.signer_stats().unsigned_tail, 1);
}

/// Review 2 L-1: the store of a checkpoint updates the tail itself (no later pass or commit
/// does it here: the pass runs inline, once, right after the boundary's commit).
#[test]
fn the_unsigned_tail_is_updated_by_the_checkpoint_store() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(log.signer_stats().unsigned_tail, 3);
    log.append(record(3)).unwrap();
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert_eq!(log.signer_stats().unsigned_tail, 0);
}

/// Review 2 L-2: a record that loses the slot each checkpoint frees (at `checkpoint_every =
/// 1`, to other appends) waits and is tried again for as long as the wait answers, not a fixed
/// number of times; once the wait fails (the batch's budget is spent), it fails with the
/// wait's error, the signer's retryable one. The race is injected through the commit.
#[test]
fn a_record_that_loses_the_freed_slot_tries_again_until_the_budget() {
    use std::cell::Cell;
    let entry = |r: attenuo_core::DecisionRecord| {
        AuditEntry::clear(1, crate::log::GENESIS_HASH.into(), r, String::new())
    };
    // Refused ten times, then taken.
    let refusals = Cell::new(10);
    let waits = Cell::new(0);
    let out = crate::chain_engine::append_batch(
        vec![record(0).into()],
        &[false],
        |mut records, _| {
            if refusals.get() > 0 {
                refusals.set(refusals.get() - 1);
                Ok((Vec::new(), records))
            } else {
                Ok((vec![entry(records.remove(0).record)], records))
            }
        },
        || {
            waits.set(waits.get() + 1);
            Ok(())
        },
    );
    assert!(out[0].is_ok(), "{out:?}");
    assert!(waits.get() >= 9, "{}", waits.get());
    // Never taken: it fails with the wait's own error once the wait fails.
    let waits = Cell::new(0);
    let out = crate::chain_engine::append_batch(
        vec![record(0).into()],
        &[false],
        |records, _| Ok((Vec::new(), records)),
        || {
            waits.set(waits.get() + 1);
            if waits.get() > 5 {
                Err(super::signer::timeout("key file", "spent"))
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(&out[0], Err(AuditError::Signer(_))), "{out:?}");
}

/// Review 2 L-2, through the store: eight threads appending at `checkpoint_every = 1` with a
/// healthy key-file signer all succeed, however often a record loses the freed slot.
#[test]
fn eight_threads_at_every_1_all_append() {
    let issuer = issuer();
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 1),
    );
    log.start_checkpoint_signer();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8_i64)
        .map(|t| {
            let (log, barrier) = (log.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                (0..60)
                    .filter_map(|i| log.append(record(t * 60 + i)).err())
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let failures: Vec<String> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(log.len().unwrap(), 480);
}

/// Review 2: a signer thread that cannot start is a failing signer: the store says so, and an
/// append at the bound gets an error at once instead of waiting out its budget. A store
/// error (500), not the signer's (a 503 to retry): the thread is never started again.
#[test]
fn a_signer_thread_that_cannot_start_is_failing() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_signer_spawn_failure();
    log.start_checkpoint_signer();
    assert!(log.signer_stats().failing);
    for i in 0..7 {
        log.append(record(i)).unwrap();
    }
    let start = Instant::now();
    let r = log.append(record(7));
    assert!(
        matches!(&r, Err(AuditError::Storage(m)) if m.contains("could not start")),
        "{r:?}"
    );
    assert!(start.elapsed() < SIGNING_BUDGET, "{:?}", start.elapsed());
    assert!(checkpoint_seqs(&log).is_empty());
}

/// Review 2: a pass whose commit itself fails (a deferred foreign key, checked only at the
/// commit, after every insert succeeded) runs no hook and stores nothing.
#[test]
fn a_checkpoint_whose_commit_fails_reaches_no_hook() {
    let issuer = issuer();
    let (hook, created) = hook_channel();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(hook)
        .with_inline_signer();
    log.with_connection(|c| {
        c.pragma_update(None, "foreign_keys", true)?;
        c.execute_batch(
            "CREATE TABLE fk_parent (id INTEGER PRIMARY KEY); \
             CREATE TABLE fk_child (p INTEGER REFERENCES fk_parent (id) \
                 DEFERRABLE INITIALLY DEFERRED); \
             CREATE TRIGGER fails_at_commit AFTER INSERT ON checkpoints \
             BEGIN INSERT INTO fk_child VALUES (42); END;",
        )?;
        Ok(())
    })
    .unwrap();
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    let r = log.settle_checkpoints();
    assert!(
        matches!(&r, Err(AuditError::Storage(m)) if m.contains("FOREIGN KEY")),
        "{r:?}"
    );
    assert!(checkpoint_seqs(&log).is_empty());
    assert!(
        created.try_recv().is_err(),
        "a hook ran for a checkpoint whose commit failed"
    );
    log.with_connection(|c| {
        c.execute_batch("DROP TRIGGER fails_at_commit;")?;
        Ok(())
    })
    .unwrap();
    log.settle_checkpoints().unwrap();
    assert_eq!(created.try_recv().unwrap().seq, 4);
}

/// The row at `seq` as stored, to put back after a rewrite.
fn row_of(log: &SqliteAudit, seq: u64) -> (String, String, String, String) {
    log.with_connection(|c| {
        Ok(c.query_row(
            "SELECT record_json, tool, prev_hash, entry_hash FROM audit WHERE seq = ?1",
            [i64::try_from(seq).unwrap()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
    })
    .unwrap()
}

/// Review 3 M-1 (a): the head this process committed, rewritten consistently, and then
/// appended past before any pass looks at it. The append compares the head it chains onto
/// with the one it handed over, in its own transaction: it latches and writes nothing, so no
/// later boundary is signed over the rewritten row.
#[test]
fn an_append_over_a_rewritten_head_latches_and_writes_nothing() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(checkpoint_seqs(&log), [4]);
    rewrite(&log, 6, None, true);
    let r = log.append(record(6)).map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
    assert_eq!(log.len().unwrap(), 6, "the refused append wrote a row");
    assert_eq!(log.signer_stats().latched_at, Some(6));
    // Appends go on up to the bound; nothing at or past 6 is signed, boundary 8 included.
    log.append(record(6)).unwrap();
    log.append(record(7)).unwrap();
    let r = log.settle_checkpoints();
    assert!(is_latched_at(&r, 6), "{r:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
}

/// Review 3 M-1 (b): a prune over a head this process committed and that was rewritten since
/// is refused in its read transaction and latches: no "before" checkpoint is signed at the
/// rewritten head, and nothing is deleted.
#[test]
fn a_prune_over_a_rewritten_head_is_refused_and_latches() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    rewrite(&log, 6, None, true);
    let r = log.prune_through(4, None, &limits(), prune_record);
    assert!(is_latched_at(&r, 6), "{r:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert_eq!(log.len().unwrap(), 6);
    assert!(log.entry_at(1).unwrap().is_some(), "the prune deleted rows");
}

/// Review 3 M-1 (c): the head rewritten by another handle while the prune signs, with the
/// connection let go. The prune's transaction checks the hand-off again and latches, rather
/// than only finding that the head moved.
#[test]
fn a_head_rewritten_while_the_prune_signs_latches_in_its_transaction() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let other = SqliteAudit::open(&path).unwrap();
    log.on_next_prune_signed(move || rewrite(&other, 6, None, true));
    let r = log.prune_through(4, None, &limits(), prune_record);
    assert!(is_latched_at(&r, 6), "{r:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert_eq!(log.signer_stats().latched_at, Some(6));
}

/// Review 3 M-1 (d), and review 4 N7: the latch is read under the connection's lock. Another
/// thread holds the lock while the prune runs its hook and goes for the lock; with the prune
/// waiting, that thread latches the store (an append over the head, its hash changed) and
/// puts the row back as it was. A read of the latch before the lock would have missed it, and the rows
/// hold again: only the latch, read under the lock, refuses the prune now, and it does.
#[test]
fn a_prune_reads_the_latch_after_it_takes_the_lock() {
    let issuer = issuer();
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer(),
    );
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let row = row_of(&log, 6);
    let (locked_tx, locked) = mpsc::channel::<()>();
    let (go_tx, go) = mpsc::channel::<()>();
    let holder = {
        let l = log.clone();
        std::thread::spawn(move || {
            let mut conn = l.inner.conn.lock().unwrap();
            locked_tx.send(()).unwrap();
            go.recv().unwrap();
            // The prune has run its hook and is on its way to the lock (or waiting for it).
            std::thread::sleep(Duration::from_millis(200));
            conn.execute(
                "UPDATE audit SET entry_hash = ?1 WHERE seq = 6",
                ["ab".repeat(32)],
            )
            .unwrap();
            let r = l
                .inner
                .append_locked_with(&mut conn, vec![record(6)], false, &[false]);
            assert!(
                matches!(r.as_slice(), [Err(AuditError::SignerLatched { seq: 6 })]),
                "{r:?}"
            );
            conn.execute("UPDATE audit SET entry_hash = ?1 WHERE seq = 6", [&row.3])
                .unwrap();
        })
    };
    locked.recv().unwrap();
    log.on_next_prune(move || go_tx.send(()).unwrap());
    let r = log.prune_through(4, None, &limits(), prune_record);
    holder.join().unwrap();
    assert!(is_latched_at(&r, 6), "{r:?}");
    assert_eq!(checkpoint_seqs(&log), [4]);
    assert_eq!(log.len().unwrap(), 6);
}

/// Review 3 L-1: a checkpoint row this process did not store does not stand for the rows it
/// handed over. The boundary owed while the signer was down is rewritten, with a junk
/// checkpoint planted at it: the next pass compares the row anyway, and latches, so the
/// boundary after it is never signed over the rewrite.
#[test]
fn a_checkpoint_row_this_process_did_not_store_skips_no_check() {
    let h = Handles::new(Gate::Down);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    rewrite(&log, 4, None, true);
    let hash = log.entry_at(4).unwrap().unwrap().entry_hash;
    log.with_connection(|c| {
        c.execute(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (4, ?1, '2026-01-01T00:00:00Z', 'x', 'junk')",
            [&hash],
        )?;
        Ok(())
    })
    .unwrap();
    h.set(Gate::Good);
    let r = log.settle_checkpoints();
    assert!(is_latched_at(&r, 4), "{r:?}");
    for i in 4..8 {
        let _ = log.append(record(i));
    }
    let _ = log.settle_checkpoints();
    assert_eq!(
        checkpoint_seqs(&log),
        [4],
        "a checkpoint was signed past the rewrite"
    );
    assert_eq!(log.signer_stats().latched_at, Some(4));
}

/// Review 3 L-4: a checkpoint hook that panics in a prune (for its "before" checkpoint) does
/// not fail the prune, which is stored, nor skip the anchor hook or the "after" checkpoint.
#[test]
fn a_panicking_prune_hook_skips_nothing_after_it() {
    let issuer = issuer();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(move |cp: &Checkpoint| {
            if cp.seq == 6 {
                panic!("the hook panics on purpose");
            }
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
        })
        .with_anchor_hook(move |an| s2.lock().unwrap().push(format!("anchor {}", an.prune_seq)))
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    assert_eq!(out.anchor.anchor.prune_seq, 7);
    assert!(out.checkpoint_after.is_some());
    assert_eq!(checkpoint_seqs(&log), [4, 6, 7]);
    assert_eq!(
        *seen.lock().unwrap(),
        ["checkpoint 4", "anchor 7", "checkpoint 7"]
    );
    let stats = log.signer_stats();
    assert_eq!(
        (stats.hook_panics, stats.failed_passes),
        (1, 0),
        "{stats:?}"
    );
    assert!(!stats.failing);
}

/// Review 3: two handles on one file, each with its own signer thread, append 6,000 records
/// at every=10 while one prunes through a checkpoint (both handles take turns), runs the
/// other's prune steps and timer checkpoints, and the key is swapped under the first. Each
/// handle's checks see the other's appends, prunes and checkpoints: none of them latches,
/// and the log verifies. The writers append their 1,500 each at least, go on until the
/// pruner has pruned once, and then append 200 more each, so a prune always has appends
/// before and after it however fast the machine is.
///
/// A prune signs with no transaction open and writes nothing when the head moved meanwhile
/// (`chain_engine::prune_commit`). The appends of the pruning handle wait for it, but the
/// other handle's do not, so on a machine that appends fast enough a prune here can lose
/// every time. After `PRUNE_LOSSES` such losses in a row the pruner holds the writers back
/// for one attempt (`turn`), which that attempt then wins: the losses before it are the
/// overlap, and the test no longer depends on the machine's speed.
#[test]
fn two_handles_pruning_and_appending_under_load_never_latch() {
    /// Losses in a row after which the pruner holds the writers back for one attempt.
    const PRUNE_LOSSES: u32 = 20;
    /// Appends each writer makes after the first prune.
    const AFTER_PRUNE: i64 = 200;
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two.sqlite");
    let every = 10;
    let open = || {
        let l = Arc::new(
            SqliteAudit::open(&path)
                .unwrap()
                .with_checkpointing(issuer.detached_signer(), every),
        );
        l.start_checkpoint_signer();
        l
    };
    let (a, b) = (open(), open());
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Set by the pruner once a prune has gone through; the writers keep appending until then.
    let pruned_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let give_up = Instant::now() + Duration::from_secs(120);
    // Read by a writer around each append, written by the pruner for one attempt.
    let turn = Arc::new(std::sync::RwLock::new(()));
    // Prunes refused because the head moved, and appends made after the first prune.
    let moved = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let writers: Vec<_> = (0..4_i64)
        .map(|t| {
            let log = if t % 2 == 0 { a.clone() } else { b.clone() };
            let pruned_once = pruned_once.clone();
            let turn = turn.clone();
            std::thread::spawn(move || {
                let mut errors = Vec::new();
                let mut i = 0;
                let mut after = 0;
                while i < 1500 || after < AFTER_PRUNE {
                    let pruned = pruned_once.load(std::sync::atomic::Ordering::Relaxed);
                    if i >= 1500 && !pruned && Instant::now() >= give_up {
                        break;
                    }
                    let held = turn.read().unwrap();
                    if let Err(e) = log.append(record(t * 1_000_000 + i)) {
                        errors.push(e.to_string());
                    }
                    drop(held);
                    i += 1;
                    if i > 1500 && pruned {
                        after += 1;
                    }
                }
                (errors, after)
            })
        })
        .collect();
    let pruner = {
        let (a, b, stop) = (a.clone(), b.clone(), stop.clone());
        let pruned_once = pruned_once.clone();
        let (turn, moved) = (turn.clone(), moved.clone());
        std::thread::spawn(move || {
            let mut pruned = 0_u32;
            let mut n = 0_u32;
            let mut losses = 0_u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                n += 1;
                let (log, other) = if n.is_multiple_of(2) {
                    (&a, &b)
                } else {
                    (&b, &a)
                };
                let cps = checkpoint_seqs(log);
                if cps.len() > 3 {
                    // After enough losses in a row, the writers wait for this one attempt.
                    let alone = (losses >= PRUNE_LOSSES).then(|| turn.write().unwrap());
                    match log.prune_through(cps[cps.len() / 2], None, &limits(), prune_record) {
                        Ok(_) => {
                            pruned += 1;
                            losses = 0;
                            pruned_once.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(e)
                            if e.to_string()
                                .contains("changed between the prune's signatures") =>
                        {
                            losses += 1;
                            moved.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(_) => {}
                    }
                    drop(alone);
                }
                while let Ok(s) = other.prune_step(200) {
                    if s.done || s.through_seq.is_none() {
                        break;
                    }
                }
                let _ = other.checkpoint_if_new(datetime!(2026-11-01 00:00 UTC));
                std::thread::sleep(Duration::from_millis(3));
            }
            pruned
        })
    };
    let swapper = {
        let (a, stop, signer) = (a.clone(), stop.clone(), issuer.detached_signer());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                a.set_checkpoint_signer(signer.clone()).unwrap();
                std::thread::sleep(Duration::from_millis(7));
            }
        })
    };
    let mut errors = Vec::new();
    let mut after_prune = 0;
    for w in writers {
        let (e, after) = w.join().unwrap();
        errors.extend(e);
        after_prune += after;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let pruned = pruner.join().unwrap();
    swapper.join().unwrap();
    a.settle_checkpoints().unwrap();
    b.settle_checkpoints().unwrap();
    assert!(
        errors
            .iter()
            .all(|e| !e.contains("not the one this process committed")),
        "{errors:?}"
    );
    assert!(
        pruned > 0,
        "no prune ran, though the writers kept appending for up to two minutes \
         ({} prunes lost to a moved head)",
        moved.load(std::sync::atomic::Ordering::Relaxed)
    );
    assert_eq!(
        after_prune,
        4 * AFTER_PRUNE,
        "every writer appends after the first prune"
    );
    for log in [&a, &b] {
        let stats = log.signer_stats();
        assert_eq!(
            (stats.latched_at, stats.refused_rows),
            (None, 0),
            "{stats:?}"
        );
    }
    let report = a
        .verify_chain_signed(&super::tests::checkpoint_keys(&[&issuer]))
        .unwrap();
    assert!(report.ok, "{report:?}");
}

/// Review 3 M-1 (e): a batch that commits a new boundary first checks the boundary it
/// replaces, when that one is not signed yet. Here the boundary 4, owed while the signer is
/// down, is rewritten below the head: the commit of the next boundary latches at 4 and
/// writes nothing, so that boundary is never signed over the rewrite.
#[test]
fn a_new_boundary_checks_the_unsigned_boundary_it_replaces() {
    let h = Handles::new(Gate::Down);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..7 {
        log.append(record(i)).unwrap();
    }
    rewrite(&log, 4, None, true);
    let r = log.append_with_slack(revocation(7)).map(|_| ());
    assert!(is_latched_at(&r, 4), "{r:?}");
    assert_eq!(log.len().unwrap(), 7);
    h.set(Gate::Good);
    let r = log.settle_checkpoints();
    assert!(is_latched_at(&r, 4), "{r:?}");
    assert!(checkpoint_seqs(&log).is_empty());
}

/// Plant a prune anchor row over `through` with `kid` and `signature` as given.
fn plant_anchor(log: &SqliteAudit, through: u64, kid: &str, signature: &str) {
    log.with_connection(|c| {
        c.execute(
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) \
             VALUES (?1, ?2, ?1, ?2, NULL, NULL, '2026-11-01T00:00:00Z', ?3, ?4, 'done', NULL)",
            rusqlite::params![
                i64::try_from(through).unwrap(),
                "cd".repeat(32),
                kid,
                signature
            ],
        )?;
        Ok(())
    })
    .unwrap();
}

fn delete_row(log: &SqliteAudit, seq: u64) {
    log.with_connection(|c| {
        c.execute(
            "DELETE FROM audit WHERE seq = ?1",
            [i64::try_from(seq).unwrap()],
        )?;
        Ok(())
    })
    .unwrap();
}

/// Review 4 L-B: a batch whose transaction finds a row this process wrote changed is refused
/// whole: every record of it fails with `SignerLatched` and nothing is written (it is not
/// tried again one record at a time, which would find the store latched and write the
/// records over the changed row). Appends after it go on to the bound, as designed.
#[test]
fn a_batch_that_finds_a_changed_row_is_refused_whole() {
    let issuer = issuer();
    for n in [2_i64, 5] {
        let log = SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer();
        for i in 0..6 {
            log.append(record(i)).unwrap();
        }
        rewrite(&log, 6, None, true);
        let out = log
            .inner
            .append_batch((6..6 + n).map(record).collect(), false);
        assert_eq!(out.len(), usize::try_from(n).unwrap());
        for r in &out {
            assert!(
                matches!(r, Err(AuditError::SignerLatched { seq: 6 })),
                "{n}: {out:?}"
            );
        }
        assert_eq!(log.len().unwrap(), 6, "{n}: the refused batch wrote a row");
        assert_eq!(log.append(record(20)).unwrap().seq, 7);
    }
}

/// Review 4 L-A: once latched, an append refused at the bound fails with `SignerLatched`,
/// the store's error, not a storage error that loses the code.
#[test]
fn an_append_refused_at_the_bound_while_latched_says_so() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    rewrite(&log, 6, None, true);
    let r = log.append(record(6)).map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
    // The bound: 7 unsigned entries past the checkpoint at 4.
    for i in 6..11 {
        log.append(record(i)).unwrap();
    }
    let r = log.append(record(11)).map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
    let out = log.inner.append_batch(vec![record(11), record(12)], false);
    assert!(
        out.iter()
            .all(|r| matches!(r, Err(AuditError::SignerLatched { seq: 6 }))),
        "{out:?}"
    );
}

/// Review 4 L-C: a handed-over row that is gone is excused only by a verified prune anchor
/// over it, never by a checkpoint: a genuine checkpoint copied in from another history of
/// the log (signed by this store's key, or by an older key it still knows) does not hide a
/// truncated head. The store latches at once.
#[test]
fn a_signed_checkpoint_does_not_excuse_a_missing_row() {
    let at = datetime!(2026-11-01 00:00 UTC);
    for rotated in [false, true] {
        let old = issuer();
        let log = SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(old.detached_signer(), 4)
            .with_inline_signer();
        for i in 0..6 {
            log.append(record(i)).unwrap();
        }
        if rotated {
            log.set_checkpoint_signer(issuer().detached_signer())
                .unwrap();
        }
        delete_row(&log, 6);
        let other = Checkpoint::sign(&old.detached_signer(), 6, &"ab".repeat(32), at).unwrap();
        log.with_connection(|c| {
            super::log::insert_checkpoint_if_absent(c, &other)?;
            Ok(())
        })
        .unwrap();
        let r = log.checkpoint_signed(at).map(|_| ());
        assert!(is_latched_at(&r, 6), "rotated {rotated}: {r:?}");
        assert_eq!(log.signer_stats().latched_at, Some(6));
    }
}

/// Review 4 N6: a prune anchor over a missing row excuses it only when its signature
/// verifies under a key this store has signed with.
#[test]
fn an_anchor_that_does_not_verify_does_not_excuse_a_missing_row() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    delete_row(&log, 6);
    let kid = issuer.detached_signer().kid();
    plant_anchor(&log, 6, &kid, &"A".repeat(86));
    let r = log
        .checkpoint_signed(datetime!(2026-11-01 00:00 UTC))
        .map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
}

/// Plan PR 7: a tenant's key is no key of the default chain. A prune anchor of the default
/// chain over a missing row, genuinely signed by a key that signs a tenant's chain of this
/// store (a version 1 payload names no chain, so the signature itself verifies), does not
/// excuse the row: the store latches.
#[test]
fn a_tenant_key_does_not_excuse_a_missing_row_of_the_default_chain() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    crate::chains::AuditChainsIn::chains_require_own_keys(&log);
    let tenant_key = super::tests::issuer().detached_signer();
    crate::chains::AuditChainsIn::chain_set_signer(
        &log,
        &attenuo_core::TenantId::parse("acme").unwrap(),
        Some(tenant_key.clone()),
    )
    .unwrap();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    delete_row(&log, 6);
    let forged = crate::checkpoint::Anchor {
        through_seq: 6,
        through_hash: "cd".repeat(32),
        prune_seq: 6,
        prune_entry_hash: "cd".repeat(32),
        previous_through_seq: None,
        archive_sha256: None,
        at: "2026-11-01T00:00:00Z".into(),
        kid: tenant_key.kid(),
        signature: String::new(),
        tenant: None,
    };
    let signature = tenant_key
        .sign(forged.context(), &forged.signing_payload())
        .unwrap();
    plant_anchor(&log, 6, &tenant_key.kid(), &signature);
    let r = log
        .checkpoint_signed(datetime!(2026-11-01 00:00 UTC))
        .map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
}

/// Review 4 L-C: a genuine prune by another handle on the same file, through a row this
/// handle handed over and never signed, is excused by its anchor: no false latch.
#[test]
fn a_row_pruned_by_another_handle_is_excused_by_its_anchor() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer()
    };
    let a = open();
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let b = open();
    let at = datetime!(2026-11-01 00:00 UTC);
    assert_eq!(b.checkpoint_signed(at).unwrap().seq, 6);
    let out = b.prune_through(6, None, &limits(), prune_record).unwrap();
    // The rows go in batches after the prune commits: delete them all.
    while !b.prune_step(200).unwrap().done {}
    let left: i64 = a
        .with_connection(|c| {
            Ok(
                c.query_row("SELECT COUNT(*) FROM audit WHERE seq <= 6", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(left, 0, "rows 1 to 6 are deleted");
    let e = a.append(record(6)).unwrap();
    assert_eq!(e.seq, out.anchor.anchor.prune_seq + 1);
    a.checkpoint_signed(at).unwrap();
    assert_eq!(a.signer_stats().latched_at, None);
}

/// Review 4 N10: the remembered head is read when another handle appended past it. The
/// second handle appends, the first handle's remembered row is then rewritten, and the first
/// handle's next append latches.
#[test]
fn a_remembered_head_is_read_after_another_handle_appended() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("h.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let b = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer();
    assert_eq!(b.append(record(6)).unwrap().seq, 7);
    rewrite(&a, 6, None, true);
    let r = a.append(record(7)).map(|_| ());
    assert!(is_latched_at(&r, 6), "{r:?}");
}

/// ADR-0038: the signer pass lets the connection go while it signs, so another process can
/// append meanwhile. The transaction that stores the checkpoint checks the head again: it
/// stores nothing over the other writer's row, and the store latches.
#[test]
fn a_pass_stores_nothing_after_a_foreign_append_while_it_signed() {
    let h = Handles::new(Gate::Hold);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 3)
        .with_single_writer()
        .unwrap();
    for i in 0..3 {
        a.append(record(i)).unwrap();
    }
    // The pass has checked the head and is signing, with no lock held.
    h.wait_entered();
    let b = SqliteAudit::open(&path).unwrap();
    assert_eq!(b.append(record(9)).unwrap().seq, 4);
    h.set(Gate::Good);
    h.release();
    let latched = || a.append_stats().single_writer_latched.is_some();
    let deadline = Instant::now() + WAIT;
    while !latched() && checkpoint_seqs(&b).is_empty() {
        assert!(
            Instant::now() < deadline,
            "the pass neither stored nor latched"
        );
        std::thread::yield_now();
    }
    assert!(checkpoint_seqs(&b).is_empty(), "nothing stored");
    assert_eq!(
        a.append_stats().single_writer_latched,
        Some(super::SingleWriterLatch {
            expected: 3,
            found: 4
        })
    );
}

/// A log whose tenant `acme` is encrypted, with a checkpoint every five entries.
#[cfg(feature = "testing")]
struct SealedAcme {
    acme: attenuo_core::TenantId,
    log: Arc<SqliteAudit>,
    sealer: Arc<crate::record_seal::testing::TestRecordSealer>,
    /// Dropped last: the log writes to it until it is closed.
    _dir: tempfile::TempDir,
}

#[cfg(feature = "testing")]
impl SealedAcme {
    fn new(h: &Handles) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        drop(SqliteAudit::open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
            .unwrap();
        crate::read_as_sealed_build_for_tests(&path.to_string_lossy());
        let log = SqliteAudit::open(&path).unwrap();
        let log = Arc::new(log.with_checkpointing(h.issuer.detached_signer(), 5));
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        let rows = SqliteLeaseStore::open(&path).unwrap();
        let weak = Arc::downgrade(&log);
        let own = std::slice::from_ref(&acme);
        let sealing = crate::record_seal::testing::TestRecordSealing::new(own, &rows, weak);
        let sealer = sealing.sealer(&acme).clone();
        log.set_record_sealing(sealing).unwrap();
        Self {
            acme,
            log,
            sealer,
            _dir: dir,
        }
    }

    fn append(&self, i: i64) -> u64 {
        use crate::chains::AuditChainsIn as _;
        let options = crate::pending::ChainOptions::default();
        let appended = self.log.chain_append(&self.acme, record(i), options);
        appended.unwrap().seq
    }

    fn ask(&self) -> Result<Checkpoint, AuditError> {
        use crate::chains::AuditChainsIn as _;
        (self.log).chain_checkpoint_signed(&self.acme, datetime!(2026-12-25 00:00 UTC))
    }
}

/// A chain whose thread waits for a key is answered for another reason, here a signer that is
/// down, and is asked for again: no pass runs at once for it, over and over.
#[cfg(feature = "testing")]
#[test]
fn a_chain_that_waits_for_its_keys_does_not_keep_the_passes_running() {
    use attenuo_token::SignerErrorKind::{Timeout, Unavailable};
    let h = Handles::new(Gate::Down);
    let s = SealedAcme::new(&h);
    let failed = |r: Result<Checkpoint, AuditError>, kind| {
        let is = matches!(&r, Err(AuditError::Signer(e)) if e.kind == kind);
        assert!(is, "{r:?}");
    };
    // Two entries of the keys and four: the boundary is opened, and not signed.
    for i in 0..4 {
        s.append(i);
    }
    failed(s.ask(), Unavailable);
    s.sealer.hang(true);
    s.append(4);
    // The head has to be asked for. The boundary fails, now or in the pass before.
    s.ask().unwrap_err();
    h.set(Gate::Good);
    let before = s.log.inner.signer.passes();
    let late = s.ask();
    let ran = s.log.inner.signer.passes() - before;
    failed(late, Timeout);
    assert!(ran < 20, "{ran} passes while the chain waits");
    s.sealer.hang(false);
    assert_eq!(s.ask().unwrap().seq, 7);
}

/// A chain waits for the keys of its head while a checkpoint below it is to be signed, and that one
/// fails, at the key or in the store. The caller who asked for it and the one who asked for the
/// head since are told, and the second is not left to wait for the keys.
#[cfg(feature = "testing")]
#[test]
fn a_chain_that_waits_for_its_keys_says_that_its_checkpoint_was_not_stored() {
    for key_down in [false, true] {
        let h = Handles::new(Gate::Good);
        let s = SealedAcme::new(&h);
        let signer = &s.log.inner.signer;
        let own = std::slice::from_ref(&s.acme);
        let at = Some(datetime!(2026-12-25 00:00 UTC));
        let wait = |what: &str, done: &mut dyn FnMut() -> bool| {
            let began = Instant::now();
            while !done() {
                assert!(began.elapsed() < Duration::from_secs(30), "{what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        s.sealer.hang(true);
        let head = s.append(0);
        let first = signer.ask_chains(own, at);
        signer.wake();
        wait("the thread", &mut || !signer.waits.running().is_empty());
        s.append(1);
        let why = if key_down {
            h.set(Gate::Down);
            "switched off"
        } else {
            let refuse = format!(
                "CREATE TRIGGER no_checkpoint BEFORE INSERT ON tenant_checkpoints \
                 WHEN NEW.seq = {head} \
                 BEGIN SELECT RAISE(ABORT, 'refused on purpose'); END;"
            );
            (s.log)
                .with_connection(|c| Ok(c.execute_batch(&refuse)?))
                .unwrap();
            "refused on purpose"
        };
        let second = signer.ask_chains(own, at);
        s.sealer.hang(false);
        for want in [first, second] {
            let mut answer = None;
            wait("the answer", &mut || {
                answer = signer.chain_answer(&s.acme, want);
                answer.is_some()
            });
            let e = answer.unwrap().unwrap_err().to_audit().to_string();
            assert!(e.contains(why), "{e}");
        }
    }
}

/// One caller waits for two chains, as the timer does. The pass for the first fails, and before
/// the second has its keys the signer finds nothing owed for the first any more: the caller is
/// still told that the head it asked for is not signed.
#[cfg(feature = "testing")]
#[test]
fn a_caller_of_two_chains_keeps_the_failure_of_the_first() {
    use crate::chains::AuditChainsIn as _;
    let s = SealedAcme::new(&Handles::new(Gate::Good));
    let own = Handles::new(Gate::Down);
    let beta = attenuo_core::TenantId::parse("beta").unwrap();
    let key = own.issuer.detached_signer();
    s.log.chain_set_signer(&beta, Some(key)).unwrap();
    s.sealer.hang(true);
    s.append(0);
    let options = crate::pending::ChainOptions::default();
    s.log.chain_append(&beta, record(1), options).unwrap();
    let signer = &s.log.inner.signer;
    let failing = |is: bool, what: &str| {
        let began = Instant::now();
        while signer.view().failing != is {
            assert!(began.elapsed() < Duration::from_secs(30), "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let told = std::thread::scope(|scope| {
        let at = datetime!(2026-12-25 00:00 UTC);
        let log = &s.log;
        let caller = scope.spawn(move || log.chains_checkpoint_if_new(at));
        failing(true, "the first chain fails");
        own.set(Gate::Good);
        signer.wake();
        failing(false, "the signer looks again");
        s.sealer.hang(false);
        caller.join().unwrap()
    });
    let down = attenuo_token::SignerErrorKind::Unavailable;
    assert!(
        matches!(&told, Err(AuditError::Signer(e)) if e.kind == down),
        "{told:?}"
    );
    let stored = |t| s.log.chain_checkpoint_covering(t, 1).unwrap();
    assert!(stored(&beta).is_none() && stored(&s.acme).is_some());
}

/// While a prune is paused before its hooks: wait until the checkpoint at its record is in the
/// store (`stored`), then give whoever stored it time to call the hook with it (`handed`). That
/// never happens while the prune is paused, so the time only lets a wrong order show.
pub(super) fn let_a_pass_reach_its_hook(stored: impl Fn() -> bool, handed: impl Fn() -> bool) {
    let by = Instant::now() + WAIT;
    while !stored() {
        assert!(Instant::now() < by, "nothing signed the prune record");
        std::thread::sleep(Duration::from_millis(1));
    }
    let by = Instant::now() + Duration::from_millis(500);
    while !handed() && Instant::now() < by {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait until `what` is in `seen`.
pub(super) fn wait_seen(seen: &Mutex<Vec<String>>, what: &str) {
    let by = Instant::now() + WAIT;
    while !seen.lock().unwrap().iter().any(|s| s == what) {
        assert!(Instant::now() < by, "the hooks never saw {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A pass that runs between a prune's commit and the prune's own hooks signs the prune record
/// itself. It hands that checkpoint to the hook only after the prune has called its hooks: the
/// "before" checkpoint, the anchor, then the checkpoint at the prune record, once.
#[test]
fn a_pass_during_a_prune_ships_the_prune_records_checkpoint_after_the_anchor() {
    let issuer = issuer();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2, s3) = (seen.clone(), seen.clone(), seen.clone());
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_checkpoint_hook(move |cp| {
                s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
            })
            .with_anchor_hook(move |an| {
                s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
            }),
    );
    log.start_checkpoint_signer();
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    wait_seen(&seen, "checkpoint 4");
    let paused = log.clone();
    log.on_next_prune_committed(move || {
        paused.inner.signer.wake();
        let_a_pass_reach_its_hook(
            || checkpoint_seqs(&paused).contains(&7),
            || s3.lock().unwrap().iter().any(|s| s == "checkpoint 7"),
        );
    });
    let out = log.prune_through(4, None, &limits(), prune_record).unwrap();
    assert_eq!(out.anchor.anchor.prune_seq, 7);
    wait_seen(&seen, "checkpoint 7");
    assert_eq!(checkpoint_seqs(&log), [4, 6, 7]);
    assert_eq!(
        *seen.lock().unwrap(),
        ["checkpoint 4", "checkpoint 6", "anchor 7", "checkpoint 7"]
    );
}

/// Two prunes of one chain, by `prune` (through 4, then through 8). The first is paused before
/// its hooks, and the second signs its "before" checkpoint at the first's record, 11. That
/// checkpoint reaches the hook after the first's anchor. `prune` first deletes what an earlier
/// prune left to delete: until then the next one is refused. `log` signs every 4 entries and has 10
/// in the chain; `seqs` are the checkpoints of the chain. No pass runs until the first prune
/// goes on, so it is the second prune that signs at 11.
pub(super) fn the_second_of_two_prunes_waits_for_the_firsts_anchor(
    log: &SqliteAudit,
    seen: &Mutex<Vec<String>>,
    prune: impl Fn(u64) + Sync,
    seqs: impl Fn() -> Vec<u64>,
) {
    assert_eq!(seqs(), [4, 8]);
    seen.lock().unwrap().clear();
    let (paused_tx, paused) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    log.on_next_prune_committed(move || {
        let _ = paused_tx.send(());
        let _ = go_rx.recv_timeout(WAIT * 2);
    });
    let prune = &prune;
    std::thread::scope(|s| {
        // Moved in, so that a panic here lets the prunes and the passes go on.
        let (go, no_pass) = (go, log.inner.signer.hold_pass());
        s.spawn(move || prune(4));
        paused.recv_timeout(WAIT).expect("the first prune paused");
        s.spawn(move || prune(8));
        let_a_pass_reach_its_hook(
            || seqs().contains(&11),
            || seen.lock().unwrap().iter().any(|s| s == "checkpoint 11"),
        );
        drop(go);
        drop(no_pass);
    });
    wait_seen(seen, "checkpoint 12");
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "checkpoint 10",
            "anchor 11",
            "checkpoint 11",
            "anchor 12",
            "checkpoint 12"
        ]
    );
}

#[test]
fn a_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows() {
    let issuer = issuer();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(move |cp| {
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
        })
        .with_anchor_hook(move |an| {
            s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
        });
    log.start_checkpoint_signer();
    for i in 0..10 {
        log.append(record(i)).unwrap();
        if i == 3 {
            wait_seen(&seen, "checkpoint 4");
        }
    }
    wait_seen(&seen, "checkpoint 8");
    the_second_of_two_prunes_waits_for_the_firsts_anchor(
        &log,
        &seen,
        |through| {
            while log.prune_step(100).unwrap().through_seq.is_some() {}
            log.prune_through(through, None, &limits(), prune_record)
                .unwrap();
        },
        || checkpoint_seqs(&log),
    );
}

/// Two prunes of one chain, by `prune` (through 4, then through 8), as in
/// [`the_second_of_two_prunes_waits_for_the_firsts_anchor`], but a pass signs at the first's
/// record, 11, while the first is paused: `ask` has one run, and the second prune starts only
/// once that checkpoint is stored. So the second has no "before" checkpoint of its own to hand
/// over, and its anchor still reaches the hook after the first's. `pruned` is the seq the chain
/// is pruned through.
pub(super) fn the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
    log: &SqliteAudit,
    seen: &Mutex<Vec<String>>,
    prune: impl Fn(u64) + Sync,
    ask: impl Fn(),
    seqs: impl Fn() -> Vec<u64>,
    pruned: impl Fn() -> Option<u64>,
) {
    assert_eq!(seqs(), [4, 8]);
    seen.lock().unwrap().clear();
    let (paused_tx, paused) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    log.on_next_prune_committed(move || {
        let _ = paused_tx.send(());
        let _ = go_rx.recv_timeout(WAIT * 2);
    });
    let prune = &prune;
    let handed = |what: &str| seen.lock().unwrap().iter().any(|s| s == what);
    std::thread::scope(|s| {
        // Moved in, so that a panic here lets the prunes go on.
        let go = go;
        s.spawn(move || prune(4));
        paused.recv_timeout(WAIT).expect("the first prune paused");
        ask();
        let_a_pass_reach_its_hook(|| seqs().contains(&11), || handed("checkpoint 11"));
        s.spawn(move || prune(8));
        let_a_pass_reach_its_hook(|| pruned() == Some(8), || handed("anchor 12"));
        let early = seen.lock().unwrap().clone();
        assert!(
            early.is_empty(),
            "hooks ran ahead of the first prune's: {early:?}"
        );
        drop(go);
    });
    wait_seen(seen, "checkpoint 12");
    wait_seen(seen, "checkpoint 11");
    let seen = seen.lock().unwrap();
    let mut all = seen.clone();
    all.sort();
    assert_eq!(
        all,
        [
            "anchor 11",
            "anchor 12",
            "checkpoint 10",
            "checkpoint 11",
            "checkpoint 12"
        ]
    );
    // Nothing orders the pass's checkpoint at 11 and the second's anchor.
    for (first, then) in [
        ("checkpoint 10", "anchor 11"),
        ("anchor 11", "anchor 12"),
        ("anchor 11", "checkpoint 11"),
        ("anchor 12", "checkpoint 12"),
    ] {
        let at = |what: &str| seen.iter().position(|s| s == what);
        assert!(at(first) < at(then), "{then} before {first}: {seen:?}");
    }
}

/// A log signing every 4 entries, its signer started, with hooks that note each checkpoint and
/// each anchor's prune record in the list.
pub(super) fn noting_log() -> (SqliteAudit, Arc<Mutex<Vec<String>>>) {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 4)
        .with_checkpoint_hook(move |cp| {
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
        })
        .with_anchor_hook(move |an| {
            s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
        });
    log.start_checkpoint_signer();
    (log, seen)
}

#[test]
fn two_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record() {
    let (log, seen) = noting_log();
    for i in 0..10 {
        log.append(record(i)).unwrap();
        if i == 3 {
            wait_seen(&seen, "checkpoint 4");
        }
    }
    wait_seen(&seen, "checkpoint 8");
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
        &log,
        &seen,
        |through| {
            while log.prune_step(100).unwrap().through_seq.is_some() {}
            log.prune_through(through, None, &limits(), prune_record)
                .unwrap();
        },
        || log.inner.signer.wake(),
        || checkpoint_seqs(&log),
        || log.pruned_through().unwrap(),
    );
}

/// A prune's hold keeps back the checkpoints of its chain from its prune record on, until it is
/// dropped. It does not keep back one below the prune record, which a prune's own "before"
/// checkpoint is, nor one of another chain, whose seqs say nothing about this one's.
#[test]
fn a_prunes_hold_keeps_back_only_the_checkpoints_of_its_chain_from_its_record_on() {
    let state = super::signer::SignerState::default();
    let tenant = |name| attenuo_core::TenantId::parse(name).unwrap();
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let imported = crate::chain::ChainMeta::imported(2, 4).unwrap();
    let default = ChainRef::default_chain();
    std::thread::scope(|s| {
        // Held in here, so that a panic below lets the threads go.
        let first = state.hold_hooks(&default, 7);
        let _second = state.hold_hooks(&default, 9);
        // One chain, whichever form it is named in.
        let on_a = state.hold_hooks(&ChainRef::with_meta(&a, imported).unwrap(), 3);
        let (tx, rx) = mpsc::channel();
        let ask = |chain: &ChainRef, seq: u64| {
            let (state, tx, chain) = (&state, tx.clone(), chain.clone());
            s.spawn(move || {
                state.wait_for_prune_hooks(&chain, seq);
                tx.send((chain, seq)).unwrap();
            });
        };
        let goes = |chain: &ChainRef, seq: u64| {
            assert_eq!(rx.recv_timeout(WAIT), Ok((chain.clone(), seq)));
        };
        let nothing_goes = || {
            assert_eq!(
                rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
        };
        ask(&default, 7);
        ask(&ChainRef::of(&a), 7);
        nothing_goes();
        // Below the record, as a prune's own "before" checkpoint is.
        ask(&default, 6);
        goes(&default, 6);
        ask(&ChainRef::of(&a), 2);
        goes(&ChainRef::of(&a), 2);
        // Of another chain, past the seqs of both holds.
        ask(&ChainRef::of(&b), 9);
        goes(&ChainRef::of(&b), 9);
        // The hold of a later prune does not keep back a checkpoint below its record.
        drop(first);
        goes(&default, 7);
        nothing_goes();
        // Chain A's hold at 3 does not keep back the default chain's checkpoint at 7.
        ask(&default, 7);
        goes(&default, 7);
        drop(on_a);
        goes(&ChainRef::of(&a), 7);
    });
    state.wait_for_prune_hooks(&default, 9);
}

/// What `ask` is told when the pass that serves it finds the key as `first` says, and the next one,
/// which ends before the caller looks for its answer, as `then` says.
fn a_pass_between_the_request_and_its_answer(
    (first, then): (Gate, Gate),
    ask: impl FnOnce(&SqliteAudit) -> Result<(), AuditError>,
) -> Result<(), AuditError> {
    let h = Handles::new(Gate::Good);
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(h.issuer.detached_signer(), 2);
    let log = Arc::new(log);
    log.start_checkpoint_signer();
    h.set(first);
    // A boundary is owed, and the head is past it.
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    let (asked, signer) = (log.clone(), h.signer.clone());
    let (ran, done) = mpsc::channel();
    log.inner.signer.once_asked.set(move |own| {
        let ended = |pass: u64, gate: Gate| {
            let by = Instant::now() + WAIT;
            while asked.inner.signer.passes() < pass
                || asked.signer_stats().failing != (gate == Gate::Down)
            {
                assert!(Instant::now() < by, "no pass ended as {gate:?}");
                std::thread::yield_now();
            }
        };
        ended(own, first);
        *signer.mode.lock().unwrap() = then;
        // The next boundary is owed. What is owed since the failure is signed without one.
        if then == Gate::Down {
            asked.append(record(3)).unwrap();
        }
        ended(own + 1, then);
        ran.send(()).unwrap();
    });
    let told = ask(&log);
    done.try_recv().expect("the other pass ended first");
    told
}

/// A caller is told what the pass that served it answered. Another pass ends before the caller
/// looks, with another answer: a failure takes no checkpoint back that is stored, and a pass that
/// fails at nothing hides no failure.
#[test]
fn a_caller_is_told_what_its_own_pass_answered() {
    let now = datetime!(2026-10-23 12:00 UTC);
    let head = |log: &SqliteAudit| log.checkpoint_signed(now).map(drop);
    let settle = |log: &SqliteAudit| log.settle_checkpoints();
    let down = |r: &Result<(), AuditError>| {
        matches!(r, Err(AuditError::Signer(e))
            if e.kind == attenuo_token::SignerErrorKind::Unavailable)
    };
    for ask in [&head as &dyn Fn(&SqliteAudit) -> _, &settle] {
        let signed = a_pass_between_the_request_and_its_answer((Gate::Good, Gate::Down), ask);
        assert!(signed.is_ok(), "{signed:?}");
        let failed = a_pass_between_the_request_and_its_answer((Gate::Down, Gate::Good), ask);
        assert!(down(&failed), "{failed:?}");
    }
}

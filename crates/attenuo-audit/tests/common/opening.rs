//! The signer opens every sealed entry a checkpoint would cover before it signs (ADR-0040
//! section 2), checked the same way on every store. The other writer of these checks is a
//! second handle on the same store: it writes rows that hash and link.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealing};
use attenuo_audit::record_seal::{ChainKeyRecords, RecordSealing};
use attenuo_audit::sealed_log::header_only_denial;
use attenuo_audit::{
    enable_encryption_record, ordinary_tail_limit, AuditChainsIn, AuditEntry, AuditError, AuditLog,
    Checkpoint, KeyRowsIn, SealingFault, SqliteLeaseStore,
};
use attenuo_core::{RecordKind, TenantId};

use super::sealed::{encrypted, globex, sealing_of, Sealed, PLAIN};
use super::{record, t0, wait_for};

/// A store that takes the sealing of its records.
pub trait TakesSealing {
    fn take(&self, sealing: Arc<TestRecordSealing>);
}

impl TakesSealing for attenuo_audit::SqliteAudit {
    fn take(&self, sealing: Arc<TestRecordSealing>) {
        self.set_record_sealing(sealing).unwrap();
    }
}

#[cfg(feature = "postgres")]
impl TakesSealing for attenuo_audit::PostgresAudit {
    fn take(&self, sealing: Arc<TestRecordSealing>) {
        self.set_record_sealing(sealing).unwrap();
    }
}

/// Two rows of a key's records come first in each encrypted chain.
const KEYS: u64 = 2;

impl<L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static> Sealed<L> {
    /// A checkpoint of the head of `tenant`'s chain, signed now.
    pub fn checkpoint(&self, tenant: &TenantId) -> Result<Checkpoint, AuditError> {
        if tenant.is_default() {
            self.log.checkpoint_signed(t0())
        } else {
            self.log.chain_checkpoint_signed(tenant, t0())
        }
    }

    /// The seqs of `tenant`'s stored checkpoints.
    pub fn checkpoints(&self, tenant: &TenantId) -> Vec<u64> {
        let all = if tenant.is_default() {
            self.log.checkpoints_between(0, 10_000).unwrap()
        } else {
            self.log
                .chain_checkpoints_between(tenant, 0, 10_000)
                .unwrap()
        };
        all.iter().map(|cp| cp.seq).collect()
    }

    pub fn append_all(&self, tenant: &TenantId, records: std::ops::Range<usize>) {
        for i in records {
            self.append(tenant, record(i), PLAIN).unwrap();
        }
    }

    fn sealed_entries(&self, tenant: &TenantId) -> usize {
        let entries = self.entries(tenant);
        entries.iter().filter(|e| e.is_sealed()).count()
    }
}

/// `log` with the same tenants encrypted under keys of its own, unknown to every other handle.
/// It leaves out the records of its keys unless `recorded`.
pub fn other_keys<L: ChainKeyRecords + TakesSealing + 'static>(
    log: L,
    recorded: bool,
) -> Sealed<L> {
    let log = Arc::new(log);
    let rows = SqliteLeaseStore::open_in_memory().unwrap();
    let sealing = sealing_of(&log, &rows as &dyn KeyRowsIn);
    for t in encrypted() {
        sealing
            .sealer(&t)
            .skip_records
            .store(!recorded, std::sync::atomic::Ordering::SeqCst);
    }
    log.take(sealing.clone());
    Sealed { log, sealing }
}

/// Every sealed entry is opened, once, before a checkpoint covers it, over more than one page
/// of them; a new handle goes on from the newest checkpoint.
pub fn sealed_entries_are_opened_and_signed<L>(s: &Sealed<L>, again: impl FnOnce() -> L)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    const MANY: usize = 300;
    for t in encrypted() {
        s.append_all(&t, 0..MANY);
        let cp = s.checkpoint(&t).unwrap();
        assert_eq!(cp.seq, KEYS + MANY as u64, "{t}");
        s.append_all(&t, MANY..MANY + 3);
        assert_eq!(s.checkpoint(&t).unwrap().seq, cp.seq + 3, "{t}");
        assert_eq!(s.sealed_entries(&t), MANY + 3, "{t}");
        assert_eq!(s.sealing.sealer(&t).opened(), MANY + 3, "{t}: each once");
        s.verifies(&t);
    }
    s.append(&globex(), record(0), PLAIN).unwrap();
    assert_eq!(s.checkpoint(&globex()).unwrap().seq, 1, "a clear chain");
    let new = reopened(again(), &s.sealing);
    for t in encrypted() {
        let before = new.sealing.sealer(&t).opened();
        new.append(&t, record(MANY + 3), PLAIN).unwrap();
        new.checkpoint(&t).unwrap();
        let opened = new.sealing.sealer(&t).opened() - before;
        assert_eq!(opened, 1, "{t}: only what no checkpoint covers");
        new.verifies(&t);
    }
}

/// While the keys of a chain cannot be had nothing of it is signed, the caller is told so, and
/// the other chains go on. The signer goes on once they are back, from the page it had reached.
pub fn a_checkpoint_waits_for_the_keys<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let [first, second] = encrypted();
    for (t, other) in [(&first, &second), (&second, &first)] {
        s.append_all(t, 0..3);
        s.append_all(other, 3..4);
        let sealer = s.sealing.sealer(t);
        for _ in 0..200 {
            sealer.fail_open(unavailable());
        }
        let held = s.checkpoints(t);
        let e = s.checkpoint(t).unwrap_err();
        assert!(
            matches!(
                e,
                AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    ..
                }
            ),
            "{t}: {e}"
        );
        assert_eq!(s.checkpoints(t), held, "{t}");
        s.checkpoint(other).unwrap();
        sealer.open_faults_end();
        s.checkpoint(t).unwrap();
        s.verifies(t);
    }
}

/// A chain of sealed records grows past its bound of unsigned entries, a checkpoint every
/// `every` entries, and waits at the bound while its keys cannot be had.
pub fn a_sealed_chain_grows_past_its_bound<L>(s: &Sealed<L>, every: u64)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let bound = usize::try_from(ordinary_tail_limit(every)).unwrap();
    for t in encrypted() {
        s.append_all(&t, 0..4 * bound);
        let signed = s.checkpoints(&t);
        assert!(signed.len() >= 3, "{t}: {signed:?}");
        let sealer = s.sealing.sealer(&t);
        for _ in 0..100_000 {
            sealer.fail_open(unavailable());
        }
        let refused = (0..2 * bound).find_map(|i| s.append(&t, record(i), PLAIN).err());
        let e = refused.expect("the bound holds");
        assert!(matches!(e, AuditError::Sealing { .. }), "{t}: {e}");
        sealer.open_faults_end();
        s.append_all(&t, 0..2 * bound);
        s.verifies(&t);
    }
}

/// A handle that is not given its sealing yet signs over no sealed entry. Once it has it, it
/// signs without being asked: at the boundary it missed, every fourth entry, or past it.
pub fn a_signer_waits_for_its_sealing<L>(s: &Sealed<L>, next: impl Fn() -> L)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    for t in encrypted() {
        s.append_all(&t, 0..5);
        assert!(s.checkpoints(&t).is_empty(), "{t}");
    }
    let next = Sealed {
        log: Arc::new(next()),
        sealing: s.sealing.clone(),
    };
    for t in encrypted() {
        for _ in 0..2 {
            let e = next.checkpoint(&t).unwrap_err();
            assert!(
                matches!(
                    e,
                    AuditError::Sealing {
                        kind: SealingFault::Unavailable,
                        ..
                    }
                ),
                "{t}: {e}"
            );
        }
        assert!(s.checkpoints(&t).is_empty(), "{t}");
    }
    next.log.take(s.sealing.clone());
    for t in encrypted() {
        wait_for("the checkpoint", StdDuration::from_secs(30), || {
            !next.checkpoints(&t).is_empty()
        });
        next.checkpoint(&t).unwrap();
        assert_eq!(next.checkpoints(&t).last(), Some(&(KEYS + 5)), "{t}");
        next.verifies(&t);
    }
}

/// What a writer other than this server can add to an encrypted chain.
#[derive(Debug, Clone, Copy)]
pub enum Foreign {
    /// An envelope no key of the chain opens.
    Forged,
    /// A record in the clear.
    Clear,
    /// The records of keys under the ids of the chain's own, with other commitments.
    Keys,
}

/// A row that hashes and links but that this server cannot have written latches the signer: it
/// signs nothing over it, in this handle or in the next one, whatever comes after it.
pub fn a_foreign_entry_latches_the_signer<L>(
    s: &Sealed<L>,
    t: &TenantId,
    foreign: Foreign,
    open: impl Fn() -> L,
    signed: impl Fn() -> L,
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    s.append_all(t, 0..2);
    s.checkpoint(t).unwrap();
    let held = s.checkpoints(t);
    let planted: AuditEntry = match foreign {
        Foreign::Forged => other_keys(open(), false).append(t, record(10), PLAIN),
        Foreign::Keys => other_keys(open(), true).append(t, record(10), PLAIN),
        Foreign::Clear => {
            let clear = Sealed {
                log: Arc::new(open()),
                sealing: s.sealing.clone(),
            };
            clear.append(t, record(10), PLAIN)
        }
    }
    .unwrap();
    // The records of the other keys come before the record they seal.
    let at = match foreign {
        Foreign::Keys => planted.seq - KEYS,
        _ => planted.seq,
    };
    assert_eq!(at, KEYS + 3, "{t} {foreign:?}");
    let latched = |s: &Sealed<L>, when: &str| {
        let e = s.checkpoint(t).unwrap_err();
        assert!(
            matches!(e, AuditError::SignerLatched { seq } if seq == at),
            "{t} {foreign:?} {when}: {e}"
        );
        assert_eq!(s.checkpoints(t), held, "{t} {foreign:?} {when}");
    };
    latched(s, "at the head");
    s.append_all(t, 20..21);
    latched(s, "under the head");
    latched(&reopened(signed(), &s.sealing), "in the next handle");
}

/// What says that a chain is sealed before it has a sealed entry.
#[derive(Debug, Clone, Copy)]
pub enum Begins {
    /// The record that encryption was turned on. Only the default chain has it.
    Enabled,
    /// The records of the first keys.
    Keys,
}

/// Two clear entries, what `begins` names, and a header-only denial: a chain with no sealed entry
/// that takes no other clear one. It gives the handle that wrote the clear entries.
pub fn began<L>(s: &Sealed<L>, t: &TenantId, begins: Begins, log: L) -> Sealed<L>
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let clear = Sealed {
        log: Arc::new(log),
        sealing: s.sealing.clone(),
    };
    clear.append(t, record(0), PLAIN).unwrap();
    clear.append(t, record(1), PLAIN).unwrap();
    match begins {
        Begins::Enabled => {
            let at = record(2).at;
            let r = enable_encryption_record("ops", "file", "keys/kek", record(2).id, at).unwrap();
            clear.append(t, r, PLAIN).unwrap();
        }
        // Nothing is sealed with them yet.
        Begins::Keys => drop(s.sealing.tenant(t).unwrap().prepare().unwrap()),
    }
    let id = record(3).id;
    let denied = header_only_denial(RecordKind::Decision, None, Vec::new(), id, t0());
    clear.append(t, denied, PLAIN).unwrap();
    clear
}

/// Before any entry of a chain is sealed, a clear one of another writer after the record that
/// encryption was turned on, or after those of the first keys, is a break where the chain is
/// walked, and latches the signer: from the start of the chain, and from a checkpoint before it.
pub fn a_clear_entry_after_encryption_began_is_found<L>(
    s: &Sealed<L>,
    t: &TenantId,
    begins: Begins,
    from_checkpoint: bool,
    open: impl Fn() -> L,
    signed: impl Fn() -> L,
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let what = format!("{t} {begins:?} {from_checkpoint}");
    let clear = began(s, t, begins, open());
    s.verifies(t);
    if from_checkpoint {
        s.checkpoint(t).unwrap();
    }
    let held = s.checkpoints(t);
    let planted = clear.append(t, record(10), PLAIN).unwrap().seq;
    assert_eq!(s.sealed_entries(t), 0, "{what}");
    let report = if t.is_default() {
        s.log.verify_chain().unwrap()
    } else {
        s.log.chain_verify(t).unwrap()
    };
    assert_eq!(report.first_bad_seq, Some(planted), "{what}: {report:?}");
    for s in [s, &reopened(signed(), &s.sealing)] {
        let e = s.checkpoint(t).unwrap_err();
        assert!(
            matches!(e, AuditError::SignerLatched { seq } if seq == planted),
            "{what}: {e}"
        );
        assert_eq!(s.checkpoints(t), held, "{what}");
    }
}

/// The chains and starts of [`a_clear_entry_after_encryption_began_is_found`].
pub fn beginnings() -> [(TenantId, Begins, bool); 6] {
    let [dt, acme] = encrypted();
    [
        (dt.clone(), Begins::Enabled, false),
        (dt.clone(), Begins::Enabled, true),
        (dt.clone(), Begins::Keys, false),
        (dt, Begins::Keys, true),
        (acme.clone(), Begins::Keys, false),
        (acme, Begins::Keys, true),
    ]
}

/// The same keys over another handle of the same store.
pub fn reopened<L: TakesSealing>(log: L, sealing: &Arc<TestRecordSealing>) -> Sealed<L> {
    log.take(sealing.clone());
    Sealed {
        log: Arc::new(log),
        sealing: sealing.clone(),
    }
}

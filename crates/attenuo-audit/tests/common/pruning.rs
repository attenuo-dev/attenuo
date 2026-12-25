//! The prune of a chain whose records are sealed (ADR-0040 section 2), checked the same way on
//! every store. The other writer of these checks is a second handle on the same store.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use attenuo_audit::record_seal::testing::unavailable;
use attenuo_audit::record_seal::{rewrap_record, ChainKeyRecords};
use attenuo_audit::sealed_log::{
    clear_after_sealed, key_record, KEY_RECORD_TOOLS, KEY_STATE_TOOLS, REWRAP_TOOL,
};
use attenuo_audit::{
    AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditRetention, PruneLimits, PruneOutcome,
    PRUNE_TOOL,
};
use attenuo_core::{EncryptionInfo, RecordKind, TenantId, ToolCall};
use serde_json::Value;

use super::opening::{began, other_keys, reopened, Begins, Foreign, TakesSealing};
use super::record;
use super::sealed::{acme, encrypted, globex, revocation, Sealed, PLAIN};

/// Two rows of a key's records come first in each encrypted chain.
const KEYS: u64 = 2;

/// The archive's digest every prune here names.
fn archive() -> Option<String> {
    Some("ab".repeat(32))
}

impl<L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static> Sealed<L> {
    pub fn pruned_by<R>(&self, t: &TenantId, f: impl FnOnce(&dyn AuditRetention) -> R) -> R {
        if t.is_default() {
            f(&*self.log)
        } else {
            f(&*self.log.chain_retention(t).unwrap())
        }
    }

    /// Prune `t`'s chain through `through`, with no least age.
    pub fn prune(&self, t: &TenantId, through: u64) -> Result<PruneOutcome, AuditError> {
        self.prune_as(t, through, PRUNE_TOOL)
    }

    /// As [`Self::prune`], with a record that names `tool`.
    fn prune_as(&self, t: &TenantId, through: u64, tool: &str) -> Result<PruneOutcome, AuditError> {
        let by = |arguments: &Value| {
            let call = ToolCall::new("attenuo", tool, arguments.clone());
            let mut r = revocation(9);
            r.kind = RecordKind::Admin;
            r.tool = call.tool.clone();
            r.arguments_digest = call.arguments_digest();
            r
        };
        let limits = PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now: time::OffsetDateTime::now_utc(),
        };
        self.pruned_by(t, |log| {
            log.prune_through_expecting(through, archive(), &Default::default(), &limits, &by)
        })
    }

    /// Delete what the last prune of `t`'s chain took.
    pub fn finish(&self, t: &TenantId) {
        while !self.pruned_by(t, |log| log.prune_step(3).unwrap()).done {}
    }

    /// The keys the retained part of `t`'s chain vouches for, one for each record.
    fn known_keys(&self, t: &TenantId) -> Vec<EncryptionInfo> {
        let of = |tool: &&str| self.log.key_records(t, tool).unwrap();
        let records = KEY_RECORD_TOOLS.iter().flat_map(of);
        records.filter_map(|r| r.encryption).collect()
    }
}

fn seqs(entries: &[AuditEntry]) -> Vec<u64> {
    entries.iter().map(|e| e.seq).collect()
}

/// A sealed chain is pruned, more than once. The records of its keys go to its end first, the
/// same but for their ids and times, so the chain vouches for them still; the prune's record
/// is sealed; what is under the head was opened, each entry once; and the next handle goes on.
/// Asked again, the prune answers what it did and writes nothing.
pub fn a_sealed_chain_is_pruned<L>(s: &Sealed<L>, again: impl Fn() -> L)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    for t in encrypted() {
        s.append_all(&t, 0..5);
        let keys = s.known_keys(&t);
        assert_eq!(keys.len(), KEY_RECORD_TOOLS.len(), "{t}");
        let first = s.checkpoint(&t).unwrap().seq;
        assert_eq!(first, KEYS + 5, "{t}");
        s.append_all(&t, 5..8);

        // Three sealed entries, the two key records and the prune's.
        let made = s.prune(&t, first).unwrap();
        assert!(!made.already, "{t}");
        let prune = first + 3 + KEYS + 1;
        assert_eq!(made.anchor.anchor.prune_seq, prune, "{t}");
        let before = made.checkpoint_before.as_ref().unwrap().seq;
        assert_eq!(before, prune - 1, "{t}");
        let after = made.checkpoint_after.as_ref().map(|cp| cp.seq);
        assert_eq!(after, Some(prune), "{t}");
        s.finish(&t);
        let kept = s.entries(&t);
        assert_eq!(seqs(&kept), (first + 1..=prune).collect::<Vec<_>>(), "{t}");
        let clear: Vec<u64> = kept
            .iter()
            .filter(|e| !e.is_sealed())
            .map(|e| e.seq)
            .collect();
        assert_eq!(clear, [first + 4, first + 5], "{t}: the key records only");
        let last = kept.last().unwrap();
        let ring = s.sealing.sealer(&t).keys();
        let opened = ring
            .dek
            .open_record(&ring.index, last.envelope().unwrap())
            .unwrap();
        assert_eq!(opened.tool, PRUNE_TOOL, "{t}");
        assert_eq!(
            opened.arguments_digest,
            made.anchor.anchor.prune_arguments_digest(),
            "{t}"
        );
        assert_eq!(s.known_keys(&t), keys, "{t}: the same keys, once each");
        assert_eq!(s.sealing.sealer(&t).opened(), 9, "{t}: each once");
        s.verifies(&t);

        // Again, with another handle, which opened nothing yet: the copies go this time.
        let next = reopened(again(), &s.sealing);
        next.append_all(&t, 8..10);
        let second = next.checkpoint(&t).unwrap().seq;
        next.prune(&t, second).unwrap();
        next.finish(&t);
        assert_eq!(next.known_keys(&t), keys, "{t}");
        assert_eq!(next.entries(&t).first().unwrap().seq, second + 1, "{t}");
        next.append_all(&t, 10..12);
        next.checkpoint(&t).unwrap();
        next.verifies(&t);

        let held = next.entries(&t);
        let repeat = next.prune(&t, second).unwrap();
        assert!(repeat.already, "{t}");
        assert_eq!(next.entries(&t), held, "{t}");
    }
    // A chain with no keys is pruned as ever.
    s.append_all(&globex(), 0..3);
    let through = s.checkpoint(&globex()).unwrap().seq;
    s.append_all(&globex(), 3..4);
    s.prune(&globex(), through).unwrap();
    s.finish(&globex());
    let kept = s.entries(&globex());
    assert_eq!(seqs(&kept), [4, 5], "nothing but the prune's record");
    assert!(kept.iter().all(|e| !e.is_sealed()));
}

/// A key with a record past the boundary gets no other one.
pub fn a_prune_below_the_keys_copies_nothing<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    // The chains of `s` held four clear entries, the last one signed, before their keys.
    for t in encrypted() {
        s.append_all(&t, 4..6);
        s.prune(&t, 4).unwrap();
        s.finish(&t);
        let kept = s.entries(&t);
        assert_eq!(seqs(&kept), [5, 6, 7, 8, 9], "{t}");
        assert_eq!(kept.iter().filter(|e| !e.is_sealed()).count(), 2, "{t}");
        s.verifies(&t);
    }
}

/// The records of an outage name a key, and vouch for none: one that names a key with no record
/// of its own does not make it known, they are read apart, and a prune writes none of them
/// again.
pub fn the_records_of_an_outage_vouch_for_no_key<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        s.append_all(&t, 0..2);
        let keys = s.known_keys(&t);
        assert!(s.log.key_states(&t).unwrap().is_empty(), "{t}");
        let mut unknown = keys[0].clone();
        unknown.key_id = "dek-of-no-record".into();
        unknown.commitment = "cd".repeat(32);
        let mut written = Vec::new();
        for (i, tool) in KEY_STATE_TOOLS.into_iter().enumerate() {
            for (j, named) in [&keys[0], &unknown].into_iter().enumerate() {
                let r = record(20 + 2 * i + j);
                let by = "urn:attenuo:admin:key-ring";
                let r = key_record(tool, named.clone(), by, r.id, r.at);
                written.push(s.log.append_key_state(&t, r).unwrap().record);
            }
        }
        assert_eq!(s.log.key_states(&t).unwrap(), written, "{t}: in order");
        assert_eq!(s.known_keys(&t), keys, "{t}");
        s.verifies(&t);
        let through = s.checkpoint(&t).unwrap().seq;
        s.prune(&t, through).unwrap();
        s.finish(&t);
        assert_eq!(s.known_keys(&t), keys, "{t}");
        assert!(s.log.key_states(&t).unwrap().is_empty(), "{t}");
        let kept = s.entries(&t);
        let clear = kept.iter().filter(|e| !e.is_sealed());
        assert_eq!(clear.count(), KEY_RECORD_TOOLS.len(), "{t}");
        s.verifies(&t);
    }
}

/// The record that the keys were wrapped again names the newest data key with a newer version of
/// the KEK. It is written while no key can be had, read apart from the keys' own records, and
/// changes nothing of what they say; the chain is signed over it; a prune does not write it again.
pub fn the_record_of_a_rewrap_vouches_for_no_key<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    let by = "urn:attenuo:admin:ops";
    // Refused for what it is, and not since no key can be had.
    let not_taken = |r: Result<AuditEntry, AuditError>| {
        assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
    };
    for t in encrypted() {
        s.append_all(&t, 0..2);
        let keys = s.known_keys(&t);
        assert!(s.log.rewraps(&t).unwrap().is_empty(), "{t}");
        let sealer = s.sealing.sealer(&t);
        sealer.go_down(Some(attenuo_audit::SealingFault::Unavailable));
        let mut written = Vec::new();
        for n in 1..=2 {
            let mut named = keys[0].clone();
            named.kek_version += n;
            let r = record(20 + n as usize);
            let version = named.kek_version;
            let r = key_record(REWRAP_TOOL, named, by, r.id, r.at);
            let made = rewrap_record(&*s.log, &t, version, by, r.id, r.at).unwrap();
            assert_eq!(made, r, "{t}");
            // It is of no other kind, and with any other member it is none.
            not_taken(s.log.append_key_record(&t, r.clone()));
            not_taken(s.log.append_key_state(&t, r.clone()));
            let mut more = r.clone();
            more.session_id = Some("s".into());
            not_taken(s.log.append_rewrap(&t, more));
            // Nor is one written that the signer would not sign over.
            let others: [fn(&mut EncryptionInfo); 4] = [
                |i| i.kek_ref = "keys/moved".into(),
                |i| i.kek_backend = "vault".into(),
                |i| i.commitment = "cd".repeat(32),
                |i| i.key_id = "no-record".into(),
            ];
            for edit in others {
                let mut other = r.encryption.clone().unwrap();
                edit(&mut other);
                let other = key_record(REWRAP_TOOL, other, by, r.id, r.at);
                assert!(clear_after_sealed(&other), "the form is right");
                not_taken(s.log.append_rewrap(&t, other));
            }
            let e = s.log.append_rewrap(&t, r).unwrap();
            assert!(!e.is_sealed() && !e.is_header_only(), "{t}");
            written.push(e.record);
        }
        let of_an_outage = key_record(
            KEY_STATE_TOOLS[0],
            keys[0].clone(),
            by,
            record(30).id,
            record(30).at,
        );
        not_taken(s.log.append_rewrap(&t, of_an_outage));
        sealer.go_down(None);
        s.append_all(&t, 2..3);
        assert_eq!(s.log.rewraps(&t).unwrap(), written, "{t}: in order");
        assert!(s.log.key_states(&t).unwrap().is_empty(), "{t}");
        assert_eq!(s.known_keys(&t), keys, "{t}");
        s.verifies(&t);
        let through = s.checkpoint(&t).unwrap().seq;
        assert_eq!(through, s.entries(&t).last().unwrap().seq, "{t}: signed");
        s.prune(&t, through).unwrap();
        s.finish(&t);
        assert_eq!(s.known_keys(&t), keys, "{t}");
        assert!(s.log.rewraps(&t).unwrap().is_empty(), "{t}");
        s.verifies(&t);
    }
}

/// A prune that a guard refuses, or whose keys cannot be had, writes nothing.
pub fn a_prune_not_made_writes_nothing<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        s.append_all(&t, 0..4);
        let through = s.checkpoint(&t).unwrap().seq;
        s.append_all(&t, 4..6);
        let sealer = s.sealing.sealer(&t);
        let not_made_as = |tool: &str, through: u64, what: &str| {
            let (held, signed) = (s.entries(&t), s.checkpoints(&t));
            let e = s.prune_as(&t, through, tool).unwrap_err();
            assert_eq!(s.entries(&t), held, "{t} {what}");
            assert_eq!(s.checkpoints(&t), signed, "{t} {what}");
            e
        };
        let not_made = |through: u64, what: &str| not_made_as(PRUNE_TOOL, through, what);
        let e = not_made(through - 1, "a guard");
        assert!(matches!(e, AuditError::PruneRefused { .. }), "{t}: {e}");
        sealer.fail_prepare(unavailable());
        let e = not_made(through, "no keys to seal with");
        assert!(matches!(e, AuditError::Sealing { .. }), "{t}: {e}");
        // One that no prune before it opened.
        s.append_all(&t, 6..7);
        for _ in 0..1000 {
            sealer.fail_open(unavailable());
        }
        let e = not_made(through, "no keys to open with");
        assert!(matches!(e, AuditError::Sealing { .. }), "{t}: {e}");
        sealer.open_faults_end();
        // The first try leaves the copies of the key records, for the next one to find.
        s.prune_as(&t, through, "admin.other").unwrap_err();
        let e = not_made_as("admin.other", through, "another record");
        assert!(matches!(e, AuditError::Storage(_)), "{t}: {e}");
        s.prune(&t, through).unwrap();
        s.verifies(&t);
    }
}

/// A row that hashes and links but that this server cannot have written latches the signer of
/// a prune too: nothing is signed over it, and nothing is deleted.
pub fn a_prune_over_a_foreign_entry_latches<L>(
    s: &Sealed<L>,
    t: &TenantId,
    foreign: Foreign,
    open: impl Fn() -> L,
) where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    s.append_all(t, 0..2);
    let through = s.checkpoint(t).unwrap().seq;
    match foreign {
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
    let signed = s.checkpoints(t);
    let e = s.prune(t, through).unwrap_err();
    assert!(
        matches!(e, AuditError::SignerLatched { seq } if seq == through + 1),
        "{t} {foreign:?}: {e}"
    );
    assert_eq!(s.checkpoints(t), signed, "{t} {foreign:?}");
    assert_eq!(s.entries(t).first().unwrap().seq, 1, "{t} {foreign:?}");
    // The latch is the store's: no other chain is signed either.
    for t in encrypted().iter().filter(|other| *other != t) {
        s.append(t, record(0), PLAIN).unwrap();
        let e = s.checkpoint(t).unwrap_err();
        assert!(
            matches!(e, AuditError::SignerLatched { .. }),
            "{t} {foreign:?}: {e}"
        );
    }
}

/// So does a clear entry after encryption was turned on, with no sealed entry before it.
pub fn a_prune_after_encryption_began_latches<L>(
    s: &Sealed<L>,
    t: &TenantId,
    begins: Begins,
    open: impl Fn() -> L,
) where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let clear = began(s, t, begins, open());
    let through = s.checkpoint(t).unwrap().seq;
    let planted = clear.append(t, record(10), PLAIN).unwrap().seq;
    let signed = s.checkpoints(t);
    let e = s.prune(t, through).unwrap_err();
    assert!(
        matches!(e, AuditError::SignerLatched { seq } if seq == planted),
        "{t} {begins:?}: {e}"
    );
    assert_eq!(s.checkpoints(t), signed, "{t} {begins:?}");
    assert_eq!(s.entries(t).first().unwrap().seq, 1, "{t} {begins:?}");
}

/// What comes between the last look of a prune with no lock held and its lock is opened too: a
/// foreign entry there latches the signer, and one of this server's is signed over.
pub fn a_prune_opens_what_came_since<L>(s: &Sealed<L>, t: &TenantId, foreign: Option<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    // A first prune copies the records of the keys, so the second has nothing to write before
    // its lock.
    s.append_all(t, 0..2);
    let first = s.checkpoint(t).unwrap().seq;
    s.append_all(t, 2..3);
    let through = s.checkpoint(t).unwrap().seq;
    s.prune(t, first).unwrap();
    s.finish(t);
    let head = s.append(t, record(3), PLAIN).unwrap().seq;
    let latches = foreign.is_some();
    let other = match foreign {
        Some(log) => other_keys(log, false),
        None => Sealed {
            log: s.log.clone(),
            sealing: s.sealing.clone(),
        },
    };
    let tenant = t.clone();
    s.sealing.sealer(t).after_open(move || {
        other.append(&tenant, record(10), PLAIN).unwrap();
    });
    let signed = s.checkpoints(t);
    match (s.prune(t, through), latches) {
        (Err(AuditError::SignerLatched { seq }), true) => {
            assert_eq!(seq, head + 1, "{t}");
            assert_eq!(s.checkpoints(t), signed, "{t}");
            assert_eq!(s.entries(t).first().unwrap().seq, first + 1, "{t}");
        }
        (Ok(made), false) => {
            assert_eq!(made.anchor.anchor.prune_seq, head + 2, "{t}");
            s.verifies(t);
        }
        (made, _) => panic!("{t}: {made:?}"),
    }
}

/// Prunes and appends at the same time: neither waits for the other for ever, and the chain
/// holds.
pub fn a_sealed_chain_is_pruned_under_load<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + Send + Sync + 'static,
{
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for t in encrypted() {
            let done = &done;
            scope.spawn(move || {
                for i in 0.. {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    s.append(&t, record(i), PLAIN).unwrap();
                }
            });
        }
        let pruned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for t in encrypted() {
                for i in 0..5 {
                    // So that there is something to prune, however slow the other threads are.
                    s.append(&t, record(1_000_000 + i), PLAIN).unwrap();
                    let through = s.checkpoint(&t).unwrap().seq;
                    s.prune(&t, through).unwrap();
                    s.finish(&t);
                    // The guards alone, many times: they look for the rows this handle wrote
                    // while it writes more.
                    for _ in 0..50 {
                        assert!(s.prune(&t, through).unwrap().already, "{t}");
                    }
                }
            }
        }));
        done.store(true, Ordering::SeqCst);
        if let Err(e) = pruned {
            std::panic::resume_unwind(e);
        }
    });
    for t in encrypted() {
        s.verifies(&t);
        assert_eq!(s.known_keys(&t).len(), KEY_RECORD_TOOLS.len(), "{t}");
    }
}

/// A handle that opened less than another one pruned since goes on from the newest checkpoint:
/// it signs, and it prunes.
pub fn a_signer_goes_on_after_the_prune_of_another_handle<L>(s: &Sealed<L>, open: impl Fn() -> L)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let other = reopened(open(), &s.sealing);
    for t in encrypted() {
        s.append_all(&t, 0..3);
        let opened = s.checkpoint(&t).unwrap().seq;
        other.append_all(&t, 3..6);
        let through = other.checkpoint(&t).unwrap().seq;
        assert!(through > opened);
        other.prune(&t, through).unwrap();
        other.finish(&t);
        let head = s.append(&t, record(6), PLAIN).unwrap().seq;
        let signed = s.checkpoint(&t).unwrap().seq;
        assert_eq!(signed, head, "{t}");
        s.append_all(&t, 7..8);
        s.prune(&t, signed).unwrap();
        s.finish(&t);
        s.verifies(&t);
    }
}

/// A prune that a guard refuses, or that was made already, asks for no key and writes nothing,
/// also in a handle that has no keys yet.
pub fn a_prune_the_guards_answer_asks_for_no_key<L>(s: &Sealed<L>, open: impl Fn() -> L)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    for t in encrypted() {
        let clear = Sealed {
            log: Arc::new(open()),
            sealing: s.sealing.clone(),
        };
        clear.append_all(&t, 0..4);
        let head = clear.checkpoint(&t).unwrap().seq;
        let sealer = s.sealing.sealer(&t);
        let e = s.prune(&t, head + 1).unwrap_err();
        assert!(matches!(e, AuditError::PruneRefused { .. }), "{t}: {e}");
        assert_eq!((sealer.prepared(), s.entries(&t).len()), (0, 4), "{t}");

        s.prune(&t, head).unwrap();
        s.finish(&t);
        let (prepared, held) = (sealer.prepared(), s.entries(&t));
        sealer.fail_prepare(unavailable());
        assert!(s.prune(&t, head).unwrap().already, "{t}");
        assert_eq!((sealer.prepared(), s.entries(&t)), (prepared, held), "{t}");
    }
}

/// What a prune answers on a tenant's chain that has no key of its own any more: for a sealed and
/// a clear chain, a repeat of a prune made before, one below it, and a new one.
pub fn prunes_on_a_chain_with_no_signer<L>(
    s: &Sealed<L>,
) -> Vec<[Result<PruneOutcome, AuditError>; 3]>
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    let tenants = [acme(), globex()];
    let made = tenants.each_ref().map(|t| {
        s.append_all(t, 0..6);
        let through = s.checkpoint(t).unwrap().seq;
        s.append_all(t, 6..8);
        let next = s.checkpoint(t).unwrap().seq;
        s.prune(t, through).unwrap();
        s.finish(t);
        [through, through - 1, next]
    });
    s.log.chains_require_own_keys();
    let tried = tenants.iter().zip(made);
    tried.map(|(t, at)| at.map(|seq| s.prune(t, seq))).collect()
}

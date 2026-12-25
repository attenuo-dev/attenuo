//! The writing of sealed records, checked the same way on every store: the default chain and
//! the tenant `acme`'s are encrypted, the tenant `globex`'s is not.

use std::sync::mpsc::channel;
use std::sync::{Arc, Barrier};
use std::time::Duration as StdDuration;

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealing};
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::sealed_log::{
    header_only_denial, header_only_revocation, key_record, DEK_CREATED_TOOL,
    INDEX_KEY_CREATED_TOOL, KEY_STATE_TOOLS, KEY_UNAVAILABLE_REASON,
};
use attenuo_audit::{
    AuditChainsIn, AuditEntry, AuditError, AuditLog, ChainOptions, ChainRef, KeyRowsIn,
    SealingFault, TenantScoped, SHARE_FULL,
};
use attenuo_core::{Decision, DecisionRecord, RecordKind, TenantId};
use time::Duration;

use super::{dt, record, t0};

pub fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

pub fn globex() -> TenantId {
    TenantId::parse("globex").unwrap()
}

/// The tenants whose records are sealed.
pub fn encrypted() -> [TenantId; 2] {
    [dt(), acme()]
}

/// A store under test, with the keys its records are sealed with.
pub struct Sealed<L> {
    pub log: Arc<L>,
    pub sealing: Arc<TestRecordSealing>,
}

pub const PLAIN: ChainOptions = ChainOptions {
    synced: false,
    slack: false,
};
pub const SLACK: ChainOptions = ChainOptions {
    synced: true,
    slack: true,
};

/// Keys for the encrypted tenants over `log`, their rows in `rows`.
pub fn sealing_of<L: ChainKeyRecords + 'static>(
    log: &Arc<L>,
    rows: &dyn KeyRowsIn,
) -> Arc<TestRecordSealing> {
    sealing_for(&encrypted(), log, rows)
}

/// [`sealing_of`] for `tenants`.
pub fn sealing_for<L: ChainKeyRecords + 'static>(
    tenants: &[TenantId],
    log: &Arc<L>,
    rows: &dyn KeyRowsIn,
) -> Arc<TestRecordSealing> {
    let log: Arc<dyn ChainKeyRecords> = log.clone();
    TestRecordSealing::new(tenants, rows, Arc::downgrade(&log))
}

/// A lease revocation by an operator, which may use the slack.
pub fn revocation(i: usize) -> DecisionRecord {
    let mut r = record(i);
    r.kind = RecordKind::LeaseRevoke;
    r.decision = Decision::Allow;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin:ops".into();
    r.server = "attenuo".into();
    r.tool = "admin.lease.revoke".into();
    r
}

impl<L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static> Sealed<L> {
    pub fn append(
        &self,
        tenant: &TenantId,
        r: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        if !tenant.is_default() {
            return self.log.chain_append(tenant, r, opts);
        }
        match opts {
            ChainOptions { slack: true, .. } => self.log.append_with_slack(r),
            ChainOptions { synced: true, .. } => self.log.append_synced(r),
            _ => self.log.append(r),
        }
    }

    pub fn entries(&self, tenant: &TenantId) -> Vec<AuditEntry> {
        if tenant.is_default() {
            self.log.range(1, 10_000).unwrap()
        } else {
            self.log.chain_range(tenant, 1, 10_000).unwrap()
        }
    }

    pub fn verifies(&self, tenant: &TenantId) {
        let report = if tenant.is_default() {
            self.log.verify_chain().unwrap()
        } else {
            self.log.chain_verify(tenant).unwrap()
        };
        assert!(report.ok, "{tenant}: {report:?}");
    }

    /// The records of `tenant`'s chain past the first `clear` entries: every one is sealed,
    /// under the tenant's keys.
    pub fn opened(&self, tenant: &TenantId, clear: usize) -> Vec<DecisionRecord> {
        let keys = self.sealing.sealer(tenant).keys();
        self.entries(tenant)
            .iter()
            .skip(clear)
            .map(|e| {
                let envelope = e.envelope().expect("a sealed entry");
                keys.dek.open_record(&keys.index, envelope).unwrap()
            })
            .collect()
    }
}

/// `r` as `tenant`'s chain holds it.
pub fn stamped(tenant: &TenantId, mut r: DecisionRecord) -> DecisionRecord {
    r.tenant = (!tenant.is_default()).then(|| tenant.to_string());
    r
}

fn tools(entries: &[AuditEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.record.tool.as_str()).collect()
}

/// Every record of an encrypted tenant is stored sealed, however it is appended, after the
/// records of its keys, which are written once; what comes back is the entry as it is stored.
/// A record that holds its header only is stored in the clear, and a tenant with no sealer is
/// written clear.
pub fn records_are_sealed_after_their_keys<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        let records = [record(0), record(1), revocation(2), record(3)];
        let synced = ChainOptions {
            synced: true,
            slack: false,
        };
        for (r, opts) in records.iter().zip([PLAIN, synced, SLACK, PLAIN]) {
            let e = s.append(&t, r.clone(), opts).unwrap();
            assert!(e.is_sealed(), "{t}");
            assert_eq!(e.record.id, r.id);
            assert_ne!(e.record.tool, r.tool, "{t}: a tag stands for the tool");
            assert_eq!(s.entries(&t).last(), Some(&e));
        }
        let all = s.entries(&t);
        assert_eq!(all.len(), 6, "{t}");
        assert_eq!(
            tools(&all[..2]),
            [INDEX_KEY_CREATED_TOOL, DEK_CREATED_TOOL],
            "{t}"
        );
        // The record of a key is clear, and is whole.
        assert!(all[..2]
            .iter()
            .all(|e| !e.is_sealed() && !e.is_header_only()));
        assert_eq!(s.opened(&t, 2), records.map(|r| stamped(&t, r)), "{t}");
        for e in &all[2..] {
            let text = e.stored_json();
            assert!(
                ["mudit", "create_issue", "acme/x", "admin.lease"]
                    .iter()
                    .all(|content| !text.contains(content)),
                "{t}: {text}"
            );
        }
        let kind = RecordKind::Decision;
        let denial = header_only_denial(kind, None, Vec::new(), record(4).id, t0());
        let e = s.append(&t, denial.clone(), PLAIN).unwrap();
        assert_eq!((e.is_sealed(), &e.record), (false, &stamped(&t, denial)));
        s.append(&t, record(5), PLAIN).unwrap();
        s.verifies(&t);
    }
    let e = s.append(&globex(), record(0), PLAIN).unwrap();
    assert!(!e.is_sealed());
    assert_eq!(e.record, stamped(&globex(), record(0)).with_id(&e));
    assert_eq!(s.entries(&globex()).len(), 1, "no key records");
}

trait WithId {
    fn with_id(self, e: &AuditEntry) -> Self;
}

impl WithId for DecisionRecord {
    fn with_id(mut self, e: &AuditEntry) -> Self {
        self.id = e.record.id;
        self
    }
}

/// A record that needs its content and cannot be sealed is not written, and its caller is told
/// that it was not: the keys cannot be had, the outcome of the keys' own record is open, or the
/// keys are dropped each time they are got ready. Keys dropped once are got ready again. Other
/// tenants go on.
pub fn a_record_that_cannot_be_sealed_is_not_written<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let is_unavailable = |r: Result<AuditEntry, AuditError>| {
        assert!(
            matches!(
                r,
                Err(AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    ..
                })
            ),
            "{r:?}"
        );
    };
    for (t, other) in [(dt(), acme()), (acme(), dt())] {
        let sealer = s.sealing.sealer(&t);
        s.append(&t, record(0), PLAIN).unwrap();
        let before = s.entries(&t);
        for opts in [PLAIN, SLACK] {
            sealer.fail_prepare(unavailable());
            is_unavailable(s.append(&t, record(6), opts));
            sealer.fail_prepare(AuditError::OutcomeUnknown { found: false });
            let e = s.append(&t, revocation(1), opts).unwrap_err();
            assert!(matches!(e, AuditError::Storage(_)), "{e:?}");
            assert!(!e.may_be_in_log());
            sealer.fail_seal(unavailable());
            sealer.fail_seal(unavailable());
            is_unavailable(s.append(&t, record(6), opts));
        }
        assert_eq!(s.entries(&t), before, "{t}");
        s.append(&other, record(2), PLAIN).unwrap();
        let prepared = sealer.prepared();
        sealer.fail_seal(unavailable());
        s.append(&t, record(3), PLAIN).unwrap();
        assert_eq!(sealer.prepared(), prepared + 2, "{t}: got ready once more");
        assert_eq!(s.entries(&t).len(), before.len() + 1);
        s.verifies(&t);
    }
}

/// The error of keys the key service refuses, for the reason `kind`.
pub fn refused(kind: SealingFault) -> AuditError {
    AuditError::Sealing {
        kind,
        detail: "a test".into(),
    }
}

/// While the keys cannot be used a denial and an operator's lease revocation are written with
/// their header only, whether the keys cannot be got ready or are dropped each time. The entry
/// given back is what is stored, the chain verifies, and the records after it are sealed again.
/// A key that may not be used for what it is, and the denial of an approval, which its header
/// would not show, leave nothing.
pub fn denials_and_revocations_are_recorded_without_keys<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let faults = [SealingFault::Unavailable, SealingFault::Withdrawn];
    for t in encrypted() {
        let sealer = s.sealing.sealer(&t);
        s.append(&t, record(0), PLAIN).unwrap();
        let mut n = 1;
        for kind in faults {
            for dropped in [false, true] {
                let fail = || match dropped {
                    false => sealer.fail_prepare(refused(kind)),
                    true => {
                        sealer.fail_seal(unavailable());
                        sealer.fail_seal(refused(kind));
                    }
                };
                let what = format!("{t}, {kind:?}, dropped: {dropped}");
                n += 2;
                let mut denied = record(n);
                assert_eq!(denied.decision, Decision::Deny);
                denied.chain_id = Some("run-1".into());
                denied.session_id = Some("sess-1".into());
                fail();
                let e = s.append(&t, denied.clone(), PLAIN).unwrap();
                let (leases, run) = (denied.leases, denied.chain_id);
                let want =
                    header_only_denial(RecordKind::Decision, run, leases, denied.id, denied.at);
                assert_eq!(e.record, stamped(&t, want), "{what}");
                assert_eq!(e.record.reason, KEY_UNAVAILABLE_REASON, "{what}");
                assert!(e.is_header_only() && !e.is_sealed(), "{what}");
                assert_eq!(s.entries(&t).last(), Some(&e), "{what}");

                let revoked = revocation(n + 1);
                fail();
                let e = s.append(&t, revoked.clone(), SLACK).unwrap();
                let by = &revoked.originating_subject;
                assert!(!revoked.leases.is_empty());
                let want = header_only_revocation(by, revoked.leases.clone(), revoked.id, t0());
                let want = DecisionRecord {
                    at: revoked.at,
                    ..want
                };
                assert_eq!(e.record, stamped(&t, want), "{what}");
                assert!(e.is_header_only(), "{what}");

                let before = s.entries(&t).len();
                for kind in [RecordKind::ApprovalRequest, RecordKind::ApprovalGrant] {
                    let mut r = record(n + 2);
                    r.kind = kind;
                    r.decision = Decision::Deny;
                    fail();
                    s.append(&t, r, PLAIN).unwrap_err();
                }
                assert_eq!(s.entries(&t).len(), before, "{what}");
                let e = s.append(&t, record(n + 1000), PLAIN).unwrap();
                assert!(e.is_sealed() && !e.is_header_only(), "{what}");
            }
        }
        let before = s.entries(&t);
        for r in [record(91), revocation(92)] {
            sealer.fail_prepare(refused(SealingFault::Refused));
            s.append(&t, r.clone(), PLAIN).unwrap_err();
            sealer.fail_seal(refused(SealingFault::Refused));
            s.append(&t, r, PLAIN).unwrap_err();
        }
        assert_eq!(s.entries(&t), before, "{t}");
        s.verifies(&t);
    }
}

/// Appends of many threads to all three chains, with records the store refuses among them (one
/// record id twice): each chain links, holds every record that was answered, and of the
/// encrypted ones no record in the clear but the keys'.
pub fn chains_link_under_load<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    const THREADS: usize = 8;
    const EACH: usize = 12;
    let tenants = [dt(), acme(), globex()];
    let start = Barrier::new(THREADS);
    let twice = record(7777);
    let written: usize = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|n| {
                let (start, tenants, twice) = (&start, &tenants, &twice);
                scope.spawn(move || {
                    start.wait();
                    let mut written = 0;
                    for i in 0..EACH {
                        let t = &tenants[(n + i) % 3];
                        s.append(t, record(1000 * n + i), PLAIN).unwrap();
                        written += 1;
                        written += usize::from(s.append(t, twice.clone(), PLAIN).is_ok());
                    }
                    written
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert_eq!(
        written,
        THREADS * EACH + 3,
        "the doubled record is once in each chain"
    );
    let mut found = 0;
    for t in &tenants {
        s.verifies(t);
        let keys = if *t == globex() { 0 } else { 2 };
        if keys > 0 {
            assert_eq!(s.opened(t, keys).len() + keys, s.entries(t).len());
        }
        found += s.entries(t).len() - keys;
    }
    assert_eq!(found, written);
}

/// The key records of a chain are found, and only they: in its own chain, of the tool asked
/// for, in their order.
pub fn the_key_records_of_a_chain_are_read_back<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        assert!(s.log.key_records(&t, DEK_CREATED_TOOL).unwrap().is_empty());
        for i in 0..3 {
            s.append(&t, record(i), PLAIN).unwrap();
        }
        let sealer = s.sealing.sealer(&t);
        let again = sealer.key_records(t0() + Duration::hours(1));
        for r in &again {
            let e = s.log.append_key_record(&t, r.clone()).unwrap();
            assert_eq!(e.record, stamped(&t, r.clone()));
        }
        for (tool, id, second) in [
            (DEK_CREATED_TOOL, sealer.keys().dek.id(), &again[1]),
            (INDEX_KEY_CREATED_TOOL, sealer.keys().index.id(), &again[0]),
        ] {
            let found = s.log.key_records(&t, tool).unwrap();
            assert_eq!(found.len(), 2, "{t} {tool}");
            assert!(found
                .iter()
                .all(|r| r.tool == tool && r.encryption.as_ref().unwrap().key_id == id));
            assert_eq!(found[1], stamped(&t, second.clone()));
        }
        // What is no key record is not taken as one, and nothing else is looked up.
        let mut edited = again[0].clone();
        edited.reason = "a text".into();
        for r in [record(9), edited] {
            assert!(matches!(
                s.log.append_key_record(&t, r),
                Err(AuditError::Storage(_))
            ));
        }
        assert!(s.log.key_records(&t, "encryption.rewrap").is_err());
        s.verifies(&t);
    }
    assert!(s
        .log
        .key_records(&globex(), DEK_CREATED_TOOL)
        .unwrap()
        .is_empty());
}

/// The records about an outage are written while no key can be had, as they were given, and the
/// chain verifies and goes on. They vouch for no key: the key records of the chain are the same
/// after them, also when one names a commitment of its own, and none is taken for the other.
pub fn an_outage_is_recorded_in_the_clear<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        let sealer = s.sealing.sealer(&t);
        s.append(&t, record(0), PLAIN).unwrap();
        let read = |tool| s.log.key_records(&t, tool).unwrap();
        let known = [read(DEK_CREATED_TOOL), read(INDEX_KEY_CREATED_TOOL)];
        let newest = known[0].last().unwrap().encryption.clone().unwrap();
        let by = "urn:attenuo:admin:key-ring";
        sealer.go_down(Some(SealingFault::Unavailable));
        for (i, tool) in KEY_STATE_TOOLS.into_iter().enumerate() {
            let r = key_record(tool, newest.clone(), by, record(10 + i).id, t0());
            // No record of a key taken into use, and the record of one is none of these.
            let e = s.log.append_key_record(&t, r.clone()).unwrap_err();
            assert!(matches!(e, AuditError::Storage(_)), "{e:?}");
            let e = s.log.append_key_state(&t, r.clone()).unwrap();
            assert_eq!(e.record, stamped(&t, r.clone()));
            assert!(!e.is_sealed() && !e.is_header_only());
            assert!(s.log.key_records(&t, tool).is_err(), "{tool}");
            // With any other member it is no such record.
            let mut more = r.clone();
            (more.id, more.session_id) = (record(20 + i).id, Some("s".into()));
            assert!(s.log.append_key_state(&t, more.clone()).is_err());
            assert!(s.append(&t, more, PLAIN).unwrap_err().is_key_unusable());
        }
        let of_a_key = known[0].last().unwrap().clone();
        assert!(s.log.append_key_state(&t, of_a_key).is_err());
        // One that names another commitment for the key.
        let mut other = newest.clone();
        other.commitment = "cd".repeat(32);
        let r = key_record(KEY_STATE_TOOLS[2], other, by, record(30).id, t0());
        s.log.append_key_state(&t, r).unwrap();
        assert_eq!(
            [read(DEK_CREATED_TOOL), read(INDEX_KEY_CREATED_TOOL)],
            known
        );
        sealer.go_down(None);
        assert!(s.append(&t, record(1), PLAIN).unwrap().is_sealed());
        s.verifies(&t);
    }
}

/// A commit that fails: `refused` arms one the store takes back, `answer_lost` one that goes
/// through and whose answer is lost. The caller of a sealed record learns what the caller of a
/// clear one does. When it is the commit of a key's own record, the caller's record was not
/// written in either case, and the next append writes the key's record again.
pub fn a_failed_commit_of_a_sealed_record_is_told_apart<L>(
    s: &Sealed<L>,
    refused: impl Fn(&TenantId),
    answer_lost: impl Fn(&TenantId),
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let len = |t: &TenantId| s.entries(t).len();
    for t in encrypted() {
        for (arm, keys) in [(&refused as &dyn Fn(&TenantId), 0), (&answer_lost, 1)] {
            arm(&t);
            let e = s.append(&t, record(0), PLAIN).unwrap_err();
            assert!(matches!(e, AuditError::Storage(_)), "{t}: {e:?}");
            assert!(!e.may_be_in_log());
            assert_eq!(len(&t), keys, "{t}");
        }
        s.append(&t, record(0), PLAIN).unwrap();
        assert_eq!(len(&t), 4, "{t}: the index key's record twice");

        refused(&t);
        let e = s.append(&t, record(1), PLAIN).unwrap_err();
        assert!(!e.may_be_in_log(), "{t}: {e:?}");
        assert_eq!(len(&t), 4, "{t}");
        answer_lost(&t);
        let r = record(2);
        let e = s.append(&t, r.clone(), PLAIN).unwrap_err();
        assert!(
            matches!(e, AuditError::OutcomeUnknown { found: true }),
            "{t}: {e:?}"
        );
        assert_eq!(s.opened(&t, 3)[1..], [stamped(&t, r)], "{t}");
        s.verifies(&t);
    }
}

/// An entry read from a chain gives its record: a sealed one opened, by the keys of its own
/// chain only, a clear one as it is and with no key asked for.
pub fn an_entry_gives_its_record<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let of = |t: &TenantId| TenantScoped::new(t.clone(), s.log.clone());
    // Each handle says whether its own chain is sealed.
    let sealed = [dt(), acme(), globex()].map(|t| of(&t).seals_records());
    assert_eq!(sealed, [true, true, false]);
    let refused = |r: Result<DecisionRecord, AuditError>, kind: SealingFault| match r {
        Err(AuditError::Sealing { kind: k, .. }) => assert_eq!(k, kind),
        r => panic!("{r:?}"),
    };
    let mut sealed = Vec::new();
    for t in [dt(), acme(), globex()] {
        let records = [1, 2].map(record);
        for r in &records {
            s.append(&t, r.clone(), PLAIN).unwrap();
        }
        let entries = s.entries(&t);
        let read: Vec<DecisionRecord> = entries
            .iter()
            .filter(|e| e.record.kind == RecordKind::Decision)
            .map(|e| of(&t).open_entry(e).unwrap())
            .collect();
        assert_eq!(read, records.map(|r| stamped(&t, r)), "{t}");
        sealed.extend(entries.into_iter().find(|e| e.is_sealed()));
    }
    let [default, acmes] = &sealed[..] else {
        panic!("two encrypted chains: {sealed:?}");
    };
    // Not by another chain's keys, and not where the log has none.
    for (t, other) in [(dt(), acmes), (acme(), default), (globex(), acmes)] {
        refused(of(&t).open_entry(other), SealingFault::Refused);
    }
    // The key service's answer comes through, and a clear entry does not ask it.
    let sealer = s.sealing.sealer(&acme());
    for kind in [SealingFault::Unavailable, SealingFault::Withdrawn] {
        sealer.fail_open(AuditError::Sealing {
            kind,
            detail: "a test".into(),
        });
        refused(of(&acme()).open_entry(acmes), kind);
    }
    let (opened, prepared) = (sealer.opened(), sealer.prepared());
    let clear = s.entries(&acme()).remove(0);
    assert!(!clear.is_sealed());
    assert_eq!(of(&acme()).open_entry(&clear).unwrap(), clear.record);
    assert_eq!((sealer.opened(), sealer.prepared()), (opened, prepared));
    // No lock or connection of the log is held meanwhile: the log takes a record and reads the
    // chain's keys while an entry is opened.
    let (log, before) = (s.log.clone(), s.entries(&acme()).len());
    sealer.after_open(move || {
        log.chain_append(&acme(), record(3), PLAIN).unwrap();
        assert_eq!(log.key_records(&acme(), DEK_CREATED_TOOL).unwrap().len(), 1);
    });
    of(&acme()).open_entry(acmes).unwrap();
    assert_eq!(s.entries(&acme()).len(), before + 1);
}

/// An append that waits for its tenant's key service holds a place of its own tenant's share and
/// none of the tenants' total: another tenant's append goes through. With its keys it needs a
/// place of the total, as any other.
pub fn a_slow_key_service_holds_no_place_of_other_tenants<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let (acme, globex) = (acme(), globex());
    let shares = s.log.chain_shares();
    shares.set(&acme, 1);
    shares.set(&globex, 1);
    shares.set_tenants_total(1);
    // An append of acme that is asking for its keys, and what lets it go on.
    let asking = || {
        let (started, starts) = channel();
        let (go, goes) = channel::<()>();
        s.sealing.sealer(&acme).within_prepare(move || {
            started.send(()).unwrap();
            let _ = goes.recv_timeout(StdDuration::from_secs(60));
        });
        let (log, t) = (s.log.clone(), acme.clone());
        let append = std::thread::spawn(move || log.chain_append(&t, record(1), PLAIN));
        starts.recv_timeout(StdDuration::from_secs(60)).unwrap();
        (append, go)
    };
    let full = |r: Result<AuditEntry, AuditError>| {
        assert!(
            matches!(r, Err(AuditError::Overloaded(SHARE_FULL))),
            "{r:?}"
        );
    };

    let (append, go) = asking();
    assert_eq!(shares.get(&acme).unwrap().held(), 1);
    assert_eq!(shares.tenants_held(), 0);
    s.log.chain_append(&globex, record(2), PLAIN).unwrap();
    full(s.log.chain_append(&acme, record(3), PLAIN));
    go.send(()).unwrap();
    append.join().unwrap().unwrap();
    // The records of the two keys, and its own.
    assert_eq!(s.entries(&acme).len(), 3);

    // A record that needs no key goes through beside one that waits for its keys.
    let known = s.log.key_records(&acme, DEK_CREATED_TOOL).unwrap();
    let of = known.last().unwrap().encryption.clone().unwrap();
    let by = "urn:attenuo:admin:key-ring";
    let state = key_record(KEY_STATE_TOOLS[0], of, by, record(5).id, t0());
    shares.set(&acme, 2);
    let (append, go) = asking();
    s.log.append_key_state(&acme, state).unwrap();
    assert_eq!(s.entries(&acme).len(), 4);
    let other = shares.hold(&ChainRef::of(&globex), false).unwrap();
    assert_eq!(shares.tenants_held(), 1);
    go.send(()).unwrap();
    full(append.join().unwrap());
    assert_eq!(s.entries(&acme).len(), 4);
    drop(other);

    assert_eq!(shares.get(&acme).unwrap().held(), 0);
    assert_eq!(shares.tenants_held(), 0);
    s.log.chain_append(&acme, record(4), PLAIN).unwrap();
    s.verifies(&acme);
}

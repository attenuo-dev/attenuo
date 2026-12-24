//! Searches of a sealed chain, checked the same way on every store: they find what the same
//! search of the records in the clear finds.

use std::sync::Arc;

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealing};
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, EntryFilter, KeyRowsIn, Order, SealingFault,
};
use attenuo_core::{AgentId, Decision, DecisionRecord, RecordKind, TenantId};

use super::sealed::{acme, encrypted, globex, sealing_of, Sealed, PLAIN};
use super::{dt, record};

/// The `i`th record: every pair of its subject, server and tool comes up, and the agents of one
/// contain those of another. The names hold what a pattern or JSON would take as its own.
fn varied(i: usize) -> DecisionRecord {
    let mut r = record(i);
    r.originating_subject = ["user:alice", "user:a%"][i % 2].into();
    r.server = ["crm", "c_m", "CRM"][i % 3].into();
    r.tool = ["read \"all\"", "read"][(i / 2) % 2].into();
    r.arguments_digest = ["aa", "bb"][i % 2].repeat(32);
    r.agents = [&["planner", "x\\y"][..], &["planner"], &["plan"]][(i / 3) % 3]
        .iter()
        .map(|a| AgentId((*a).into()))
        .collect();
    r
}

fn filters() -> Vec<EntryFilter> {
    let none = EntryFilter::default;
    let subject = |s: &str| Some(s.to_owned());
    let agent = |a: &str| Some(AgentId(a.into()));
    let mut all = vec![none()];
    for s in ["user:alice", "user:a%", "user:al", "user:%"] {
        all.push(EntryFilter {
            subject: subject(s),
            ..none()
        });
    }
    for a in ["planner", "x\\y", "plan", "plan%"] {
        all.push(EntryFilter {
            agent: agent(a),
            ..none()
        });
    }
    for s in ["crm", "c_m", "CRM"] {
        all.push(EntryFilter {
            server: subject(s),
            ..none()
        });
    }
    for t in ["read \"all\"", "read"] {
        all.push(EntryFilter {
            tool: subject(t),
            ..none()
        });
    }
    // Sealed in a sealed entry, with no tag: found in the clear entries only.
    for d in ["aa", "bb"] {
        all.push(EntryFilter {
            arguments_digest: Some(d.repeat(32)),
            ..none()
        });
    }
    all.push(EntryFilter {
        subject: subject("user:alice"),
        agent: agent("planner"),
        server: subject("crm"),
        tool: subject("read"),
        ..none()
    });
    all.push(EntryFilter {
        decision: Some(Decision::Allow),
        agent: agent("planner"),
        kinds: vec![RecordKind::Decision],
        ..none()
    });
    all
}

impl<L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static> Sealed<L> {
    /// The ids of the records of `t`'s chain that pass `filter`.
    fn found(
        &self,
        t: &TenantId,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<String>, AuditError> {
        let entries = if t.is_default() {
            self.log.entries_matching(1, 10_000, filter, order, limit)?
        } else {
            let log = &self.log;
            log.chain_entries_matching(t, 1, 10_000, filter, order, limit)?
        };
        Ok(entries.iter().map(|e| e.record.id.to_string()).collect())
    }

    fn first_after(
        &self,
        t: &TenantId,
        after: u64,
        tool: &str,
        decision: &Decision,
    ) -> Result<Option<String>, AuditError> {
        let kind = RecordKind::Decision;
        let found = if t.is_default() {
            self.log.first_entry_after(after, kind, tool, decision)?
        } else {
            let log = &self.log;
            log.chain_first_entry_after(t, after, kind, tool, decision)?
        };
        Ok(found.map(|e| e.record.id.to_string()))
    }
}

/// A chain that begins in the clear, goes on sealed and is then sealed under a second index key
/// is searched as one in the clear is, by every field but the digest of the arguments (which
/// finds only the entries in the clear), in both orders and with a limit. So is
/// the chain of a tenant that is not encrypted.
pub fn a_sealed_chain_is_searched_as_a_clear_one<L>(
    log: Arc<L>,
    rows: &dyn KeyRowsIn,
    set: impl FnOnce(&L, Arc<TestRecordSealing>),
) -> Sealed<L>
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    const PART: usize = 18;
    let tenants = [dt(), acme(), globex()];
    let s = Sealed {
        sealing: sealing_of(&log, rows),
        log,
    };
    let written: Vec<DecisionRecord> = (0..3 * PART).map(varied).collect();
    let write = |part: usize| {
        for t in &tenants {
            for r in &written[part * PART..(part + 1) * PART] {
                s.append(t, r.clone(), PLAIN).unwrap();
            }
        }
    };
    write(0);
    set(&s.log, s.sealing.clone());
    write(1);
    for t in encrypted() {
        s.sealing.sealer(&t).new_index_key();
    }
    write(2);
    for t in &tenants {
        let entries = s.entries(t);
        let sealed = entries.iter().filter(|e| e.is_sealed());
        let expected = if *t == globex() { 0 } else { 2 * PART };
        assert_eq!(sealed.count(), expected, "{t}");
        // The records of the keys are found by no name of these.
        let named = |f: &EntryFilter| *f != EntryFilter::default();
        for f in filters().iter().filter(|f| named(f)) {
            let clear = if *t == globex() { 3 * PART } else { PART };
            let mut ids: Vec<String> = written
                .iter()
                .enumerate()
                .filter(|(i, r)| f.matches(r) && (f.arguments_digest.is_none() || *i < clear))
                .map(|(_, r)| r.id.to_string())
                .collect();
            for order in [Order::Ascending, Order::Descending] {
                for limit in [1000, 5, 1] {
                    let expected = &ids[..limit.min(ids.len())];
                    let found = s.found(t, f, order, limit).unwrap();
                    assert_eq!(found, expected, "{t}: {f:?} {order:?} {limit}");
                }
                ids.reverse();
            }
        }
        let all = s.found(t, &EntryFilter::default(), Order::Ascending, 1000);
        assert_eq!(all.unwrap().len(), entries.len(), "{t}");
        for after in (0..entries.len()).step_by(3) {
            for (tool, d) in [("read", Decision::Allow), ("read \"all\"", Decision::Deny)] {
                let next = entries[after..].iter().find_map(|e| {
                    let r = written.iter().find(|r| r.id == e.record.id)?;
                    (r.tool == tool && r.decision == d).then(|| r.id.to_string())
                });
                let found = s.first_after(t, after as u64, tool, &d).unwrap();
                assert_eq!(found, next, "{t}: {tool} after {after}");
            }
        }
    }
    s
}

/// A search by a field that is sealed fails when a key cannot be had, and never answers less
/// than there is. One by the clear fields alone asks for no key.
pub fn a_search_without_its_keys_fails<L>(s: &Sealed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in encrypted() {
        let sealer = s.sealing.sealer(&t);
        s.append(&t, varied(0), PLAIN).unwrap();
        for f in filters() {
            let asks =
                f.subject.is_some() || f.agent.is_some() || f.server.is_some() || f.tool.is_some();
            let clear = EntryFilter {
                kinds: vec![RecordKind::Decision],
                ..EntryFilter::default()
            };
            sealer.fail_tags(unavailable());
            let search = |f: &EntryFilter| s.found(&t, f, Order::Descending, 10);
            assert_eq!(search(&clear).unwrap().len(), 1, "{t}");
            let first = if asks {
                search(&f)
            } else {
                s.first_after(&t, 0, "read", &Decision::Allow)
                    .map(|_| Vec::new())
            };
            assert!(
                matches!(
                    first,
                    Err(AuditError::Sealing {
                        kind: SealingFault::Unavailable,
                        ..
                    })
                ),
                "{t}: {f:?}: {first:?}"
            );
            search(&f).unwrap();
        }
    }
}

/// The newest admin records of a tool, read for many chains at once, are those a search of each
/// chain finds: in a chain that begins in the clear, goes on sealed and is then sealed under a
/// second index key, the tool is stored in three forms.
pub fn the_newest_admin_records_of_sealed_chains_are_found<L>(
    log: Arc<L>,
    rows: &dyn KeyRowsIn,
    set: impl FnOnce(&L, Arc<TestRecordSealing>),
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let s = Sealed {
        sealing: sealing_of(&log, rows),
        log,
    };
    let mut set = Some(set);
    let asked = [acme(), globex()];
    let filter = |tool: &str| EntryFilter {
        kinds: vec![RecordKind::Admin],
        decision: Some(Decision::Allow),
        tool: Some(tool.into()),
        ..EntryFilter::default()
    };
    let tools = ["tenant.retired", "tenant.name_reused"];
    // Written once, under the first key: no other form of it is in the chain.
    let once = "tenant.once";
    for part in 0..3 {
        match part {
            1 => set.take().unwrap()(&s.log, s.sealing.clone()),
            2 => s.sealing.sealer(&acme()).new_index_key(),
            _ => (),
        }
        for i in 0..6 + usize::from(part == 1) {
            let mut r = record(part * 7 + i);
            r.kind = [RecordKind::Admin, RecordKind::Decision][usize::from(i == 4)];
            r.decision = [Decision::Allow, Decision::Deny][usize::from(i == 5)].clone();
            r.tool = [tools[i % 2], once][usize::from(i == 6)].into();
            for t in &asked {
                s.append(t, r.clone(), PLAIN).unwrap();
            }
        }
    }
    let sealed = s.entries(&acme()).iter().filter(|e| e.is_sealed()).count();
    assert_eq!(sealed, 13);
    for (tool, of_tool) in [(tools[0], 6), (tools[1], 6), (once, 1)] {
        for limit in [1, 3, 5, 64] {
            let found = s.log.chains_newest_admin(&asked, tool, limit).unwrap();
            for (t, found) in asked.iter().zip(found) {
                let alone = s.log.chain_entries_matching(
                    t,
                    1,
                    10_000,
                    &filter(tool),
                    Order::Descending,
                    limit,
                );
                assert_eq!(found, alone.unwrap(), "{t}: {tool} {limit}");
                assert_eq!(found.len(), limit.min(of_tool), "{t}: {tool} {limit}");
            }
        }
    }
    // With no key to find the tags by, it fails and never answers less than there is.
    s.sealing.sealer(&acme()).fail_tags(unavailable());
    let e = s.log.chains_newest_admin(&asked, tools[0], 1).unwrap_err();
    assert!(matches!(e, AuditError::Sealing { .. }), "{e:?}");
}

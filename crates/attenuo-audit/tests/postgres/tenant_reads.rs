//! The filtered and indexed reads of a tenant's chain on Postgres (ADR-0039 section 6; plan
//! PR 5, the reads of part 5c), past row-level security: as the superuser of the tests, whom
//! no policy hides a row from, each read of acme's chain answers acme's rows only, though
//! beta's chain and the default chain hold the same records at the same seqs. Under row-level
//! security the policy would hide a statement that lost its tenant filter; here nothing does.
//! The conformance cases cover the reads under row-level security and the anchor.

use attenuo_audit::{AuditChainsIn, AuditEntry, AuditSink, ChainOptions, EntryFilter, Order};
use attenuo_core::{Decision, DelegationChain, LeaseId, RecordKind, TenantId};

use crate::audit::issuer;
use crate::common::{chain, record_for};
use crate::{base, Schema};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn seqs(entries: &[AuditEntry]) -> Vec<u64> {
    entries.iter().map(|e| e.seq).collect()
}

/// Each read of acme's chain, as the superuser: by filter (both ways), by record id, the
/// first of a kind after a seq, and a run's issuance records.
#[test]
fn a_tenants_reads_past_row_security_yield_its_own_rows_only() {
    let Some(config) = base("a_tenants_reads_past_row_security_yield_its_own_rows_only") else {
        return;
    };
    let schema = Schema::new(config);
    let log = crate::audit::signed(&schema, &issuer(), 100);
    let (acme, beta) = (t("acme"), t("beta"));
    let run = chain("user:mudit", ("l1", "l2"));
    let one = DelegationChain {
        hops: run.hops[..1].to_vec(),
        ..run.clone()
    };
    let records = [
        record_for(&one, 0, Decision::Allow).with_kind(RecordKind::RootToken),
        record_for(&run, 1, Decision::Allow).with_kind(RecordKind::Exchange),
        record_for(&run, 2, Decision::Deny),
        record_for(&run, 3, Decision::Allow),
    ];
    // Beta and the default chain first, so that a read that left its tenant finds theirs.
    for r in &records {
        log.chain_append(&beta, r.clone(), PLAIN).unwrap();
        log.append(r.clone()).unwrap();
        log.chain_append(&acme, r.clone(), PLAIN).unwrap();
    }
    let own = log.chain_range(&acme, 1, 100).unwrap();
    assert_eq!(seqs(&own), [1, 2, 3, 4]);
    for e in &own {
        assert_eq!(e.record.tenant.as_deref(), Some("acme"), "{e:?}");
    }

    let all = EntryFilter::default();
    let deny = EntryFilter {
        decision: Some(Decision::Deny),
        ..EntryFilter::default()
    };
    let up = log
        .chain_entries_matching(&acme, 1, 100, &all, Order::Ascending, 100)
        .unwrap();
    assert_eq!(up, own);
    let mut down = log
        .chain_entries_matching(&acme, 1, 100, &all, Order::Descending, 100)
        .unwrap();
    down.reverse();
    assert_eq!(down, own);
    assert_eq!(
        log.chain_entries_matching(&acme, 1, 100, &deny, Order::Ascending, 100)
            .unwrap(),
        own[2..3]
    );
    for (i, r) in records.iter().enumerate() {
        assert_eq!(
            log.chain_entry_by_record_id(&acme, &r.id.to_string())
                .unwrap()
                .as_ref(),
            Some(&own[i])
        );
    }
    let tool = records[2].tool.clone();
    assert_eq!(
        log.chain_first_entry_after(&acme, 0, RecordKind::Decision, &tool, &Decision::Deny)
            .unwrap()
            .as_ref(),
        Some(&own[2])
    );
    let (l1, l2) = (LeaseId::new("l1"), LeaseId::new("l2"));
    assert_eq!(
        log.chain_issuance_records(&acme, "l1", &[&l1, &l2])
            .unwrap(),
        own[..2]
    );
    // Beta's reads are beta's, and the default chain's are as they were.
    let theirs = log
        .chain_entries_matching(&beta, 1, 100, &all, Order::Ascending, 100)
        .unwrap();
    assert_eq!(seqs(&theirs), [1, 2, 3, 4]);
    assert!(theirs
        .iter()
        .all(|e| e.record.tenant.as_deref() == Some("beta")));
    let default = log.range(1, 100).unwrap();
    assert!(default.iter().all(|e| e.record.tenant.is_none()));
}

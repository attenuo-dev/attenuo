//! Plan item 9 (the chain every log keeps): an empty log, append and read back, head and
//! range. Moved here from `tests/audit.rs`, unchanged but for the log they open and the
//! genesis of its chain (a tenant's own on the second tenant's run).

use attenuo_audit::{compute_entry_hash, AuditSink, VerifyReport};

use crate::common::record;
use crate::factory::Factory;
use crate::harness::sinks;

fn fill(sink: &dyn AuditSink, n: usize) {
    for i in 0..n {
        sink.append(record(i)).unwrap();
    }
}

pub fn empty_log_verifies_and_checkpoints_at_genesis(f: &dyn Factory) {
    for (name, sink) in sinks(f) {
        assert_eq!(sink.head().unwrap(), None, "{name}");
        assert_eq!(sink.checkpoint().unwrap(), (0, sink.genesis()));
        assert_eq!(
            sink.verify_chain().unwrap(),
            VerifyReport {
                entries: 0,
                ok: true,
                first_bad_seq: None,
                unauthenticated_start: None
            }
        );
    }
}

pub fn append_links_entries_and_verifies(f: &dyn Factory) {
    for (name, sink) in sinks(f) {
        let e1 = sink.append(record(0)).unwrap();
        assert_eq!(e1.seq, 1, "{name}");
        assert_eq!(e1.prev_hash, sink.genesis());
        assert_eq!(
            e1.entry_hash,
            compute_entry_hash(1, &sink.genesis(), &e1.record)
        );
        let e2 = sink.append(record(1)).unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_ne!(e2.entry_hash, e1.entry_hash);

        let report = sink.verify_chain().unwrap();
        assert!(report.ok, "{name}: {report:?}");
        assert_eq!(report.entries, 2);
        assert_eq!(report.first_bad_seq, None);
        assert_eq!(sink.checkpoint().unwrap(), (2, e2.entry_hash.clone()));
    }
}

pub fn head_and_range(f: &dyn Factory) {
    for (name, sink) in sinks(f) {
        fill(sink.as_ref(), 10);
        let head = sink.head().unwrap().unwrap();
        assert_eq!(head.seq, 10, "{name}");

        let r = sink.range(4, 3).unwrap();
        assert_eq!(r.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5, 6]);
        let r = sink.range(9, 100).unwrap();
        assert_eq!(r.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![9, 10]);
        assert!(sink.range(11, 5).unwrap().is_empty());
        assert!(sink.range(1, 0).unwrap().is_empty());
        let all = sink.range(1, usize::MAX).unwrap();
        assert_eq!(all.len(), 10);
        for w in all.windows(2) {
            assert_eq!(w[1].prev_hash, w[0].entry_hash);
            assert_eq!(w[1].seq, w[0].seq + 1);
        }
    }
}

/// A record carrying a member of record format 2 (`tenancy` or `access`) is refused while the
/// store's minimum reader version is 1, before anything is written, and a plain record still
/// appends after it.
pub fn a_v2_member_is_refused_below_reader_version_2(f: &dyn Factory) {
    use attenuo_audit::AuditError;
    use attenuo_core::{AccessInfo, TenancyInfo, TenancyStep};

    for (name, sink) in sinks(f) {
        fill(sink.as_ref(), 2);
        let before = sink.head().unwrap().unwrap();

        let mut with_tenancy = record(7);
        with_tenancy.tenancy = Some(TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: "0".repeat(64),
            platform_kid: "kid-1".into(),
            default_head_seq: None,
            default_head_hash: None,
            platform_first_hash: None,
            marker: "m".into(),
        });
        let mut with_access = record(8);
        with_access.access = Some(AccessInfo {
            tenant: "default".into(),
            reason: "support".into(),
            expires_at: time::OffsetDateTime::UNIX_EPOCH,
            tenant_record_id: uuid::Uuid::nil(),
            platform_record_id: uuid::Uuid::nil(),
        });

        for r in [with_tenancy, with_access] {
            match sink.append(r) {
                Err(AuditError::FormatGate {
                    needed: 2,
                    min_reader_version: 1,
                }) => {}
                other => panic!("{name}: expected the format gate, got {other:?}"),
            }
            assert_eq!(
                sink.head().unwrap().unwrap(),
                before,
                "{name}: nothing written"
            );
        }

        let next = sink.append(record(9)).unwrap();
        assert_eq!(next.seq, before.seq + 1, "{name}");
        assert!(sink.verify_chain().unwrap().ok, "{name}");
    }
}

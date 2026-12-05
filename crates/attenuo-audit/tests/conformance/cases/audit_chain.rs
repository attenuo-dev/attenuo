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

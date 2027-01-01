//! Plan item 4 (labels): a run's taint labels keep the first label of each source, by `seq`,
//! read back in `seq` order; an unknown run is refused and gets nothing.

use attenuo_audit::{AuditError, RunLabel};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;

fn label(source: &str, seq: u64) -> RunLabel {
    RunLabel {
        source: source.into(),
        decision_id: format!("d-{source}-{seq}"),
        seq,
        at: t0() + Duration::seconds(i64::try_from(seq).unwrap()),
        left_out: false,
    }
}

pub fn labels_keep_the_first_per_source(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let run = LeaseId::new("run");
    let other = LeaseId::new("other");
    s.register(&run, None, t0() + Duration::hours(1)).unwrap();
    s.register(&other, None, t0() + Duration::hours(1)).unwrap();
    assert!(s.labels(&run).unwrap().is_empty(), "{name}");
    s.add_label(&run, &label("web/read", 7)).unwrap();
    s.add_label(&run, &label("mail/read", 9)).unwrap();
    // A later label of a source changes nothing; an earlier one replaces it.
    s.add_label(&run, &label("web/read", 12)).unwrap();
    s.add_label(&run, &label("mail/read", 4)).unwrap();
    s.add_label(&other, &label("web/read", 1)).unwrap();
    assert_eq!(
        s.labels(&run).unwrap(),
        vec![label("mail/read", 4), label("web/read", 7)],
        "{name}"
    );
    assert_eq!(
        s.labels(&other).unwrap(),
        vec![label("web/read", 1)],
        "{name}"
    );
    let ghost = LeaseId::new("ghost");
    assert!(
        matches!(
            s.add_label(&ghost, &label("web/read", 1)),
            Err(AuditError::UnknownLease(l)) if l == "ghost"
        ),
        "{name}"
    );
    assert!(s.labels(&ghost).unwrap().is_empty(), "{name}");
}

/// A label of a message an upstream sent on its own names no decision (an empty
/// `decision_id`) and a method as its source's tool: kept and read back as written, and an
/// earlier label of the same source still wins.
pub fn a_label_without_a_decision_is_kept_as_written(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let run = LeaseId::new("run");
    s.register(&run, None, t0() + Duration::hours(1)).unwrap();
    let message = |seq: u64| RunLabel {
        source: "web/notifications/message".into(),
        decision_id: String::new(),
        seq,
        at: t0() + Duration::seconds(i64::try_from(seq).unwrap()),
        left_out: false,
    };
    s.add_label(&run, &message(5)).unwrap();
    s.add_label(&run, &message(8)).unwrap();
    s.add_label(&run, &label("web/read", 3)).unwrap();
    assert_eq!(
        s.labels(&run).unwrap(),
        vec![label("web/read", 3), message(5)],
        "{name}"
    );
}

/// `left_out` stays once any label of the source had it, whichever of the two is kept, and a
/// label of another source or another run does not set it.
pub fn a_label_that_says_something_was_left_out_keeps_saying_it(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let cut = |source: &str, seq: u64| RunLabel {
        left_out: true,
        ..label(source, seq)
    };
    let (run, other) = (LeaseId::new("run"), LeaseId::new("other"));
    for r in [&run, &other] {
        s.register(r, None, t0() + Duration::hours(1)).unwrap();
        s.add_label(r, &label("web/read", 5)).unwrap();
    }
    // A later result that was cut: the first label stays, and says so.
    s.add_label(&run, &cut("web/read", 9)).unwrap();
    assert_eq!(s.labels(&run).unwrap(), vec![cut("web/read", 5)], "{name}");
    // An earlier one that was not takes its place and does not take the mark away; nor does a
    // later one.
    s.add_label(&run, &label("web/read", 3)).unwrap();
    s.add_label(&run, &label("web/read", 12)).unwrap();
    assert_eq!(s.labels(&run).unwrap(), vec![cut("web/read", 3)], "{name}");
    // An earlier one that was cut, over one that was not.
    s.add_label(&run, &label("mail/read", 20)).unwrap();
    s.add_label(&run, &cut("mail/read", 15)).unwrap();
    // A source whose first result was cut.
    s.add_label(&run, &cut("files/read", 30)).unwrap();
    s.add_label(&run, &label("notes/read", 31)).unwrap();
    assert_eq!(
        s.labels(&run).unwrap(),
        vec![
            cut("web/read", 3),
            cut("mail/read", 15),
            cut("files/read", 30),
            label("notes/read", 31),
        ],
        "{name}"
    );
    assert_eq!(
        s.labels(&other).unwrap(),
        vec![label("web/read", 5)],
        "{name}"
    );
}

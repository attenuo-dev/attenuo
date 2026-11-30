//! Plan item 8: the notice outbox. A notice is stored once per `event_id`; open rows are read
//! oldest first, per namespace (`approval.` or `lease.`), between two ids; a notice is
//! settled (delivered or given up) once; settled notices are pruned by age, per namespace,
//! and an open one never.

use attenuo_audit::{NewNotice, NoticeOutbox};
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;

fn notice<'a>(event_id: &'a str, kind: &'a str) -> NewNotice<'a> {
    NewNotice {
        event_id,
        kind,
        approval_id: "a-1",
        body: b"{\"signed\":true}",
    }
}

fn ids(o: &dyn NoticeOutbox, prefix: &str) -> Vec<String> {
    o.outbox_open_between_of(prefix, 0, i64::MAX, 100)
        .unwrap()
        .into_iter()
        .map(|n| n.event_id)
        .collect()
}

pub fn insert_once_per_event_id(f: &dyn Factory) {
    let db = f.open();
    let o = db.outbox();
    let first = o
        .outbox_insert(notice("e1", "approval.pending"), t0())
        .unwrap()
        .expect("stored");
    assert_eq!(
        o.outbox_insert(notice("e1", "approval.pending"), t0())
            .unwrap(),
        None
    );
    // Even with another kind, and after it was delivered.
    assert_eq!(
        o.outbox_insert(notice("e1", "lease.revoked"), t0())
            .unwrap(),
        None
    );
    assert!(o.outbox_delivered(first, t0()).unwrap());
    assert_eq!(
        o.outbox_insert(notice("e1", "approval.pending"), t0())
            .unwrap(),
        None
    );
    assert_eq!(o.outbox_open_count_of("approval.").unwrap(), 0);
    assert_eq!(o.outbox_open_count_of("lease.").unwrap(), 0);
    let row = o
        .outbox_insert(notice("e2", "approval.decided"), t0())
        .unwrap()
        .expect("stored");
    assert!(row > first);
    let open = o
        .outbox_open_between_of("approval.", 0, i64::MAX, 10)
        .unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        (open[0].id, open[0].event_id.as_str(), open[0].kind.as_str()),
        (row, "e2", "approval.decided")
    );
    assert_eq!(open[0].approval_id, "a-1");
    assert_eq!(open[0].body, b"{\"signed\":true}");
    assert_eq!(open[0].attempts, 0);
}

pub fn open_rows_in_order(f: &dyn Factory) {
    let db = f.open();
    let o = db.outbox();
    assert_eq!(o.outbox_last_open_id_of("approval.").unwrap(), None);
    let mut approval = Vec::new();
    for i in 0..5 {
        let kind = if i % 2 == 0 {
            "approval.pending"
        } else {
            "lease.revoked"
        };
        let id = o
            .outbox_insert(notice(&format!("e{i}"), kind), t0())
            .unwrap()
            .unwrap();
        if i % 2 == 0 {
            approval.push(id);
        }
    }
    assert_eq!(ids(o, "approval."), ["e0", "e2", "e4"]);
    assert_eq!(ids(o, "lease."), ["e1", "e3"]);
    assert_eq!(o.outbox_open_count_of("approval.").unwrap(), 3);
    assert_eq!(
        o.outbox_last_open_id_of("approval.").unwrap(),
        Some(approval[2])
    );
    // `(after, through]`, at most `limit`, oldest first.
    let page = o
        .outbox_open_between_of("approval.", approval[0], approval[2], 10)
        .unwrap();
    let got: Vec<&str> = page.iter().map(|n| n.event_id.as_str()).collect();
    assert_eq!(got, ["e2", "e4"]);
    let page = o
        .outbox_open_between_of("approval.", 0, approval[1], 10)
        .unwrap();
    let got: Vec<&str> = page.iter().map(|n| n.event_id.as_str()).collect();
    assert_eq!(got, ["e0", "e2"]);
    let page = o
        .outbox_open_between_of("approval.", 0, i64::MAX, 1)
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].event_id, "e0");
    // A settled row is not open; the newest open id moves back.
    assert!(o.outbox_delivered(approval[2], t0()).unwrap());
    assert_eq!(
        o.outbox_last_open_id_of("approval.").unwrap(),
        Some(approval[1])
    );
    assert_eq!(ids(o, "approval."), ["e0", "e2"]);
}

pub fn settle_once(f: &dyn Factory) {
    let db = f.open();
    let o = db.outbox();
    let a = o
        .outbox_insert(notice("a", "approval.pending"), t0())
        .unwrap()
        .unwrap();
    let b = o
        .outbox_insert(notice("b", "approval.pending"), t0())
        .unwrap()
        .unwrap();
    // A failed attempt keeps the row open and counts it.
    o.outbox_retry(a, 1, t0() + Duration::seconds(5)).unwrap();
    o.outbox_retry(a, 2, t0() + Duration::seconds(10)).unwrap();
    let open = o
        .outbox_open_between_of("approval.", 0, i64::MAX, 10)
        .unwrap();
    assert_eq!(open[0].attempts, 2);
    assert!(o.outbox_delivered(a, t0()).unwrap());
    assert!(!o.outbox_delivered(a, t0()).unwrap(), "delivered once");
    assert!(
        !o.outbox_given_up(a, 3, t0()).unwrap(),
        "a delivered notice is not open"
    );
    // A retry of a settled notice is left alone.
    o.outbox_retry(a, 9, t0()).unwrap();
    assert!(o.outbox_given_up(b, 5, t0()).unwrap());
    assert!(!o.outbox_given_up(b, 6, t0()).unwrap(), "given up once");
    assert!(!o.outbox_delivered(b, t0()).unwrap());
    assert_eq!(o.outbox_open_count_of("approval.").unwrap(), 0);
    // An unknown id is not open either.
    assert!(!o.outbox_delivered(b + 1000, t0()).unwrap());
    assert!(!o.outbox_given_up(b + 1000, 1, t0()).unwrap());
}

pub fn prune_by_age_per_namespace(f: &dyn Factory) {
    let db = f.open();
    let o = db.outbox();
    let old = t0();
    let new = t0() + Duration::hours(2);
    let insert = |e: &str, kind: &str| o.outbox_insert(notice(e, kind), old).unwrap().unwrap();
    let a_old = insert("a-old", "approval.pending");
    let a_new = insert("a-new", "approval.pending");
    let a_open = insert("a-open", "approval.pending");
    let l_old = insert("l-old", "lease.revoked");
    assert!(o.outbox_delivered(a_old, old).unwrap());
    assert!(o.outbox_given_up(a_new, 3, new).unwrap());
    assert!(o.outbox_delivered(l_old, old).unwrap());
    let cut = t0() + Duration::hours(1);
    // Only the approval rows settled before the cut; the lease row is another namespace.
    assert_eq!(o.outbox_prune_of("approval.", cut).unwrap(), 1);
    assert_eq!(o.outbox_prune_of("approval.", cut).unwrap(), 0);
    assert_eq!(o.outbox_prune_of("lease.", cut).unwrap(), 1);
    // Once past every settled time, the given-up one goes too; the open one never.
    let later = new + Duration::hours(100);
    assert_eq!(o.outbox_prune_of("approval.", later).unwrap(), 1);
    assert_eq!(ids(o, "approval."), ["a-open"]);
    assert_eq!(o.outbox_last_open_id_of("approval.").unwrap(), Some(a_open));
    // A pruned notice is gone for good: its event id may be stored again.
    assert!(o
        .outbox_insert(notice("a-old", "approval.pending"), later)
        .unwrap()
        .is_some());
}

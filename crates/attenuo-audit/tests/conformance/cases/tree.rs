//! The lease tree reads of the admin console (`LeaseTree`): one row, the parents of many
//! leases, and what revoking a lease would touch, which must be what the revocation then
//! reports.

use std::collections::BTreeMap;

use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn ids(nodes: &[attenuo_audit::LeaseNode]) -> Vec<&str> {
    nodes.iter().map(|n| n.id.0.as_str()).collect()
}

/// `root` > `a` > (`a1`, `a2` > `a2x`), `root` > `b`.
pub fn rows_parents_and_subtrees(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let t = db.tree();
    let exp = t0() + Duration::hours(1);
    for (l, p) in [
        ("root", None),
        ("a", Some("root")),
        ("b", Some("root")),
        ("a1", Some("a")),
        ("a2", Some("a")),
        ("a2x", Some("a2")),
    ] {
        s.register(&id(l), p.map(id).as_ref(), exp).unwrap();
    }
    let row = t.get(&id("a2")).unwrap().unwrap();
    assert_eq!(
        (row.parent, row.expires_at, row.revoked_at),
        (Some(id("a")), exp, None),
        "{name}"
    );
    assert_eq!(t.get(&id("ghost")).unwrap(), None, "{name}");

    let rows = t.rows(&[&id("a2"), &id("ghost"), &id("root")]).unwrap();
    assert_eq!(rows.len(), 2, "{name}: unknown ids left out");
    assert_eq!(rows[&id("a2")].parent, Some(id("a")), "{name}");
    assert_eq!(rows[&id("root")].parent, None, "{name}");
    assert!(t.rows(&[]).unwrap().is_empty(), "{name}");
    assert_eq!(t.expires_at(&id("a2")).unwrap(), Some(exp), "{name}");
    assert_eq!(t.expires_at(&id("ghost")).unwrap(), None, "{name}");

    let got = t.parents(&[&id("a2x"), &id("root"), &id("ghost")]).unwrap();
    let want = BTreeMap::from([(id("a2x"), Some(id("a2"))), (id("root"), None)]);
    assert_eq!(got, want, "{name}: unknown ids left out");
    assert!(t.parents(&[]).unwrap().is_empty(), "{name}");

    let sub = t.subtree(&id("a"), 1000).unwrap().unwrap();
    assert_eq!(ids(&sub.nodes), ["a", "a1", "a2", "a2x"], "{name}");
    assert_eq!(ids(&sub.ancestors), ["root"], "{name}");
    assert_eq!((sub.would_revoke, sub.truncated), (4, false), "{name}");
    let sub = t.subtree(&id("root"), 3).unwrap().unwrap();
    assert_eq!(ids(&sub.nodes), ["root", "a", "b"], "{name}: breadth first");
    assert_eq!((sub.would_revoke, sub.truncated), (6, true), "{name}");
    assert_eq!(t.subtree(&id("ghost"), 10).unwrap(), None, "{name}");

    // The preview is what the revocation then reports, fresh and partly revoked.
    let now = t0() + Duration::minutes(1);
    let predicted = t.subtree(&id("a2"), 1000).unwrap().unwrap().would_revoke;
    assert_eq!(s.revoke(&id("a2"), "x", now).unwrap(), predicted, "{name}");
    let predicted = t.subtree(&id("a"), 1000).unwrap().unwrap().would_revoke;
    assert_eq!(predicted, 2, "{name}: a and a1 are left");
    assert_eq!(s.revoke(&id("a"), "x", now).unwrap(), predicted, "{name}");
    let sub = t.subtree(&id("a"), 1000).unwrap().unwrap();
    assert_eq!(sub.would_revoke, 0, "{name}");
    assert!(
        sub.nodes.iter().all(|n| n.row.revoked_at == Some(now)),
        "{name}"
    );
    assert!(!sub.keys_unavailable, "{name}");
    let rows = t.rows(&[&id("a1"), &id("a2")]).unwrap();
    for lease in ["a1", "a2"] {
        let reason = rows[&id(lease)].revoke_reason.as_deref();
        assert_eq!(reason, Some("x"), "{name}: {lease}");
    }
    assert_eq!(
        t.expires_at(&id("a")).unwrap(),
        Some(exp),
        "{name}: revoked"
    );
}

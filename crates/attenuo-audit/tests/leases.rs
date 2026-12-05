//! Lease registry: register, revoke with cascade, revoke by user, chain or session, expiry,
//! unknown-fails-closed, persistence. The behaviour every backend shares is asserted once per
//! backend in the conformance suite (`tests/conformance/`); these are the rest.

mod common;

use attenuo_audit::{
    AuditError, AuditLog, AuditSink, Holder, IssuedLease, IssuedRecords, LeaseCnf, LeaseNode,
    LeasePrune, LeaseRegistry, LeaseSelector, LeaseSubtree, LeaseTree, MemoryLeaseStore, RunState,
    SqliteAudit, SqliteLeaseStore,
};
use attenuo_core::LeaseId;
use attenuo_core::{Decision, DelegationChain, RecordKind};
use common::t0;
use common::TestStore;
use time::Duration;

fn stores() -> Vec<(&'static str, Box<dyn TestStore>)> {
    vec![
        ("memory", Box::new(MemoryLeaseStore::new())),
        (
            "sqlite",
            Box::new(SqliteLeaseStore::open_in_memory().unwrap()),
        ),
    ]
}

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// root -> a -> (a1, a2 -> a2x); root -> b. All expire an hour after t0.
fn tree(store: &dyn TestStore) {
    let exp = t0() + Duration::hours(1);
    store.register(&id("root"), None, exp).unwrap();
    store.register(&id("a"), Some(&id("root")), exp).unwrap();
    store.register(&id("a1"), Some(&id("a")), exp).unwrap();
    store.register(&id("a2"), Some(&id("a")), exp).unwrap();
    store.register(&id("a2x"), Some(&id("a2")), exp).unwrap();
    store.register(&id("b"), Some(&id("root")), exp).unwrap();
}

/// The SQLite store reads every lease of a chain in one `IN (...)` query (in chunks for very
/// long lists). Order, duplicates and unknown ids must come out as with one lookup per lease.
#[test]
fn check_all_batches_agree_with_per_lease_lookups() {
    let exp = t0() + Duration::hours(1);
    let leases: Vec<LeaseId> = (0..1100)
        .map(|i| id(&format!("l{i}")))
        .chain([id("l7"), id("unknown-1"), id("l3")])
        .collect();
    let refs: Vec<&LeaseId> = leases.iter().collect();
    let mut results = Vec::new();
    for (name, store) in stores() {
        for (i, l) in leases.iter().take(1100).enumerate() {
            let at = if i % 97 == 5 {
                t0() - Duration::seconds(1)
            } else {
                exp
            };
            store.register(l, None, at).unwrap();
        }
        store.revoke(&id("l3"), "r", t0()).unwrap();
        store.revoke(&id("l1050"), "r", t0()).unwrap();
        let status = store.check_all(&refs, t0()).unwrap();
        assert!(!status.active, "{name}");
        assert_eq!(
            status.revoked,
            vec![id("l3"), id("l1050"), id("l3")],
            "{name}"
        );
        assert_eq!(status.unknown, vec![id("unknown-1")], "{name}");
        results.push(status);
    }
    assert_eq!(results[0], results[1], "memory and sqlite agree");
}

#[test]
fn sqlite_leases_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let s = SqliteLeaseStore::open(&path).unwrap();
        tree(&s);
        assert_eq!(s.revoke(&id("a2"), "r", t0()).unwrap(), 2);
    }
    let s = SqliteLeaseStore::open(&path).unwrap();
    assert!(s.is_active(&id("root"), t0()).unwrap());
    assert!(s.is_active(&id("a1"), t0()).unwrap());
    assert!(!s.is_active(&id("a2"), t0()).unwrap());
    assert!(!s.is_active(&id("a2x"), t0()).unwrap());
    let row = s.get(&id("a2x")).unwrap().unwrap();
    assert_eq!(row.parent, Some(id("a2")));
    assert_eq!(row.revoked_at, Some(t0()));
    assert_eq!(row.revoke_reason.as_deref(), Some("r"));
    // Cascade still works on the reopened tree.
    assert_eq!(s.revoke(&id("root"), "r2", t0()).unwrap(), 4);
}

#[test]
fn file_store_revokes_with_full_sync_and_returns_to_its_setting() {
    use attenuo_audit::Durability;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    let store = SqliteLeaseStore::open_with(&path, Durability::Normal).unwrap();
    let query = |s: &SqliteLeaseStore, sql: &str| -> String {
        s.with_connection(|c| Ok(c.query_row(sql, [], |r| r.get::<_, rusqlite::types::Value>(0))?))
            .map(|v| match v {
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t,
                other => format!("{other:?}"),
            })
            .unwrap()
    };
    assert_eq!(query(&store, "PRAGMA journal_mode"), "wal");
    assert_eq!(query(&store, "PRAGMA synchronous"), "1", "normal");
    tree(&store);
    assert_eq!(store.revoke(&id("a"), "test", t0()).unwrap(), 4);
    assert_eq!(query(&store, "PRAGMA synchronous"), "1", "back to normal");
    // A failed revocation restores the setting too.
    assert!(store.revoke(&id("nope"), "test", t0()).is_err());
    assert_eq!(query(&store, "PRAGMA synchronous"), "1");
    drop(store);
    let store = SqliteLeaseStore::open_with(&path, Durability::Full).unwrap();
    assert_eq!(query(&store, "PRAGMA synchronous"), "2", "full");
    let status = store.check_all(&[&id("root"), &id("a2x")], t0()).unwrap();
    assert_eq!(status.revoked, vec![id("a2x")], "the revocation persisted");
}

/// `subtree` is inherent on each store (the server holds a concrete `SqliteLeaseStore`), so
/// the parity tests below run it on both through this pair.
struct Both {
    memory: MemoryLeaseStore,
    sqlite: SqliteLeaseStore,
}

impl Both {
    fn new() -> Self {
        Self {
            memory: MemoryLeaseStore::new(),
            sqlite: SqliteLeaseStore::open_in_memory().unwrap(),
        }
    }

    fn each(&self) -> [(&'static str, &dyn TestStore); 2] {
        [("memory", &self.memory), ("sqlite", &self.sqlite)]
    }

    /// Both stores' answer, after checking that they agree.
    fn subtree(&self, lease: &str, max_nodes: usize) -> Option<LeaseSubtree> {
        let m = self.memory.subtree(&id(lease), max_nodes).unwrap();
        let s = self.sqlite.subtree(&id(lease), max_nodes).unwrap();
        assert_eq!(m, s, "memory and sqlite disagree on the subtree of {lease}");
        s
    }
}

fn ids(nodes: &[LeaseNode]) -> Vec<&str> {
    nodes.iter().map(|n| n.id.0.as_str()).collect()
}

#[test]
fn subtree_lists_the_lease_its_descendants_and_its_ancestors() {
    let both = Both::new();
    for (_, s) in both.each() {
        tree(s);
    }
    let t = both.subtree("a", 1000).unwrap();
    assert_eq!(ids(&t.nodes), ["a", "a1", "a2", "a2x"]);
    assert_eq!(ids(&t.ancestors), ["root"]);
    assert_eq!(t.root(), &id("root"));
    assert_eq!(t.would_revoke, 4);
    assert!(!t.truncated);

    let t = both.subtree("a2x", 1000).unwrap();
    assert_eq!(ids(&t.nodes), ["a2x"]);
    assert_eq!(ids(&t.ancestors), ["a2", "a", "root"], "nearest first");

    let t = both.subtree("root", 1000).unwrap();
    assert_eq!(ids(&t.nodes), ["root", "a", "b", "a1", "a2", "a2x"]);
    assert!(t.ancestors.is_empty());
    assert_eq!(t.root(), &id("root"));

    assert_eq!(both.subtree("ghost", 1000), None);
}

/// The preview is a dry run: `would_revoke` is what `revoke` then reports, whether the
/// subtree is fresh, partly revoked or fully revoked, and reading it changes nothing.
#[test]
fn would_revoke_matches_the_following_revocation() {
    let both = Both::new();
    for (_, s) in both.each() {
        tree(s);
    }
    let now = t0() + Duration::minutes(1);
    let before = both.subtree("root", 1000).unwrap();
    assert_eq!(both.subtree("root", 1000).unwrap(), before, "read-only");
    // Fresh: a2 and a2x.
    let predicted = both.subtree("a2", 1000).unwrap().would_revoke;
    assert_eq!(predicted, 2);
    for (name, s) in both.each() {
        assert_eq!(s.revoke(&id("a2"), "x", now).unwrap(), predicted, "{name}");
    }
    // Partly revoked: only a and a1 are still live.
    let predicted = both.subtree("a", 1000).unwrap().would_revoke;
    assert_eq!(predicted, 2);
    for (name, s) in both.each() {
        assert_eq!(s.revoke(&id("a"), "x", now).unwrap(), predicted, "{name}");
    }
    // Fully revoked.
    assert_eq!(both.subtree("a", 1000).unwrap().would_revoke, 0);
    for (name, s) in both.each() {
        assert_eq!(s.revoke(&id("a"), "x", now).unwrap(), 0, "{name}");
    }
    // The rows show the revocation the preview did not make.
    let t = both.subtree("a", 1000).unwrap();
    assert!(t.nodes.iter().all(|n| n.row.revoked_at == Some(now)));
}

#[test]
fn max_nodes_truncates_breadth_first_but_would_revoke_counts_everything() {
    let both = Both::new();
    for (_, s) in both.each() {
        tree(s);
    }
    let t = both.subtree("root", 3).unwrap();
    assert_eq!(ids(&t.nodes), ["root", "a", "b"]);
    assert!(t.truncated);
    assert_eq!(t.would_revoke, 6);
    // Exactly the subtree's size is not truncated; zero is raised to one.
    assert!(!both.subtree("root", 6).unwrap().truncated);
    let t = both.subtree("root", 0).unwrap();
    assert_eq!(ids(&t.nodes), ["root"]);
    assert!(t.truncated);
}

/// A parent cycle cannot come from the issuer, but a store edited by hand could hold one.
/// Neither the descendant query nor the ancestor walk may loop on it.
/// Runs `f` on its own thread and fails if it has not finished within a minute, so a test of
/// a loop that must end fails instead of hanging the run.
fn within_a_minute(f: impl FnOnce() + Send + 'static) {
    let (done, on_done) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        f();
        let _ = done.send(());
    });
    match on_done.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(()) => worker.join().unwrap(),
        // The sender dropped without sending: `f` panicked. Pass its panic on.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("did not finish in a minute"),
    }
}

#[test]
fn a_parent_cycle_terminates() {
    within_a_minute(a_parent_cycle_terminates_body);
}

fn a_parent_cycle_terminates_body() {
    let both = Both::new();
    let exp = t0() + Duration::hours(1);
    for (_, s) in both.each() {
        // x -> y -> z -> x, plus a child w of z outside the cycle.
        s.register(&id("x"), Some(&id("z")), exp).unwrap();
        s.register(&id("y"), Some(&id("x")), exp).unwrap();
        s.register(&id("z"), Some(&id("y")), exp).unwrap();
        s.register(&id("w"), Some(&id("z")), exp).unwrap();
    }
    let t = both.subtree("x", 1000).unwrap();
    assert_eq!(ids(&t.nodes), ["x", "y", "z", "w"]);
    assert_eq!(
        ids(&t.ancestors),
        ["z", "y"],
        "stops before coming back to x"
    );
    assert_eq!(t.root(), &id("y"));
    assert_eq!(t.would_revoke, 4);
    for (name, s) in both.each() {
        assert_eq!(s.revoke(&id("x"), "x", t0()).unwrap(), 4, "{name}");
    }

    // A lease that is its own parent.
    let both = Both::new();
    for (_, s) in both.each() {
        s.register(&id("self"), Some(&id("self")), exp).unwrap();
    }
    let t = both.subtree("self", 1000).unwrap();
    assert_eq!(ids(&t.nodes), ["self"]);
    assert!(t.ancestors.is_empty());
    assert_eq!(t.root(), &id("self"));
}

/// The SQLite subtree reads the parent column directly, so a cycle written with plain SQL
/// (bypassing `register`) is covered too.
#[test]
fn sqlite_subtree_survives_a_cycle_written_with_sql() {
    within_a_minute(sqlite_subtree_survives_a_cycle_written_with_sql_body);
}

fn sqlite_subtree_survives_a_cycle_written_with_sql_body() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    store
        .with_connection(|c| {
            c.execute_batch(
                "INSERT INTO leases (id, parent, expires_at) VALUES \
                 ('p', 'q', '2026-10-23T00:00:00Z'), ('q', 'p', '2026-10-23T00:00:00Z');",
            )?;
            Ok(())
        })
        .unwrap();
    let t = store.subtree(&id("p"), 1000).unwrap().unwrap();
    assert_eq!(ids(&t.nodes), ["p", "q"]);
    assert_eq!(ids(&t.ancestors), ["q"]);
    assert_eq!(t.would_revoke, 2);
}

/// `issuance_records` finds the record that issued each lease (the one whose last lease it
/// is), only among the `root_token` and `exchange` records of the chain.
#[test]
fn issuance_records_pick_the_record_that_issued_each_lease() {
    let audit = SqliteAudit::open_in_memory().unwrap();
    let two = common::chain("user:mudit", ("l1", "l2"));
    let one = DelegationChain {
        hops: two.hops[..1].to_vec(),
        ..two.clone()
    };
    // A decision on the two-hop chain is not an issuance.
    audit
        .append(common::record_for(&two, 0, Decision::Allow))
        .unwrap();
    audit
        .append(common::record_for(&one, 1, Decision::Allow).with_kind(RecordKind::RootToken))
        .unwrap();
    audit
        .append(common::record_for(&two, 2, Decision::Allow).with_kind(RecordKind::Exchange))
        .unwrap();
    let got = audit
        .issuance_records("l1", &[&id("l1"), &id("l2"), &id("l3")])
        .unwrap();
    let by: Vec<_> = got
        .iter()
        .map(|e| {
            (
                e.record.leases.last().unwrap().0.as_str(),
                e.record.agents.last().unwrap().0.as_str(),
                e.seq,
            )
        })
        .collect();
    assert_eq!(by, [("l1", "agent:planner", 2), ("l2", "agent:coder", 3)]);
    assert!(audit
        .issuance_records("nope", &[&id("l1")])
        .unwrap()
        .is_empty());
}

// -- Revocation by selector (`LeaseStore::revoke_selected`, `POST /admin/leases/revoke`) --

fn ids_of(leases: &[LeaseId]) -> Vec<&str> {
    leases.iter().map(|l| l.0.as_str()).collect()
}

fn user(s: &str) -> LeaseSelector {
    LeaseSelector::Subject(s.into())
}

fn chain(s: &str) -> LeaseSelector {
    LeaseSelector::Chain(id(s))
}

/// [`tree`] for alice, every lease but `b` with its subject recorded (`b` stands for a lease
/// registered before subjects were kept); bob's chain `broot -> bchild`; and `legacy`, a root
/// with no subject.
fn two_users(store: &dyn TestStore) {
    tree(store);
    for l in ["root", "a", "a1", "a2", "a2x"] {
        store.record_subject(&id(l), "alice").unwrap();
    }
    let exp = t0() + Duration::hours(1);
    store.register(&id("broot"), None, exp).unwrap();
    store
        .register(&id("bchild"), Some(&id("broot")), exp)
        .unwrap();
    store.record_subject(&id("broot"), "bob").unwrap();
    store.record_subject(&id("bchild"), "bob").unwrap();
    store.register(&id("legacy"), None, exp).unwrap();
}

/// A SHA-256 thumbprint built at run time: 43 base64url characters.
fn thumbprint(seed: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 32])
}

/// `Holder::proves` (ADR-0033): a request proves a token's binding only with exactly that
/// member and thumbprint; a bearer token's `None` only by a request that proved nothing.
#[test]
fn a_holder_proves_exactly_its_tokens_cnf() {
    let (k, t) = (thumbprint(1), thumbprint(2));
    let jkt = attenuo_token::Confirmation::Jkt(k.clone());
    let x5t = attenuo_token::Confirmation::X5tS256(t.clone());
    let by_key = Holder {
        jkt: Some(&k),
        x5t_s256: None,
    };
    let by_cert = Holder {
        jkt: None,
        x5t_s256: Some(&t),
    };
    let crossed = Holder {
        jkt: None,
        x5t_s256: Some(&k),
    };
    assert!(Holder::NONE.proves(None));
    assert!(!Holder::NONE.proves(Some(&jkt)));
    assert!(!Holder::NONE.proves(Some(&x5t)));
    assert!(by_key.proves(Some(&jkt)));
    assert!(!by_key.proves(None));
    assert!(!by_key.proves(Some(&x5t)));
    assert!(by_cert.proves(Some(&x5t)));
    assert!(!by_cert.proves(Some(&jkt)));
    assert!(
        !crossed.proves(Some(&jkt)),
        "the member counts, not only the value"
    );
    let both = Holder {
        jkt: Some(&k),
        x5t_s256: Some(&t),
    };
    assert!(!both.proves(Some(&jkt)) && !both.proves(Some(&x5t)) && !both.proves(None));
}

/// A `lease_cnf` row that does not read back as a value `record_cnf` writes is a store fault,
/// never "bound to nothing": reading it as unbound would let a PEP's unsigned chain open an
/// unbound approval for a bound hop (ADR-0033).
#[test]
fn an_unreadable_lease_cnf_row_is_a_store_fault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let store = SqliteLeaseStore::open(&path).unwrap();
    tree(&store);
    store
        .record_cnf(
            &id("a"),
            Some(&attenuo_token::Confirmation::Jkt(thumbprint(1))),
        )
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let good = thumbprint(1);
    for (member, value) in [
        ("jwk", good.as_str()),
        ("jkt", "short"),
        ("x5t", good.as_str()),
        ("", good.as_str()),
    ] {
        conn.execute(
            "UPDATE lease_cnf SET member = ?1, thumbprint = ?2 WHERE id = 'a'",
            [member, value],
        )
        .unwrap();
        assert!(
            matches!(store.lease_cnf(&id("a")), Err(AuditError::Storage(_))),
            "{member} {value}: {:?}",
            store.lease_cnf(&id("a"))
        );
    }
    // The table refuses a member without a thumbprint.
    assert!(conn
        .execute("UPDATE lease_cnf SET thumbprint = NULL WHERE id = 'a'", [])
        .is_err());
}

/// A `lease_resources` row that does not read back as a non-empty list of strings is a store
/// fault, never "bound to no resource": reading it as unbound would let a PEP's chain of a
/// bound token be decided for any server (ADR-0032).
#[test]
fn an_unreadable_lease_resources_row_is_a_store_fault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let store = SqliteLeaseStore::open(&path).unwrap();
    tree(&store);
    store
        .record_resources(&id("a"), &["https://a.test/mcp/github".to_string()])
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    for bad in [
        "not json",
        "[]",
        "\"https://a.test/mcp/github\"",
        "[1]",
        "{}",
    ] {
        conn.execute(
            "UPDATE lease_resources SET resources = ?1 WHERE id = 'a'",
            [bad],
        )
        .unwrap();
        assert!(
            matches!(store.resources(&id("a")), Err(AuditError::Storage(_))),
            "{bad}: {:?}",
            store.resources(&id("a"))
        );
    }
}

/// More leases than one `IN (...)` query takes are answered in chunks.
#[test]
fn subjects_of_a_long_list_are_read_in_chunks() {
    for (name, store) in stores() {
        let exp = t0() + Duration::hours(1);
        let leases: Vec<LeaseId> = (0..150).map(|i| id(&format!("l{i:03}"))).collect();
        for (i, l) in leases.iter().enumerate() {
            store.register(l, None, exp).unwrap();
            if i % 3 != 0 {
                store.record_subject(l, &format!("user{}", i % 5)).unwrap();
            }
        }
        let refs: Vec<&LeaseId> = leases.iter().collect();
        let got = store.subjects(&refs).unwrap();
        assert_eq!(got.len(), 100, "{name}");
        assert_eq!(got[&id("l001")], "user1", "{name}");
        assert!(!got.contains_key(&id("l147")), "{name}");
        assert_eq!(got[&id("l149")], "user4", "{name}");
    }
}

/// An expired, unrevoked lease is matched: `POST /token/renew` could bring it back.
#[test]
fn expired_unrevoked_leases_are_matched() {
    for (name, store) in stores() {
        two_users(store.as_ref());
        let later = t0() + Duration::hours(2);
        assert!(!store.is_active(&id("broot"), later).unwrap());
        let out = store.revoke_selected(&user("bob"), "late", later).unwrap();
        assert_eq!(ids_of(&out.revoked), ["bchild", "broot"], "{name}");
        assert!(matches!(
            store.renew(&id("broot"), later + Duration::hours(1), later),
            Err(AuditError::LeaseRevoked(_))
        ));
    }
}

/// A chain id names the chain's first-hop lease: the whole tree under it goes, whether or not
/// subjects were recorded. A lease that has a parent is not a chain id, and an unknown id
/// matches nothing.
#[test]
fn revoke_by_chain_revokes_the_whole_chain_only() {
    for (name, store) in stores() {
        two_users(store.as_ref());
        assert_eq!(
            store.preview_selected(&chain("a")).unwrap(),
            Default::default(),
            "{name}: `a` has a parent"
        );
        assert_eq!(
            store.preview_selected(&chain("ghost")).unwrap(),
            Default::default(),
            "{name}"
        );
        let out = store
            .revoke_selected(&chain("root"), "chain", t0())
            .unwrap();
        assert_eq!(
            ids_of(&out.matched),
            ["a", "a1", "a2", "a2x", "b", "root"],
            "{name}"
        );
        assert_eq!(out.revoked, out.matched, "{name}");
        for l in ["broot", "bchild", "legacy"] {
            assert!(store.is_active(&id(l), t0()).unwrap(), "{name}: {l}");
        }
        // A lease without a subject is found by its chain.
        let legacy = store.revoke_selected(&chain("legacy"), "x", t0()).unwrap();
        assert_eq!(ids_of(&legacy.revoked), ["legacy"], "{name}");
    }
}

/// Part of a chain revoked earlier: the chain revocation takes the rest. A lease registered
/// under the revoked chain afterwards is refused, so a second chain revocation finds nothing.
/// A chain whose root is revoked but which still has an unrevoked lease under it (a file
/// written before the store refused such a register) gets that lease.
#[test]
fn revoke_by_chain_after_a_partial_revocation() {
    for (name, store) in stores() {
        tree(store.as_ref());
        assert_eq!(store.revoke(&id("a2"), "earlier", t0()).unwrap(), 2);
        let out = store.revoke_selected(&chain("root"), "rest", t0()).unwrap();
        assert_eq!(ids_of(&out.revoked), ["a", "a1", "b", "root"], "{name}");
        let late = store.register(&id("late"), Some(&id("b")), t0() + Duration::hours(1));
        assert!(
            matches!(&late, Err(AuditError::LeaseRevoked(l)) if l == "b"),
            "{name}: {late:?}"
        );
        let out = store.revoke_selected(&chain("root"), "late", t0()).unwrap();
        assert!(out.revoked.is_empty(), "{name}: {out:?}");
    }
    // The unrevoked lease under a revoked chain, as an older build could leave it.
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    tree(&store);
    store.revoke_selected(&chain("root"), "rest", t0()).unwrap();
    store
        .with_connection(|c| {
            c.execute(
                "INSERT INTO leases (id, parent, expires_at) VALUES ('late', 'b', ?1)",
                [(t0() + Duration::hours(1))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(store.is_active(&id("late"), t0()).unwrap());
    // A register under it is refused all the same: the walk goes past an unrevoked parent to
    // the revoked lease above it.
    let r = store.register(&id("later"), Some(&id("late")), t0() + Duration::hours(1));
    assert!(
        matches!(&r, Err(AuditError::LeaseRevoked(l)) if l == "b"),
        "{r:?}"
    );
    let out = store.revoke_selected(&chain("root"), "late", t0()).unwrap();
    assert_eq!(ids_of(&out.revoked), ["late"]);
}

/// A file store opened by an older server has no `lease_subjects` table: it is created at
/// open, and the leases registered before have no subject, so only a chain selector finds
/// them.
#[test]
fn sqlite_store_from_before_subjects_gains_the_table_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let s = SqliteLeaseStore::open(&path).unwrap();
        tree(&s);
        s.with_connection(|c| {
            // An older server's file: no table, no replay table (schema version 3), no anchor
            // table (version 5), no resources table (version 7), no cnf table (version 8), and
            // no schema version.
            c.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
                "DROP TABLE lease_subjects; DROP TABLE used_credentials; \
                 DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
                 PRAGMA user_version = 0;"),
            )?;
            Ok(())
        })
        .unwrap();
    }
    let s = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(s.subject(&id("root")).unwrap(), None);
    assert!(s
        .preview_selected(&user("alice"))
        .unwrap()
        .matched
        .is_empty());
    s.register(&id("new"), None, t0() + Duration::hours(1))
        .unwrap();
    s.record_subject(&id("new"), "alice").unwrap();
    let out = s.revoke_selected(&user("alice"), "x", t0()).unwrap();
    assert_eq!(ids_of(&out.revoked), ["new"]);
    let out = s.revoke_selected(&chain("root"), "x", t0()).unwrap();
    assert_eq!(out.revoked.len(), 6);
}

/// A selector revocation persists, and the subjects survive a reopen.
#[test]
fn sqlite_selector_revocation_persists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let s = SqliteLeaseStore::open(&path).unwrap();
        two_users(&s);
    }
    let s = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(s.subject(&id("broot")).unwrap().as_deref(), Some("bob"));
    s.revoke_selected(&user("bob"), "persist", t0()).unwrap();
    drop(s);
    let s = SqliteLeaseStore::open(&path).unwrap();
    let row = s.get(&id("bchild")).unwrap().unwrap();
    assert_eq!(row.revoked_at, Some(t0()));
    assert_eq!(row.revoke_reason.as_deref(), Some("persist"));
    assert!(s.is_active(&id("root"), t0()).unwrap());
}

fn session(s: &str) -> LeaseSelector {
    LeaseSelector::Session(s.into())
}

/// A session digest stand-in (the stores take any string; the proxy passes SHA-256 hex).
const S1: &str = "5e55101100000000000000000000000000000000000000000000000000000001";
const S2: &str = "5e55101100000000000000000000000000000000000000000000000000000002";

/// A session selector revokes the chain that opened the session, exactly as the chain id
/// would, and nothing else; an unknown session matches nothing; the preview agrees.
#[test]
fn revoke_by_session_revokes_the_chain_that_opened_it() {
    for (name, s) in stores() {
        two_users(s.as_ref());
        s.record_session(S1, "github", &id("root"), t0()).unwrap();
        assert!(
            s.preview_selected(&session(S2)).unwrap().matched.is_empty(),
            "{name}"
        );
        let preview = s.preview_selected(&session(S1)).unwrap();
        assert_eq!(
            preview,
            s.preview_selected(&chain("root")).unwrap(),
            "{name}"
        );
        assert_eq!(preview.revoked.len(), 6, "{name}");
        assert!(s.is_active(&id("a2x"), t0()).unwrap(), "{name}");

        let out = s.revoke_selected(&session(S1), "stolen", t0()).unwrap();
        assert_eq!(out, preview, "{name}");
        for l in ["root", "a", "a1", "a2", "a2x", "b"] {
            assert!(!s.is_active(&id(l), t0()).unwrap(), "{name} {l}");
        }
        for l in ["broot", "bchild", "legacy"] {
            assert!(s.is_active(&id(l), t0()).unwrap(), "{name} {l}");
        }
        let out = s.revoke_selected(&session(S1), "again", t0()).unwrap();
        assert!(out.revoked.is_empty(), "{name}");
        let out = s.revoke_selected(&session(S2), "x", t0()).unwrap();
        assert!(out.matched.is_empty(), "{name}");
    }
}

/// A session bound to two chains (through two upstreams) revokes both; one bound to a lease
/// with a parent matches nothing, as a chain selector would.
#[test]
fn a_session_bound_to_two_chains_revokes_both() {
    for (name, s) in stores() {
        two_users(s.as_ref());
        s.record_session(S1, "github", &id("root"), t0()).unwrap();
        s.record_session(S1, "fs", &id("broot"), t0()).unwrap();
        s.record_session(S2, "github", &id("a"), t0()).unwrap();
        assert!(
            s.preview_selected(&session(S2)).unwrap().matched.is_empty(),
            "{name}"
        );
        let out = s.revoke_selected(&session(S1), "x", t0()).unwrap();
        assert_eq!(out.revoked.len(), 8, "{name}");
        assert!(s.is_active(&id("legacy"), t0()).unwrap(), "{name}");
    }
}

/// A file store written before `lease_sessions` existed gains the table at open: nothing
/// matches a session until one is recorded, and then it does; bindings survive a reopen.
#[test]
fn sqlite_store_from_before_sessions_gains_the_table_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let s = SqliteLeaseStore::open(&path).unwrap();
        two_users(&s);
        s.with_connection(|c| {
            // An older server's file: no table, no replay table (schema version 3), no
            // subject issuer (version 4), no anchor table (version 5), no resources table
            // (version 7), no cnf table (version 8), and no schema version.
            c.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
                "DROP TABLE lease_sessions; DROP TABLE used_credentials; \
                 DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
                 ALTER TABLE lease_subjects DROP COLUMN issuer; PRAGMA user_version = 0;"),
            )?;
            Ok(())
        })
        .unwrap();
    }
    {
        let s = SqliteLeaseStore::open(&path).unwrap();
        assert_eq!(s.sessions(S1).unwrap(), Vec::new());
        assert!(s.preview_selected(&session(S1)).unwrap().matched.is_empty());
        assert!(s.record_session(S1, "github", &id("broot"), t0()).unwrap());
    }
    let s = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(s.sessions(S1).unwrap()[0].chain_id, id("broot"));
    assert!(!s.record_session(S1, "github", &id("root"), t0()).unwrap());
    let out = s.revoke_selected(&session(S1), "x", t0()).unwrap();
    assert_eq!(ids_of(&out.revoked), ["bchild", "broot"]);
}

/// The default `[leases] session_retention_seconds`: a day.
const GRACE: Duration = Duration::hours(24);

/// Run `prune_sessions` passes of `batch` until one wraps; the total pruned.
fn prune_all(s: &dyn TestStore, now: time::OffsetDateTime, batch: usize) -> u64 {
    let mut pruned = 0;
    for _ in 0..10_000 {
        let pass = s.prune_sessions(&common::dt(), now, GRACE, batch).unwrap();
        assert!(pass.examined <= batch as u64 && pass.pruned <= pass.examined);
        pruned += pass.pruned;
        if pass.wrapped {
            return pruned;
        }
    }
    panic!("no pass wrapped");
}

/// A binding whose chain's root lease the store does not know (a store that lost the row) is
/// pruned: an unknown lease is inactive.
#[test]
fn a_session_of_an_unknown_chain_is_pruned() {
    let s = SqliteLeaseStore::open_in_memory().unwrap();
    two_users(&s);
    s.record_session(S1, "github", &id("legacy"), t0()).unwrap();
    s.with_connection(|c| {
        c.execute("DELETE FROM leases WHERE id = 'legacy'", [])?;
        Ok(())
    })
    .unwrap();
    assert_eq!(prune_all(&s, t0(), 10), 1);
    assert_eq!(s.sessions(S1).unwrap(), Vec::new());
}

/// The default `[leases] retention_seconds`: a week.
const RETAIN: Duration = Duration::weeks(1);

/// Run `prune_leases` passes of `batch` until one wraps; the total pruned.
fn prune_leases_all(s: &dyn TestStore, now: time::OffsetDateTime, batch: usize) -> u64 {
    let mut pruned = 0;
    for _ in 0..10_000 {
        let pass = s.prune_leases(&common::dt(), now, RETAIN, batch).unwrap();
        assert!(pass.examined <= batch as u64, "{pass:?}");
        pruned += pass.pruned;
        if pass.wrapped {
            return pruned;
        }
    }
    panic!("no pass wrapped");
}

/// Which of `leases` the store still knows.
fn known(s: &dyn TestStore, leases: &[&str]) -> Vec<String> {
    let ids: Vec<LeaseId> = leases.iter().map(|l| id(l)).collect();
    let refs: Vec<&LeaseId> = ids.iter().collect();
    let status = s.check_all(&refs, t0()).unwrap();
    leases
        .iter()
        .filter(|l| !status.unknown.contains(&id(l)))
        .map(|l| l.to_string())
        .collect()
}

const ALICE: &[&str] = &["root", "a", "a1", "a2", "a2x", "b"];

/// Retention of the lease registry, chain by chain (a chain being a root lease and everything
/// delegated from it): a live chain is kept; a revoked chain is kept for the retention after
/// its revocation and pruned past it; an expired chain likewise from its expiry, and a renewal
/// inside the grace period moves the start of the grace period; a chain with one descendant
/// still live is kept whole, root included. A pruned chain goes with its subjects, bindings,
/// session bindings and hop limits, and reads as unknown everywhere.
#[test]
fn lease_trees_are_pruned_only_once_every_lease_ended() {
    for (name, s) in stores() {
        let s = s.as_ref();
        two_users(s);
        s.bind(&id("bchild"), "digest").unwrap();
        s.record_session(S1, "github", &id("broot"), t0()).unwrap();
        s.record_hop_limits(&id("bchild"), &[]).unwrap();
        assert_eq!(s.hop_limits(&id("bchild")).unwrap(), Some(vec![]), "{name}");
        let exp = t0() + Duration::hours(1);

        // Everything live: nothing to prune.
        assert_eq!(prune_leases_all(s, t0(), 100), 0, "{name}");

        // bob's chain revoked at t0: kept for the retention, pruned past it.
        s.revoke(&id("broot"), "done", t0()).unwrap();
        // alice's `a` subtree revoked, `b` renewed far ahead; the root will expire at `exp`.
        s.revoke(&id("a"), "done", t0()).unwrap();
        s.renew(&id("b"), exp + Duration::weeks(10), t0()).unwrap();
        assert_eq!(prune_leases_all(s, t0() + RETAIN, 100), 0, "{name}");
        assert_eq!(known(s, &["broot", "bchild"]).len(), 2, "{name}");

        let past = exp + RETAIN + Duration::seconds(1);
        // legacy expired at `exp`: renewed inside its grace period, so kept.
        s.renew(&id("legacy"), exp + Duration::hours(2), exp + RETAIN)
            .unwrap();
        assert_eq!(prune_leases_all(s, past, 100), 2, "{name}: bob's chain");
        assert!(known(s, &["broot", "bchild"]).is_empty(), "{name}");
        assert_eq!(known(s, &["legacy"]), ["legacy"], "{name}: renewed in time");
        // alice's root expired past the grace period and `a` is revoked, but `b` is live:
        // the whole tree stays, so `b` never loses its parent.
        assert_eq!(known(s, ALICE), ALICE, "{name}: one live descendant");
        assert_eq!(s.subject(&id("root")).unwrap().as_deref(), Some("alice"));

        // bob's chain went with everything keyed by it.
        assert_eq!(s.subject(&id("broot")).unwrap(), None, "{name}");
        assert_eq!(s.binding(&id("bchild")).unwrap(), None, "{name}");
        assert_eq!(s.sessions(S1).unwrap(), Vec::new(), "{name}");
        assert_eq!(s.hop_limits(&id("bchild")).unwrap(), None, "{name}");
        let status = s.check_all(&[&id("broot"), &id("bchild")], past).unwrap();
        assert_eq!(status.unknown, [id("broot"), id("bchild")], "{name}");
        assert!(!status.active);
        assert!(matches!(
            s.renew(&id("broot"), past + Duration::hours(1), past),
            Err(AuditError::UnknownLease(_))
        ));
        assert_eq!(
            s.preview_selected(&LeaseSelector::Subject("bob".into()))
                .unwrap(),
            Default::default(),
            "{name}: revoke-by-user no longer lists it"
        );
        assert_eq!(
            s.preview_selected(&chain("broot")).unwrap(),
            Default::default(),
            "{name}"
        );

        // Once `b` has been expired for longer than the grace period too, alice's tree goes
        // whole; legacy, expired at `exp + 2 h`, goes once its own grace period is over.
        let later = exp + Duration::weeks(10) + RETAIN + Duration::seconds(1);
        assert_eq!(prune_leases_all(s, later, 100), 7, "{name}");
        assert!(known(s, ALICE).is_empty(), "{name}");
        assert!(known(s, &["legacy"]).is_empty(), "{name}");
        assert_eq!(
            s.preview_selected(&LeaseSelector::Subject("alice".into()))
                .unwrap(),
            Default::default(),
            "{name}"
        );
        assert_eq!(prune_leases_all(s, later, 100), 0, "{name}");
    }
}

/// The grace period of a revoked lease runs from its revocation, not from its expiry: an
/// expired lease that a user-wide revocation reaches later was renewable until then.
#[test]
fn a_late_revocation_restarts_the_grace_period() {
    for (name, s) in stores() {
        let s = s.as_ref();
        let exp = t0() + Duration::hours(1);
        s.register(&id("r"), None, exp).unwrap();
        s.record_subject(&id("r"), "carol").unwrap();
        let revoked_at = exp + RETAIN - Duration::hours(1);
        let out = s
            .revoke_selected(&LeaseSelector::Subject("carol".into()), "x", revoked_at)
            .unwrap();
        assert_eq!(ids_of(&out.revoked), ["r"], "{name}");
        assert_eq!(
            prune_leases_all(s, exp + RETAIN + Duration::seconds(1), 10),
            0,
            "{name}"
        );
        assert_eq!(
            prune_leases_all(s, revoked_at + RETAIN + Duration::seconds(1), 10),
            1,
            "{name}"
        );
    }
}

/// A lease whose parent row is gone (a store that lost rows) is the top of its own tree: it
/// is pruned once it and its descendants ended, and kept while any is live. Its token was
/// refused all along, since the chain names the missing parent.
#[test]
fn a_lease_whose_parent_is_gone_is_pruned_as_its_own_tree() {
    let s = SqliteLeaseStore::open_in_memory().unwrap();
    tree(&s);
    s.with_connection(|c| {
        c.execute("DELETE FROM leases WHERE id = 'a'", [])?;
        Ok(())
    })
    .unwrap();
    let past = t0() + Duration::hours(1) + RETAIN + Duration::seconds(1);
    s.renew(&id("a2x"), past + Duration::hours(1), t0())
        .unwrap();
    // root and b form one tree, a1 one, a2 > a2x another (a2x live).
    assert_eq!(prune_leases_all(&s, past, 100), 3);
    assert_eq!(known(&s, &["root", "b", "a1", "a2", "a2x"]), ["a2", "a2x"]);
    assert_eq!(
        prune_leases_all(
            &s,
            past + Duration::hours(1) + RETAIN + Duration::seconds(1),
            100
        ),
        2
    );
}

/// A wide run: `w` with ten children `w-c0`..`w-c9`, each with ten children
/// `w-cN-g0`..`w-cN-g9` (111 leases), all expiring an hour after t0; the root's subject and
/// a session binding, a child's binding, a grandchild's hop limits. Next to it a live run
/// `live` > `live-c`. Returns every lease of the wide run, the root first.
fn wide_run(s: &dyn TestStore) -> Vec<String> {
    let exp = t0() + Duration::hours(1);
    let mut all = vec!["w".to_string()];
    s.register(&id("w"), None, exp).unwrap();
    for c in 0..10 {
        let child = format!("w-c{c}");
        s.register(&id(&child), Some(&id("w")), exp).unwrap();
        all.push(child.clone());
        for g in 0..10 {
            let grandchild = format!("{child}-g{g}");
            s.register(&id(&grandchild), Some(&id(&child)), exp)
                .unwrap();
            all.push(grandchild);
        }
    }
    s.record_subject(&id("w"), "wendy").unwrap();
    s.record_session(S1, "github", &id("w"), t0()).unwrap();
    s.bind(&id("w-c3"), "digest").unwrap();
    s.record_hop_limits(&id("w-c3-g3"), &[]).unwrap();
    let far = exp + Duration::weeks(10);
    s.register(&id("live"), None, far).unwrap();
    s.register(&id("live-c"), Some(&id("live")), far).unwrap();
    all
}

fn strs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}

/// What a lease check of the wide run sees between passes. No lease of it is active and no
/// chain of it is; every lease still there has its parent row (children go first); the root
/// is there as long as any lease of the run is. Returns how many leases of the run are left.
fn wide_run_is_consistent(
    name: &str,
    s: &dyn TestStore,
    all: &[String],
    now: time::OffsetDateTime,
) -> usize {
    let left = known(s, &strs(all));
    for lease in &left {
        if let Some((parent, _)) = lease.rsplit_once('-') {
            assert!(
                left.iter().any(|l| l == parent),
                "{name}: {lease} left without {parent}"
            );
        }
        assert!(!s.is_active(&id(lease), now).unwrap(), "{name}: {lease}");
    }
    if !left.is_empty() {
        assert!(left.iter().any(|l| l == "w"), "{name}: root went first");
    }
    for c in 0..10 {
        for g in 0..10 {
            let chain = [id("w"), id(&format!("w-c{c}")), id(&format!("w-c{c}-g{g}"))];
            let status = s.check_all(&chain.iter().collect::<Vec<_>>(), now).unwrap();
            assert!(!status.active, "{name}: {chain:?}");
        }
    }
    left.len()
}

/// A run wider than a pass is walked whole before anything of it goes, then deleted over
/// several passes, children before parents and the root last. A pass never touches more
/// than its batch of lease rows (window, walk and deletes together), no lease of the run is
/// ever live, none is ever left without its parent row, and the run goes with everything
/// keyed by it, while the live run next to it stays.
#[test]
fn a_wide_run_is_pruned_over_several_passes_never_partly_live() {
    for (name, s) in stores() {
        let s = s.as_ref();
        let all = wide_run(s);
        s.revoke(&id("w"), "done", t0()).unwrap();
        let now = t0() + RETAIN + Duration::seconds(1);
        let mut passes: Vec<LeasePrune> = Vec::new();
        let mut walked_before_delete = 0;
        loop {
            let pass = s.prune_leases(&common::dt(), now, RETAIN, 7).unwrap();
            assert!(
                pass.examined + pass.walked + pass.pruned <= 7,
                "{name}: {pass:?}"
            );
            if passes.iter().all(|p| p.pruned == 0) {
                walked_before_delete += pass.walked;
            }
            passes.push(pass);
            let left = wide_run_is_consistent(name, s, &all, now);
            let pruned: u64 = passes.iter().map(|p| p.pruned).sum();
            assert_eq!(left as u64 + pruned, 111, "{name}");
            if pass.wrapped {
                break;
            }
        }
        let deleting = passes.iter().filter(|p| p.pruned > 0).count();
        assert!(deleting >= 16, "{name}: {deleting} deleting passes");
        assert_eq!(walked_before_delete, 110, "{name}: walked whole first");
        assert_eq!(passes.iter().map(|p| p.pruned).sum::<u64>(), 111, "{name}");
        assert_eq!(known(s, &["live", "live-c"]).len(), 2, "{name}");
        assert_eq!(s.subject(&id("w")).unwrap(), None, "{name}");
        assert_eq!(s.sessions(S1).unwrap(), Vec::new(), "{name}");
        assert_eq!(s.binding(&id("w-c3")).unwrap(), None, "{name}");
        assert_eq!(s.hop_limits(&id("w-c3-g3")).unwrap(), None, "{name}");
        assert_eq!(prune_leases_all(s, now, 7), 0, "{name}");
    }
}

/// Passes of 7 until one deletes something (`true`) or the sweep wraps without (`false`).
fn prune_until_deleting(s: &dyn TestStore, now: time::OffsetDateTime) -> bool {
    for _ in 0..1000 {
        let pass = s.prune_leases(&common::dt(), now, RETAIN, 7).unwrap();
        if pass.pruned > 0 {
            return true;
        }
        if pass.wrapped {
            return false;
        }
    }
    panic!("no pass deleted or wrapped");
}

/// The first pass that walks part of the wide run (and deletes nothing).
fn start_walk(name: &str, s: &dyn TestStore, now: time::OffsetDateTime) {
    for _ in 0..10 {
        let pass = s.prune_leases(&common::dt(), now, RETAIN, 7).unwrap();
        assert_eq!(pass.pruned, 0, "{name}");
        if pass.walked > 0 {
            return;
        }
    }
    panic!("{name}: no walk");
}

/// Writes between the passes of a wide run's walk abandon it, so the run is decided again as
/// one transaction would decide it: a late revocation of a lease already walked restarts the
/// grace period, a renewal keeps the run, and a child registered under a walked lease goes
/// with the run rather than being left behind. Nothing of the run is deleted meanwhile.
#[test]
fn writes_during_a_wide_runs_walk_keep_it_whole() {
    let exp = t0() + Duration::hours(1);
    let now = exp + RETAIN + Duration::seconds(1);
    for (name, s) in stores() {
        let s = s.as_ref();
        let all = wide_run(s);
        // Expired, never revoked.
        start_walk(name, s, now);
        s.revoke(&id("w-c0"), "late", now).unwrap();
        assert!(!prune_until_deleting(s, now), "{name}: late revocation");
        assert_eq!(wide_run_is_consistent(name, s, &all, now), 111, "{name}");
        // Past the restarted grace period the run goes whole.
        let later = now + RETAIN + Duration::seconds(1);
        assert_eq!(prune_leases_all(s, later, 7), 111, "{name}");
    }
    for (name, s) in stores() {
        let s = s.as_ref();
        let all = wide_run(s);
        start_walk(name, s, now);
        s.renew(&id("w"), now + Duration::minutes(5), now).unwrap();
        assert!(!prune_until_deleting(s, now), "{name}: renewal");
        let after = now + Duration::minutes(10);
        assert_eq!(wide_run_is_consistent(name, s, &all, after), 111, "{name}");
        assert!(s.is_active(&id("w"), now).unwrap(), "{name}");
    }
    for (name, s) in stores() {
        let s = s.as_ref();
        let mut all = wide_run(s);
        start_walk(name, s, now);
        // A child of the root, registered already ended, after the root was walked.
        s.register(&id("w-late"), Some(&id("w")), exp).unwrap();
        all.push("w-late".into());
        let mut pruned = 0;
        for _ in 0..1000 {
            let pass = s.prune_leases(&common::dt(), now, RETAIN, 7).unwrap();
            pruned += pass.pruned;
            if pass.wrapped && pruned > 0 {
                break;
            }
        }
        assert_eq!(pruned, 112, "{name}: the late child went with the run");
        assert!(known(s, &strs(&all)).is_empty(), "{name}");
    }
}

/// The SQLite register reads the ancestors and inserts the lease in one `BEGIN IMMEDIATE`
/// transaction. Another handle holds the write lock and revokes the parent; the register
/// waits for that lock and must then see the revocation: refused, and no child row. With the
/// read before the transaction, or in a deferred one, the register reads the old parent and
/// either inserts the child or fails with a busy error.
#[test]
fn sqlite_register_waits_for_a_revocation_in_flight_and_sees_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let store = std::sync::Arc::new(SqliteLeaseStore::open(&path).unwrap());
    let exp = t0() + Duration::hours(1);
    store.register(&id("parent"), None, exp).unwrap();

    let mut raw = rusqlite::Connection::open(&path).unwrap();
    let tx = raw
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute(
        "UPDATE leases SET revoked_at = '2026-10-23T00:00:00Z', revoke_reason = 'race' \
         WHERE id = 'parent'",
        [],
    )
    .unwrap();

    let (started, on_start) = std::sync::mpsc::channel();
    store.before_next_register(move || started.send(()).unwrap());
    let registering = std::sync::Arc::clone(&store);
    let child =
        std::thread::spawn(move || registering.register(&id("child"), Some(&id("parent")), exp));
    on_start
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("register started");
    // Give the register time to reach the write lock and wait on it (its busy timeout is
    // seconds, far longer than this).
    std::thread::sleep(std::time::Duration::from_millis(300));
    if child.is_finished() {
        panic!(
            "the register did not wait for the write lock: {:?}",
            child.join().unwrap()
        );
    }
    tx.commit().unwrap();

    let answer = child.join().unwrap();
    assert!(
        matches!(&answer, Err(AuditError::LeaseRevoked(p)) if p == "parent"),
        "{answer:?}"
    );
    let rows: i64 = raw
        .query_row("SELECT count(*) FROM leases WHERE id = 'child'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0, "no child row");
}

// -- Issuing a lease with its records in one write (`LeaseRegistry::register_issued`) --

/// A root (or a child of `parent`) issued for `subject`, with a DPoP key and one resource.
fn issued_for(lease: &str, parent: Option<&str>, subject: &str) -> IssuedLease {
    IssuedLease::new(
        id(lease),
        parent.map(id),
        t0() + Duration::hours(1),
        format!("d-{lease}"),
        "https://idp.example",
        subject,
    )
    .with_resources(vec!["https://mcp.example/github".into()])
    .with_cnf(Some(attenuo_token::Confirmation::Jkt(thumbprint(1))))
}

/// Nothing of `lease` is in `s`: no row and no record.
fn nothing_of(s: &dyn LeaseRegistry, lease: &str, name: &str) {
    let l = id(lease);
    assert_eq!(
        s.check_all(&[&l], t0()).unwrap().unknown,
        vec![l.clone()],
        "{name}: no row"
    );
    assert_eq!(s.binding(&l).unwrap(), None, "{name}");
    assert!(s.resources(&l).unwrap().is_empty(), "{name}");
    assert_eq!(s.lease_cnf(&l).unwrap(), LeaseCnf::Unrecorded, "{name}");
    assert_eq!(s.subject(&l).unwrap(), None, "{name}");
    assert_eq!(s.originating_user(&l).unwrap(), None, "{name}");
}

/// What a revocation started on another thread answered.
type Answer = std::sync::mpsc::Receiver<Result<attenuo_audit::SelectorRevocation, AuditError>>;

/// Start `revoke` on a thread of its own and return where its answer arrives. Nothing waits
/// for it here: the caller holds the store's write lock and the thread must queue behind it.
fn revoke_on_a_thread(
    revoke: impl FnOnce() -> Result<attenuo_audit::SelectorRevocation, AuditError> + Send + 'static,
) -> Answer {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(revoke()).unwrap());
    rx
}

fn answer_of(rx: &std::sync::Mutex<Option<Answer>>) -> attenuo_audit::SelectorRevocation {
    rx.lock()
        .unwrap()
        .take()
        .expect("the hook ran")
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the revocation answered")
        .unwrap()
}

/// SQLite on a file, two handles. A revocation by user (and one by chain) is started on the
/// second handle while the first is inside `register_issued` of a new root for that user,
/// after the lease row and before its subject. The hook fixes when the revocation starts, not
/// when it runs: the reads the hook makes on the second handle are what is deterministic (the
/// lease is not visible before the commit). The revocation then waits for the issue, finds
/// the root by its subject and revokes it; a store that wrote the subject later would let it
/// in between only sometimes. `every_record_is_written_before_the_issue_commits` checks the
/// records themselves, every run.
#[test]
fn sqlite_a_revocation_during_an_issue_finds_the_new_root() {
    for selector in [user("alice"), chain("root")] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leases.sqlite");
        let a = SqliteLeaseStore::open(&path).unwrap();
        let b = std::sync::Arc::new(SqliteLeaseStore::open(&path).unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let answer = std::sync::Arc::new(std::sync::Mutex::new(None));
        {
            let (b, seen, answer, selector) =
                (b.clone(), seen.clone(), answer.clone(), selector.clone());
            a.in_next_issue(move || {
                // What another handle can read now: the lease, its subject, a preview.
                let root = id("root");
                let known = b.check_all(&[&root], t0())?.unknown.is_empty();
                let subject = b.subject(&root)?;
                let previewed = b.preview_selected(&selector)?.matched;
                *seen.lock().unwrap() = Some((known, subject, previewed));
                let b = b.clone();
                *answer.lock().unwrap() = Some(revoke_on_a_thread(move || {
                    b.revoke_selected(&selector, "incident", t0())
                }));
                Ok(())
            });
        }
        a.register_issued(&issued_for("root", None, "alice"))
            .unwrap();
        let (known, subject, previewed) = seen.lock().unwrap().take().expect("the hook ran");
        assert!(
            !known && subject.is_none() && previewed.is_empty(),
            "{selector:?}: another handle saw part of an issue in flight: known {known}, \
             subject {subject:?}, preview {previewed:?}"
        );
        let out = answer_of(&answer);
        assert_eq!(out.matched, vec![id("root")], "{selector:?}");
        for s in [&a, &*b] {
            assert!(!s.is_active(&id("root"), t0()).unwrap(), "{selector:?}");
        }
    }
}

/// The memory store: a revocation by user started while `register_issued` of a new root
/// holds the store's locks (after the lease row, before its subject) queues behind it, then
/// finds the root by its subject and revokes it. When the revocation runs is up to the
/// scheduler, so this catches a store that lets go of its locks before the records only in
/// some rounds (200 of them); `every_record_is_written_before_the_issue_commits` is the
/// deterministic check.
#[test]
fn memory_a_revocation_by_user_during_an_issue_finds_the_new_root() {
    let store = std::sync::Arc::new(MemoryLeaseStore::new());
    for round in 0..200 {
        let subject = format!("user{round}");
        let root = format!("root{round}");
        let answer = std::sync::Arc::new(std::sync::Mutex::new(None));
        {
            let (s, answer, subject) = (store.clone(), answer.clone(), subject.clone());
            store.in_next_issue(move || {
                *answer.lock().unwrap() = Some(revoke_on_a_thread(move || {
                    s.revoke_selected(&user(&subject), "incident", t0())
                }));
                Ok(())
            });
        }
        store
            .register_issued(&issued_for(&root, None, &subject))
            .unwrap();
        let out = answer_of(&answer);
        assert_eq!(out.matched, vec![id(&root)], "round {round}");
        assert!(!store.is_active(&id(&root), t0()).unwrap(), "round {round}");
    }
}

/// The other order: a revocation by user that commits before the issue of a new root for
/// that user starts (the register hook runs it before the issue takes any lock). It revokes
/// the user's older root and does not cover the new one, which is a grant made after it, as
/// the docs say (a user's next root token is stopped at the IdP). The new root is live with
/// its subject, so the next revocation by user takes it.
#[test]
fn sqlite_a_revocation_by_user_before_an_issue_leaves_the_new_root_to_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let a = SqliteLeaseStore::open(&path).unwrap();
    let b = std::sync::Arc::new(SqliteLeaseStore::open(&path).unwrap());
    a.register_issued(&issued_for("old", None, "alice"))
        .unwrap();
    let first = std::sync::Arc::new(std::sync::Mutex::new(None));
    {
        let (b, first) = (b.clone(), first.clone());
        a.before_next_register(move || {
            *first.lock().unwrap() = Some(b.revoke_selected(&user("alice"), "incident", t0()));
        });
    }
    a.register_issued(&issued_for("new", None, "alice"))
        .unwrap();
    let first = first.lock().unwrap().take().expect("the hook ran").unwrap();
    assert_eq!(first.matched, vec![id("old")]);
    assert!(a.is_active(&id("new"), t0()).unwrap());
    assert_eq!(b.subject(&id("new")).unwrap().as_deref(), Some("alice"));
    let next = b.revoke_selected(&user("alice"), "again", t0()).unwrap();
    assert_eq!(next.matched, vec![id("new")]);
}

/// An error after the lease row is written, or after every record just before the commit
/// (injected by the hooks), leaves nothing of the issue: no row, no record, on every store.
#[test]
fn an_error_after_the_lease_row_leaves_nothing_of_the_issue() {
    let dir = tempfile::tempdir().unwrap();
    let file = SqliteLeaseStore::open(dir.path().join("leases.sqlite")).unwrap();
    let in_memory = SqliteLeaseStore::open_in_memory().unwrap();
    let memory = MemoryLeaseStore::new();
    type Hook = Box<dyn FnOnce() -> Result<(), AuditError> + Send>;
    /// Set the hook after the lease row (`false`) or before the commit (`true`).
    type SetHook<'a> = &'a dyn Fn(bool, Hook);
    let backends: [(&str, &dyn LeaseRegistry, SetHook); 3] = [
        ("sqlite", &file, &|late: bool, h: Hook| {
            if late {
                file.before_next_issue_commit(move |_| h())
            } else {
                file.in_next_issue(h)
            }
        }),
        ("sqlite-memory", &in_memory, &|late: bool, h: Hook| {
            if late {
                in_memory.before_next_issue_commit(move |_| h())
            } else {
                in_memory.in_next_issue(h)
            }
        }),
        ("memory", &memory, &|late: bool, h: Hook| {
            if late {
                memory.before_next_issue_commit(move |_| h())
            } else {
                memory.in_next_issue(h)
            }
        }),
    ];
    let injected = || -> Hook { Box::new(|| Err(AuditError::Storage("injected".into()))) };
    for (name, s, hook) in backends {
        s.register_issued(&issued_for("p", None, "alice")).unwrap();
        for late in [false, true] {
            hook(late, injected());
            let answer = s.register_issued(&issued_for("c", Some("p"), "alice"));
            assert!(
                matches!(&answer, Err(AuditError::Storage(m)) if m == "injected"),
                "{name} {late}: {answer:?}"
            );
            nothing_of(s, "c", name);
            assert_eq!(
                s.preview_selected(&user("alice")).unwrap().matched,
                vec![id("p")],
                "{name} {late}"
            );
        }
        // The hooks ran once: the next issue goes through whole.
        s.register_issued(&issued_for("c", Some("p"), "alice"))
            .unwrap();
        assert_eq!(s.subject(&id("c")).unwrap().as_deref(), Some("alice"));
    }
}

/// Every record of an issue is written inside the issue's one transaction (SQLite) or lock
/// hold (memory): read through the issue's own transaction just before its `COMMIT`, or from
/// the maps just before the locks go, the lease has its row, binding, resources, `cnf` and
/// user, exactly as given. A store that wrote any of them after the commit, or after letting
/// go of its locks, fails this on every run, whatever the scheduler does. A root and a child,
/// one with a bound token and resources, one bearer token with none.
#[test]
fn every_record_is_written_before_the_issue_commits() {
    let dir = tempfile::tempdir().unwrap();
    let file = SqliteLeaseStore::open(dir.path().join("leases.sqlite")).unwrap();
    let in_memory = SqliteLeaseStore::open_in_memory().unwrap();
    let memory = MemoryLeaseStore::new();
    type Probe = Box<dyn FnOnce(&IssuedRecords) -> Result<(), AuditError> + Send>;
    type SetProbe<'a> = &'a dyn Fn(Probe);
    let backends: [(&str, &dyn LeaseRegistry, SetProbe); 3] = [
        ("sqlite", &file, &|p: Probe| {
            file.before_next_issue_commit(p)
        }),
        ("sqlite-memory", &in_memory, &|p: Probe| {
            in_memory.before_next_issue_commit(p)
        }),
        ("memory", &memory, &|p: Probe| {
            memory.before_next_issue_commit(p)
        }),
    ];
    let root = issued_for("root", None, "alice");
    let child = IssuedLease::new(
        id("child"),
        Some(id("root")),
        t0() + Duration::minutes(30),
        "d-child",
        "https://idp.example",
        "alice",
    );
    for (name, s, probe) in backends {
        for issued in [&root, &child] {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
            let slot = seen.clone();
            probe(Box::new(move |records| {
                *slot.lock().unwrap() = Some(records.clone());
                Ok(())
            }));
            s.register_issued(issued).unwrap();
            let seen = seen.lock().unwrap().take().expect("the hook ran");
            assert_eq!(
                seen,
                IssuedRecords::of(issued),
                "{name} {}: what the issue held before it committed",
                issued.lease.0
            );
        }
    }
}

/// The SQLite issue takes the write lock with its `BEGIN` (`BEGIN IMMEDIATE`), before it reads
/// the ancestors: right after the `BEGIN`, another connection on the file cannot start a
/// write. With a deferred `BEGIN` it could, and the ancestor read would see a state another
/// writer then changes before this one writes.
#[test]
fn sqlite_an_issue_holds_the_write_lock_from_its_begin() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let store = SqliteLeaseStore::open(&path).unwrap();
    let answer = std::sync::Arc::new(std::sync::Mutex::new(None));
    {
        let (path, answer) = (path.clone(), answer.clone());
        store.after_next_issue_begin(move || {
            let raw = rusqlite::Connection::open(&path).unwrap();
            raw.busy_timeout(std::time::Duration::ZERO).unwrap();
            let begun = raw.execute_batch("BEGIN IMMEDIATE");
            if begun.is_ok() {
                raw.execute_batch("ROLLBACK").unwrap();
            }
            *answer.lock().unwrap() = Some(begun.map_err(|e| e.to_string()));
            Ok(())
        });
    }
    store
        .register_issued(&issued_for("root", None, "alice"))
        .unwrap();
    let begun = answer.lock().unwrap().take().expect("the hook ran");
    assert!(
        matches!(&begun, Err(e) if e.contains("locked") || e.contains("busy")),
        "another connection began a write while the issue was open: {begun:?}"
    );
}

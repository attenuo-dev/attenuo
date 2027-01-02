//! Pending approvals in the lease store (ADR-0009): created bound to a lease and a call hash,
//! granted or declined once, consumed once, and unusable once the lease is revoked or the
//! approval has expired. The behaviour every backend shares is asserted once per backend in
//! the conformance suite (`tests/conformance/`); these are the rest, most against both stores.

mod common;

use attenuo_audit::{
    Approval, ApprovalLabel, ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditError,
    MemoryLeaseStore, SqliteLeaseStore, MAX_PENDING_APPROVALS_PER_RUN,
};
use attenuo_core::{LeaseId, UntrustedArg, UntrustedKind};
use common::{chain, t0, TestStore};
use serde_json::json;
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

/// `l1` (root) and `l2` (the calling hop), both live for an hour after t0.
fn leases(store: &dyn TestStore) {
    let exp = t0() + Duration::hours(1);
    store.register(&id("l1"), None, exp).unwrap();
    store.register(&id("l2"), Some(&id("l1")), exp).unwrap();
}

fn pending(n: u32, call_hash: &str, ttl: Duration) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("l1"),
        lease: id("l2"),
        call_hash: call_hash.into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![ApprovalLabel {
            source: "github/read_web".into(),
            seq: 3,
        }],
        untrusted_args: vec![UntrustedArg {
            arg: "repo".into(),
            seq: Some(3),
            kind: UntrustedKind::Leaf,
        }],
        untrusted_args_left_out: 2,
        index_incomplete: true,
        decision_id: "d-gated".into(),
        chain: chain("alice", ("l1", "l2")),
        created_at: t0(),
        expires_at: t0() + ttl,
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

trait WithX5t {
    fn with_x5t(self, x5t: &str) -> Self;
}

impl WithX5t for Approval {
    fn with_x5t(mut self, x5t: &str) -> Self {
        self.x5t_s256 = Some(x5t.into());
        self
    }
}

fn user() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

#[test]
fn approvals_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    let a = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        leases(&store);
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        store
            .decide_approval(
                &a.id,
                true,
                &Approver {
                    subject: "urn:attenuo:admin".into(),
                    method: ApprovalMethod::AdminToken,
                },
                t0(),
            )
            .unwrap()
    };
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.approval(&a.id).unwrap().unwrap(), a);
    assert_eq!(a.approver.unwrap().method.by(), "operator");
}

/// ADR-0027: an approval asked for by a request that proved a certificate (or a DPoP key) is
/// consumed by the identical retry only when the retry proves the same one. A retry without
/// it, or with another, gets `OtherHolder` and consumes nothing; the rightful holder still
/// can afterwards. An unbound approval is consumable by any holder, as before. Each binding
/// asks for its own approval: a repeat of the gated call with another binding does not join
/// a waiting approval.
#[test]
fn an_identical_retry_consumes_only_its_holders_approval_adr0027() {
    use attenuo_audit::{ApprovalTake, Holder};
    let cert_a = Holder {
        jkt: None,
        x5t_s256: Some("cert-a"),
    };
    for (name, store) in stores() {
        let store = store.as_ref();
        leases(store);
        let take_as = |holder: Holder<'_>, d: &str, now| {
            store
                .take_approval(&id("l1"), &id("l2"), "h1", holder, d, now)
                .unwrap()
        };
        let mut bound = pending(1, "h1", Duration::seconds(120));
        bound.x5t_s256 = Some("cert-a".into());
        let (a, created) = store.create_approval(&bound).unwrap();
        assert!(created, "{name}");
        assert_eq!(
            store.approval(&a.id).unwrap().unwrap().x5t_s256.as_deref(),
            Some("cert-a"),
            "{name}: x5t round trip"
        );
        // The same call with the same certificate joins it; with none it gets its own.
        assert!(
            !store
                .create_approval(&pending(9, "h1", Duration::seconds(120)).with_x5t("cert-a"))
                .unwrap()
                .1,
            "{name}"
        );
        let (b, created) = store
            .create_approval(&pending(2, "h1", Duration::seconds(120)))
            .unwrap();
        assert!(
            created,
            "{name}: an unbound request does not join a bound approval"
        );
        assert_ne!(a.id, b.id);

        let now = t0() + Duration::seconds(5);
        assert_eq!(
            take_as(Holder::NONE, "d1", now),
            ApprovalTake::Nothing,
            "{name}"
        );
        store.decide_approval(&a.id, true, &user(), now).unwrap();
        for (what, holder) in [
            ("no proof", Holder::NONE),
            (
                "another certificate",
                Holder {
                    jkt: None,
                    x5t_s256: Some("cert-b"),
                },
            ),
            (
                "a DPoP key with the same text",
                Holder {
                    jkt: Some("cert-a"),
                    x5t_s256: None,
                },
            ),
        ] {
            assert_eq!(
                take_as(holder, "d1", now),
                ApprovalTake::OtherHolder(a.id.clone()),
                "{name}: {what}"
            );
            assert_eq!(
                store.approval(&a.id).unwrap().unwrap().state,
                ApprovalState::Granted,
                "{name}: {what} consumes nothing"
            );
        }
        // Once the unbound one is granted too, the unproven retry takes that one.
        store.decide_approval(&b.id, true, &user(), now).unwrap();
        let used = take_as(Holder::NONE, "d2", now).consumed().unwrap();
        assert_eq!(used.id, b.id, "{name}");
        // The rightful holder still has its own.
        let used = take_as(cert_a, "d3", now).consumed().unwrap();
        assert_eq!(used.id, a.id, "{name}");
        assert_eq!(used.consumed_by.as_deref(), Some("d3"));
        assert_eq!(take_as(cert_a, "d4", now), ApprovalTake::Nothing, "{name}");
    }
}

/// ADR-0027: an unbound approval (asked for by an unbound hop or a PEP's unsigned chain, or
/// stored before the binding existed) is consumed by any holder, a DPoP-bound or
/// certificate-bound retry included. When a bound holder's own approval and an unbound one
/// are both granted for the call, the bound holder spends its own first, even when the
/// unbound one is older.
#[test]
fn an_unbound_approval_is_any_holders_and_a_bound_holder_spends_its_own_first() {
    use attenuo_audit::{ApprovalTake, Holder};
    let cert = Holder {
        jkt: None,
        x5t_s256: Some("cert-a"),
    };
    let key = Holder {
        jkt: Some("jkt-a"),
        x5t_s256: None,
    };
    for (name, store) in stores() {
        let store = store.as_ref();
        leases(store);
        let now = t0() + Duration::seconds(5);
        let take_as = |holder: Holder<'_>, d: &str| {
            store
                .take_approval(&id("l1"), &id("l2"), "h1", holder, d, now)
                .unwrap()
        };
        // Unbound, consumed by a certificate holder, then (another one) by a key holder.
        for (n, holder) in [(1, cert), (2, key)] {
            let (a, _) = store
                .create_approval(&pending(n, "h1", Duration::seconds(120)))
                .unwrap();
            store.decide_approval(&a.id, true, &user(), now).unwrap();
            let used = take_as(holder, &format!("d{n}")).consumed().unwrap();
            assert_eq!(used.id, a.id, "{name}: {holder:?}");
            assert_eq!(take_as(holder, "dx"), ApprovalTake::Nothing, "{name}");
        }
        // An older unbound one and a newer one bound to the certificate.
        let (older, _) = store
            .create_approval(&pending(3, "h1", Duration::seconds(120)))
            .unwrap();
        let mut bound = pending(4, "h1", Duration::seconds(120));
        bound.created_at = t0() + Duration::seconds(1);
        bound.x5t_s256 = Some("cert-a".into());
        let (bound, created) = store.create_approval(&bound).unwrap();
        assert!(created, "{name}");
        store
            .decide_approval(&older.id, true, &user(), now)
            .unwrap();
        store
            .decide_approval(&bound.id, true, &user(), now)
            .unwrap();
        assert_eq!(
            take_as(cert, "d3").consumed().unwrap().id,
            bound.id,
            "{name}: own first"
        );
        assert_eq!(
            take_as(cert, "d4").consumed().unwrap().id,
            older.id,
            "{name}: then unbound"
        );
    }
}

/// SR-97: approvals of a revoked hop do not hold the run's places. Hops `l1` (root), `l2`
/// and `l3` (child of `l2`): while `l3` is live its 32 approvals fill the run and `l2` is
/// refused; once `l3` is revoked `l2` gets one at once, and the cap then counts only the
/// live hops' approvals.
#[test]
fn a_revoked_child_frees_the_runs_pending_places_sr97() {
    for (name, store) in stores() {
        let store = store.as_ref();
        leases(store);
        let exp = t0() + Duration::hours(1);
        store.register(&id("l3"), Some(&id("l2")), exp).unwrap();
        let ttl = Duration::seconds(120);
        let of_child = |n: u32| {
            let mut a = pending(n, &format!("c{n}"), ttl);
            a.lease = id("l3");
            a.chain = chain("alice", ("l1", "l3"));
            a
        };
        for n in 0..MAX_PENDING_APPROVALS_PER_RUN as u32 {
            assert!(
                store.create_approval(&of_child(n)).unwrap().1,
                "{name}: {n}"
            );
        }

        // The child is live: the cap holds for its parent.
        let mut parent = pending(100, "p100", ttl);
        parent.created_at = t0() + Duration::seconds(1);
        match store.create_approval(&parent) {
            Err(AuditError::TooManyPendingApprovals { chain_id, max }) => {
                assert_eq!((chain_id.as_str(), max), ("l1", 32), "{name}");
            }
            other => panic!("{name}: the parent's approval was not refused: {other:?}"),
        }

        // Revoking the child frees its places at once.
        store
            .revoke(&id("l3"), "misbehaving", t0() + Duration::seconds(1))
            .unwrap();
        assert!(
            store.create_approval(&parent).unwrap().1,
            "{name}: parent after revocation"
        );

        // The cap still holds over the live hops: 31 more fit, the next is refused.
        for n in 101..132u32 {
            let mut a = pending(n, &format!("p{n}"), ttl);
            a.created_at = parent.created_at;
            assert!(store.create_approval(&a).unwrap().1, "{name}: {n}");
        }
        let mut over = pending(200, "p200", ttl);
        over.created_at = parent.created_at;
        assert!(
            matches!(
                store.create_approval(&over),
                Err(AuditError::TooManyPendingApprovals { .. })
            ),
            "{name}: cap over live hops"
        );
    }
}

/// Every page of `approvals(chain, state, before, limit)` from the top, following the position
/// of each page's last approval, as the ids in the order listed.
fn page_all(
    store: &dyn TestStore,
    chain: Option<&LeaseId>,
    state: Option<ApprovalState>,
    limit: usize,
    mut between: impl FnMut(usize),
) -> Vec<String> {
    let mut out = Vec::new();
    let mut before = None;
    for page_no in 0.. {
        let page = store.approvals(chain, state, before, limit).unwrap();
        assert!(page.len() <= limit);
        assert!(
            page.windows(2).all(|w| w[0].0 > w[1].0),
            "positions strictly decrease within a page"
        );
        if let (Some(b), Some((first, _))) = (before, page.first()) {
            assert!(*first < b, "a page starts below its bound");
        }
        out.extend(page.iter().map(|(_, a)| a.id.clone()));
        match page.last() {
            Some((pos, _)) if page.len() == limit => before = Some(*pos),
            _ => break,
        }
        between(page_no);
    }
    out
}

#[test]
fn approvals_page_by_position_each_exactly_once() {
    for (name, store) in stores() {
        let store = store.as_ref();
        leases(store);
        // More than the pending cap allows at once: decide every other one so the run stays
        // below it, which also gives the state filter something to keep and drop.
        let n = 250u32;
        for i in 0..n {
            let (a, created) = store
                .create_approval(&pending(i, &format!("h{i}"), Duration::seconds(600)))
                .unwrap();
            assert!(created, "{name}");
            store
                .decide_approval(&a.id, i.is_multiple_of(2), &user(), t0())
                .unwrap();
        }
        let ids = |r: std::ops::Range<u32>| -> Vec<String> {
            r.rev()
                .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
                .collect()
        };

        // Newest first, every approval once, for page sizes that do and do not divide n.
        for limit in [1usize, 7, 50, 250, 1000] {
            let got = page_all(store, None, None, limit, |_| {});
            assert_eq!(got, ids(0..n), "{name}: limit {limit}");
        }

        // Approvals created while paging sort above the first page: the pre-existing ones are
        // each listed once, none skipped, and the new ones are not mixed in below.
        let mut extra = n;
        let got = page_all(store, None, None, 40, |_| {
            let (a, _) = store
                .create_approval(&pending(
                    extra,
                    &format!("h{extra}"),
                    Duration::seconds(600),
                ))
                .unwrap();
            store.decide_approval(&a.id, false, &user(), t0()).unwrap();
            extra += 1;
        });
        assert_eq!(got, ids(0..n), "{name}: inserts during paging");

        // The state filter applies before the limit, and pages like the unfiltered list.
        let granted = page_all(store, None, Some(ApprovalState::Granted), 9, |_| {});
        let want: Vec<String> = ids(0..n)
            .into_iter()
            .enumerate()
            .filter(|(k, _)| (n as usize - 1 - k).is_multiple_of(2))
            .map(|(_, id)| id)
            .collect();
        assert_eq!(granted, want, "{name}: state filter");
        let chain_only = page_all(
            store,
            Some(&id("l1")),
            Some(ApprovalState::Declined),
            13,
            |_| {},
        );
        assert_eq!(
            chain_only.len(),
            (n as usize) / 2 + (extra - n) as usize,
            "{name}: chain and state"
        );
        assert!(page_all(store, Some(&id("other")), None, 10, |_| {}).is_empty());

        // An approval removed at the page boundary does not lose the position.
        let first = store.approvals(None, None, None, 10).unwrap();
        let (pos, last) = first.last().unwrap().clone();
        store.remove_approval(&last.id).unwrap();
        let next = store.approvals(None, None, Some(pos), 1).unwrap();
        assert!(next[0].0 < pos, "{name}");
        assert_ne!(next[0].1.id, last.id);
    }
}

/// Every position of a store, newest first.
fn positions(store: &dyn TestStore) -> Vec<(u64, String)> {
    store
        .approvals(None, None, None, 1000)
        .unwrap()
        .into_iter()
        .map(|(pos, a)| (pos, a.id))
        .collect()
}

/// A position is never given twice: removing the newest approvals (as the server does when
/// it cannot record a request) leaves the next approval above every position given before,
/// so a client's cursor never has a new approval below it.
#[test]
fn a_position_is_never_given_again_after_the_newest_are_removed() {
    for (name, store) in stores() {
        let store = store.as_ref();
        leases(store);
        let mut given = Vec::new();
        for i in 0..4u32 {
            let (a, created) = store
                .create_approval(&pending(i, &format!("h{i}"), Duration::seconds(600)))
                .unwrap();
            assert!(created, "{name}");
            given.push(positions(store)[0].0);
            store.decide_approval(&a.id, false, &user(), t0()).unwrap();
        }
        // Remove the newest two, then the only remaining ones too: an empty table.
        for i in [3u32, 2] {
            store
                .remove_approval(&format!("00000000-0000-4000-8000-{i:012}"))
                .unwrap();
        }
        let (a, _) = store
            .create_approval(&pending(10, "h10", Duration::seconds(600)))
            .unwrap();
        let (pos, id) = positions(store)[0].clone();
        assert_eq!(id, a.id, "{name}");
        assert!(
            given.iter().all(|g| pos > *g),
            "{name}: {pos} is not above {given:?}"
        );
        given.push(pos);
        for (_, id) in positions(store) {
            store.remove_approval(&id).unwrap();
        }
        assert!(positions(store).is_empty(), "{name}");
        store
            .create_approval(&pending(11, "h11", Duration::seconds(600)))
            .unwrap();
        let (pos, _) = positions(store)[0].clone();
        assert!(
            given.iter().all(|g| pos > *g),
            "{name}: {pos} after emptying the store is not above {given:?}"
        );
    }
}

/// The file store's positions also survive a delete of the newest row in SQL (what the
/// run-state prune does, by rowid), a `VACUUM` and a reopen: kept rows keep theirs, and the
/// next approval is above every one given before.
#[test]
fn file_store_positions_survive_delete_vacuum_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.sqlite");
    let before = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        leases(&store);
        for i in 0..5u32 {
            let (a, _) = store
                .create_approval(&pending(i, &format!("h{i}"), Duration::seconds(600)))
                .unwrap();
            store.decide_approval(&a.id, false, &user(), t0()).unwrap();
        }
        positions(&store)
    };
    let highest = before[0].0;
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "DELETE FROM approvals WHERE rowid IN (?1, ?2)",
            [highest as i64, before[2].0 as i64],
        )
        .unwrap();
        conn.execute_batch("VACUUM").unwrap();
    }
    let store = SqliteLeaseStore::open(&path).unwrap();
    let kept: Vec<(u64, String)> = before
        .iter()
        .filter(|(p, _)| *p != highest && *p != before[2].0)
        .cloned()
        .collect();
    assert_eq!(positions(&store), kept, "kept rows keep their positions");
    store
        .create_approval(&pending(9, "h9", Duration::seconds(600)))
        .unwrap();
    let (pos, _) = positions(&store)[0].clone();
    assert!(pos > highest, "{pos} is not above the deleted {highest}");
}

/// ADR-0029: `Holder::is_holder_of` is exact. Unlike `satisfies`, an approval asked for with
/// no binding is not matched by a request that proved one, and a binding never matches the
/// other kind.
#[test]
fn is_holder_of_is_exact_where_satisfies_is_not() {
    use attenuo_audit::Holder;
    let unbound = pending(1, "h", Duration::seconds(60));
    let mut by_key = unbound.clone();
    by_key.jkt = Some("k1".into());
    let mut by_cert = unbound.clone();
    by_cert.x5t_s256 = Some("c1".into());
    let none = Holder::NONE;
    let k1 = Holder {
        jkt: Some("k1"),
        x5t_s256: None,
    };
    let k2 = Holder {
        jkt: Some("k2"),
        x5t_s256: None,
    };
    let c1 = Holder {
        jkt: None,
        x5t_s256: Some("c1"),
    };
    // (holder, approval, satisfies, is_holder_of)
    for (h, a, sat, own) in [
        (none, &unbound, true, true),
        (k1, &unbound, true, false),
        (c1, &unbound, true, false),
        (k1, &by_key, true, true),
        (k2, &by_key, false, false),
        (none, &by_key, false, false),
        (c1, &by_key, false, false),
        (c1, &by_cert, true, true),
        (k1, &by_cert, false, false),
    ] {
        assert_eq!(
            h.satisfies(a),
            sat,
            "{h:?} satisfies {:?}/{:?}",
            a.jkt,
            a.x5t_s256
        );
        assert_eq!(
            h.is_holder_of(a),
            own,
            "{h:?} holds {:?}/{:?}",
            a.jkt,
            a.x5t_s256
        );
    }
}
